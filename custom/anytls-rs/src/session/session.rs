use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::AbortHandle;
use tracing::{error, info, warn};

use crate::PROGRAM_VERSION_NAME;
use crate::padding::{CHECK_MARK, SharedPadding};
use crate::session::frame::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, Frame,
    HEADER_OVERHEAD_SIZE, RawHeader, encode_frame,
};
use crate::session::stream::{AnyTlsStream, StreamHandle};
use crate::util::{md5_hex, string_map_from_bytes, string_map_to_bytes};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;
pub type OnNewStreamFn = Arc<dyn Fn(AnyTlsStream) + Send + Sync>;

struct SessionWriter {
    writer: WriteHalf<BoxedStream>,
    send_padding: bool,
    buffering: bool,
    buffer: Vec<u8>,
    tx_buf: Vec<u8>,
    pkt_counter: u32,
    padding: SharedPadding,
}

impl SessionWriter {
    async fn write_data_fast(&mut self, sid: u32, chunk: &[u8]) -> io::Result<()> {
        if !self.buffering && self.buffer.is_empty() && !self.send_padding {
            self.tx_buf.clear();
            self.tx_buf.reserve(HEADER_OVERHEAD_SIZE + chunk.len());
            self.tx_buf.push(CMD_PSH);
            self.tx_buf.extend_from_slice(&sid.to_be_bytes());
            self.tx_buf
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            self.tx_buf.extend_from_slice(chunk);
            self.writer.write_all(&self.tx_buf).await?;
            self.writer.flush().await?;
            return Ok(());
        }
        let raw = encode_frame(CMD_PSH, sid, chunk);
        self.write_conn(&raw).await?;
        Ok(())
    }
    async fn write_conn(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buffering {
            self.buffer.extend_from_slice(data);
            return Ok(data.len());
        }

        let owned;
        let mut b: &[u8] = if !self.buffer.is_empty() {
            let mut merged = std::mem::take(&mut self.buffer);
            merged.extend_from_slice(data);
            owned = merged;
            &owned
        } else {
            data
        };

        if self.send_padding {
            self.pkt_counter = self.pkt_counter.wrapping_add(1);
            let pkt = self.pkt_counter;
            let padding_f = self.padding.load();
            if pkt < padding_f.stop {
                let pkt_sizes = padding_f.generate_record_payload_sizes(pkt);
                let mut written = 0usize;
                for l in pkt_sizes {
                    let remain_len = b.len();
                    if l == CHECK_MARK {
                        if remain_len == 0 {
                            break;
                        } else {
                            continue;
                        }
                    }
                    let l = l as usize;
                    if remain_len > l {
                        // This packet is all payload
                        self.writer.write_all(&b[..l]).await?;
                        self.writer.flush().await?;
                        written += l;
                        b = &b[l..];
                    } else if remain_len > 0 {
                        // This packet contains the last part of payload + optional padding
                        let mut packet = b.to_vec();
                        if l > remain_len + HEADER_OVERHEAD_SIZE {
                            let pad_len = l - remain_len - HEADER_OVERHEAD_SIZE;
                            packet.extend_from_slice(&make_waste_frame(pad_len));
                        }
                        self.writer.write_all(&packet).await?;
                        self.writer.flush().await?;
                        written += remain_len;
                        b = &[];
                    } else {
                        // This packet is all padding
                        let waste = make_waste_frame(l);
                        self.writer.write_all(&waste).await?;
                        self.writer.flush().await?;
                        b = &[];
                    }
                }
                if !b.is_empty() {
                    self.writer.write_all(b).await?;
                    self.writer.flush().await?;
                    written += b.len();
                }
                return Ok(written);
            } else {
                self.send_padding = false;
            }
        }

        self.writer.write_all(b).await?;
        self.writer.flush().await?;
        Ok(b.len())
    }
}

fn make_waste_frame(pad_len: usize) -> Vec<u8> {
    let pad_len = pad_len.min(u16::MAX as usize);
    let mut buf = vec![0u8; HEADER_OVERHEAD_SIZE + pad_len];
    buf[0] = CMD_WASTE;
    // sid = 0 (bytes 1..5 are already 0)
    buf[5..7].copy_from_slice(&(pad_len as u16).to_be_bytes());
    buf
}

pub struct Session {
    writer: AsyncMutex<SessionWriter>,
    reader: AsyncMutex<Option<ReadHalf<BoxedStream>>>,

    streams: Mutex<HashMap<u32, StreamHandle>>,
    stream_id: AtomicU32,

    closed: AtomicBool,
    die_notify: Notify,
    die_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,

    syn_watchdog: Mutex<Option<AbortHandle>>,

    // Pool metadata
    pub(crate) seq: u64,
    idle_since: Mutex<Instant>,
    padding: SharedPadding,

    peer_version: AtomicU8,
    is_client: bool,
    on_new_stream: Option<OnNewStreamFn>,
}

impl Session {
    pub fn new_client(conn: BoxedStream, seq: u64, padding: SharedPadding) -> Arc<Self> {
        let (r, w) = tokio::io::split(conn);
        Arc::new(Self {
            writer: AsyncMutex::new(SessionWriter {
                writer: w,
                send_padding: true,
                buffering: false,
                buffer: Vec::new(),
                tx_buf: Vec::with_capacity(32 * 1024 + HEADER_OVERHEAD_SIZE),
                pkt_counter: 0,
                padding: padding.clone(),
            }),
            reader: AsyncMutex::new(Some(r)),
            streams: Mutex::new(HashMap::new()),
            stream_id: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            die_notify: Notify::new(),
            die_hook: Mutex::new(None),
            syn_watchdog: Mutex::new(None),
            seq,
            idle_since: Mutex::new(Instant::now()),
            padding,
            peer_version: AtomicU8::new(0),
            is_client: true,
            on_new_stream: None,
        })
    }

    pub fn new_server(
        conn: BoxedStream,
        on_new_stream: OnNewStreamFn,
        padding: SharedPadding,
    ) -> Arc<Self> {
        let (r, w) = tokio::io::split(conn);
        Arc::new(Self {
            writer: AsyncMutex::new(SessionWriter {
                writer: w,
                send_padding: false,
                buffering: false,
                buffer: Vec::new(),
                tx_buf: Vec::with_capacity(32 * 1024 + HEADER_OVERHEAD_SIZE),
                pkt_counter: 0,
                padding: padding.clone(),
            }),
            reader: AsyncMutex::new(Some(r)),
            streams: Mutex::new(HashMap::new()),
            stream_id: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            die_notify: Notify::new(),
            die_hook: Mutex::new(None),
            syn_watchdog: Mutex::new(None),
            seq: 0,
            idle_since: Mutex::new(Instant::now()),
            padding,
            peer_version: AtomicU8::new(0),
            is_client: false,
            on_new_stream: Some(on_new_stream),
        })
    }

    pub fn set_die_hook<F>(&self, hook: F)
    where
        F: FnOnce() + Send + 'static,
    {
        *self.die_hook.lock().unwrap() = Some(Box::new(hook));
    }

    pub fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Relaxed)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn stream_count_total(&self) -> u32 {
        self.stream_id.load(Ordering::Relaxed)
    }

    pub fn set_idle_since(&self, t: Instant) {
        *self.idle_since.lock().unwrap() = t;
    }

    pub fn idle_since(&self) -> Instant {
        *self.idle_since.lock().unwrap()
    }

    /// Start client session (buffers cmdSettings and spawns recv_loop).
    pub async fn run_client(self: &Arc<Self>) -> io::Result<()> {
        let mut settings = BTreeMap::new();
        settings.insert("v", "2".to_string());
        settings.insert("client", PROGRAM_VERSION_NAME.to_string());
        settings.insert("padding-md5", self.padding.load().md5.clone());

        {
            let mut w = self.writer.lock().await;
            w.buffering = true;
            let raw = encode_frame(CMD_SETTINGS, 0, &string_map_to_bytes(&settings));
            w.write_conn(&raw).await?;
        }

        let me = self.clone();
        tokio::spawn(async move {
            let _ = me.recv_loop().await;
        });
        Ok(())
    }

    /// Run server session loop until closed.
    pub async fn run_server(self: &Arc<Self>) -> io::Result<()> {
        self.recv_loop().await
    }

    /// Open a new outbound stream on a client session.
    pub async fn open_stream(self: &Arc<Self>) -> io::Result<AnyTlsStream> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
        }

        let sid = self.stream_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (stream, handle) = AnyTlsStream::new(sid, self.clone());

        if sid >= 2 && self.peer_version() >= 2 {
            let mut guard = self.syn_watchdog.lock().unwrap();
            if let Some(prev) = guard.take() {
                prev.abort();
            }
            let me = self.clone();
            let task = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                me.close().await;
            });
            *guard = Some(task.abort_handle());
        }

        // Write cmdSYN and turn off buffering so the immediate SocksAddr write flushes
        // cmdSettings + cmdSYN + cmdPSH(SocksAddr) together as pkt 1.
        {
            let mut w = self.writer.lock().await;
            let raw = encode_frame(CMD_SYN, sid, &[]);
            match tokio::time::timeout(Duration::from_secs(5), w.write_conn(&raw)).await {
                Ok(Ok(_)) => {
                    w.buffering = false;
                }
                Ok(Err(e)) => {
                    drop(w);
                    self.close().await;
                    return Err(e);
                }
                Err(_) => {
                    drop(w);
                    self.close().await;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "write cmdSYN timed out",
                    ));
                }
            }
        }

        let mut streams = self.streams.lock().unwrap();
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
        }
        streams.insert(sid, handle);
        Ok(stream)
    }

    pub async fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.die_notify.notify_waiters();
            if let Some(abort) = self.syn_watchdog.lock().unwrap().take() {
                abort.abort();
            }
            if let Some(hook) = self.die_hook.lock().unwrap().take() {
                hook();
            }
            let handles: Vec<StreamHandle> = {
                let mut map = self.streams.lock().unwrap();
                map.drain().map(|(_, v)| v).collect()
            };
            for h in handles {
                h.close_locally();
            }
            if let Ok(mut w) = self.writer.try_lock() {
                let _ = w.writer.shutdown().await;
            }
        }
    }

    pub(crate) async fn stream_closed(&self, sid: u32) -> io::Result<()> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
        }
        let res = self.write_control_frame(Frame::new(CMD_FIN, sid)).await;
        self.streams.lock().unwrap().remove(&sid);
        res.map(|_| ())
    }

    pub(crate) async fn write_data_frame(&self, sid: u32, data: &[u8]) -> io::Result<usize> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
        }
        let mut total = 0;
        // Frame length is u16, so split writes larger than 65535 bytes cleanly.
        for chunk in data.chunks(u16::MAX as usize) {
            let mut w = self.writer.lock().await;
            w.write_data_fast(sid, chunk).await?;
            total += chunk.len();
        }
        Ok(total)
    }

    pub(crate) async fn write_control_frame(&self, frame: Frame) -> io::Result<usize> {
        let data_len = frame.data.len();
        let raw = frame.encode();
        let res = {
            let mut w = self.writer.lock().await;
            tokio::time::timeout(Duration::from_secs(5), w.write_conn(&raw)).await
        };
        match res {
            Ok(Ok(_)) => Ok(data_len),
            Ok(Err(e)) => {
                self.close().await;
                Err(e)
            }
            Err(_) => {
                self.close().await;
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "write control frame timed out",
                ))
            }
        }
    }

    async fn recv_loop(self: &Arc<Self>) -> io::Result<()> {
        let mut reader = match self.reader.lock().await.take() {
            Some(r) => r,
            None => return Ok(()),
        };

        let client_debug_padding = std::env::var("CLIENT_DEBUG_PADDING_SCHEME").as_deref() == Ok("1");
        let mut received_settings_from_client = false;
        let mut hdr_buf = [0u8; HEADER_OVERHEAD_SIZE];
        let mut rx_buf = BytesMut::with_capacity(64 * 1024);

        let loop_res: io::Result<()> = loop {
            if self.is_closed() {
                break Ok(());
            }

            let read_res = tokio::select! {
                biased;
                _ = self.die_notify.notified() => break Ok(()),
                r = reader.read_exact(&mut hdr_buf) => r,
            };
            if let Err(e) = read_res {
                break Err(e);
            }

            let hdr = RawHeader::from_bytes(hdr_buf);
            let sid = hdr.stream_id();
            let len = hdr.length() as usize;

            match hdr.cmd() {
                CMD_PSH => {
                    if len > 0 {
                        if rx_buf.capacity() < len {
                            rx_buf.reserve(len.max(64 * 1024));
                        }
                        rx_buf.resize(len, 0);
                        if let Err(e) = reader.read_exact(&mut rx_buf[..len]).await {
                            break Err(e);
                        }
                        let chunk = rx_buf.split_to(len).freeze();
                        let streams = self.streams.lock().unwrap();
                        if let Some(handle) = streams.get(&sid) {
                            handle.push_data(chunk);
                        }
                    }
                }
                CMD_SYN => {
                    if !self.is_client && !received_settings_from_client {
                        let f = Frame::with_data(
                            CMD_ALERT,
                            0,
                            b"client did not send its settings".to_vec(),
                        );
                        let _ = self.write_control_frame(f).await;
                        break Ok(());
                    }
                    let new_stream = {
                        let mut streams = self.streams.lock().unwrap();
                        if !streams.contains_key(&sid) {
                            let (stream, handle) = AnyTlsStream::new(sid, self.clone());
                            streams.insert(sid, handle);
                            Some(stream)
                        } else {
                            None
                        }
                    };
                    if let Some(mut stream) = new_stream {
                        if let Some(cb) = &self.on_new_stream {
                            let cb = cb.clone();
                            tokio::spawn(async move {
                                cb(stream);
                            });
                        } else {
                            tokio::spawn(async move {
                                stream.close().await;
                            });
                        }
                    }
                }
                CMD_SYNACK => {
                    if let Some(abort) = self.syn_watchdog.lock().unwrap().take() {
                        abort.abort();
                    }
                    if len > 0 {
                        let mut data = vec![0u8; len];
                        if let Err(e) = reader.read_exact(&mut data).await {
                            break Err(e);
                        }
                        let msg = format!("remote: {}", String::from_utf8_lossy(&data));
                        let streams = self.streams.lock().unwrap();
                        if let Some(handle) = streams.get(&sid) {
                            handle.close_with_remote_error(self, sid, msg);
                        }
                    }
                }
                CMD_FIN => {
                    let handle = self.streams.lock().unwrap().remove(&sid);
                    if let Some(h) = handle {
                        h.close_locally();
                    }
                }
                CMD_WASTE => {
                    if len > 0 {
                        let mut discard = vec![0u8; len];
                        if let Err(e) = reader.read_exact(&mut discard).await {
                            break Err(e);
                        }
                    }
                }
                CMD_SETTINGS => {
                    if len > 0 {
                        let mut data = vec![0u8; len];
                        if let Err(e) = reader.read_exact(&mut data).await {
                            break Err(e);
                        }
                        if !self.is_client {
                            received_settings_from_client = true;
                            let m = string_map_from_bytes(&data);
                            let padding_f = self.padding.load();
                            let client_md5 = m.get("padding-md5").map(String::as_str).unwrap_or("");
                            if client_md5 != padding_f.md5 {
                                let f = Frame::with_data(
                                    CMD_UPDATE_PADDING_SCHEME,
                                    0,
                                    padding_f.raw_scheme.clone(),
                                );
                                if let Err(e) = self.write_control_frame(f).await {
                                    break Err(e);
                                }
                            }
                            if let Some(v) = m.get("v").and_then(|s| s.parse::<u8>().ok()) {
                                if v >= 2 {
                                    self.peer_version.store(v, Ordering::Relaxed);
                                    let mut server_settings = BTreeMap::new();
                                    server_settings.insert("v", "2".to_string());
                                    let f = Frame::with_data(
                                        CMD_SERVER_SETTINGS,
                                        0,
                                        string_map_to_bytes(&server_settings),
                                    );
                                    if let Err(e) = self.write_control_frame(f).await {
                                        break Err(e);
                                    }
                                }
                            }
                        }
                    }
                }
                CMD_ALERT => {
                    if len > 0 {
                        let mut data = vec![0u8; len];
                        if let Err(e) = reader.read_exact(&mut data).await {
                            break Err(e);
                        }
                        if self.is_client {
                            error!("[Alert from server] {}", String::from_utf8_lossy(&data));
                        }
                        break Ok(());
                    }
                }
                CMD_UPDATE_PADDING_SCHEME => {
                    if len > 0 {
                        let mut raw_scheme = vec![0u8; len];
                        if let Err(e) = reader.read_exact(&mut raw_scheme).await {
                            break Err(e);
                        }
                        if self.is_client && !client_debug_padding {
                            let digest = md5_hex(&raw_scheme);
                            if self.padding.update(raw_scheme) {
                                info!("[Update padding succeed] {digest}");
                            } else {
                                warn!("[Update padding failed] {digest}");
                            }
                        }
                    }
                }
                CMD_HEART_REQUEST => {
                    if let Err(e) = self
                        .write_control_frame(Frame::new(CMD_HEART_RESPONSE, sid))
                        .await
                    {
                        break Err(e);
                    }
                }
                CMD_HEART_RESPONSE => {
                    // Active keepalive checking not implemented yet (matches anytls-go)
                }
                CMD_SERVER_SETTINGS => {
                    if len > 0 {
                        let mut data = vec![0u8; len];
                        if let Err(e) = reader.read_exact(&mut data).await {
                            break Err(e);
                        }
                        if self.is_client {
                            let m = string_map_from_bytes(&data);
                            if let Some(v) = m.get("v").and_then(|s| s.parse::<u8>().ok()) {
                                self.peer_version.store(v, Ordering::Relaxed);
                            }
                        }
                    }
                }
                _ => {
                    // Unknown command (must not have payload per protocol)
                }
            }
        };

        self.close().await;
        loop_res
    }
}
