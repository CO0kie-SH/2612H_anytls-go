use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::session::frame::{CMD_SYNACK, Frame};
use crate::session::session::Session;

type WriteFut = Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>;

pub struct AnyTlsStream {
    pub(crate) id: u32,
    session: Arc<Session>,
    rx: mpsc::UnboundedReceiver<Result<Bytes, io::Error>>,
    read_buf: Bytes,
    eof: bool,
    closed: Arc<AtomicBool>,
    die_err: Arc<Mutex<Option<String>>>,
    die_hook: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>,
    report_once: AtomicBool,
    write_fut: Option<WriteFut>,
    transferred: bool,
}

pub(crate) struct StreamHandle {
    pub tx: mpsc::UnboundedSender<Result<Bytes, io::Error>>,
    pub closed: Arc<AtomicBool>,
    pub die_err: Arc<Mutex<Option<String>>>,
    pub die_hook: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>,
}

impl StreamHandle {
    pub fn push_data(&self, data: Bytes) {
        let _ = self.tx.send(Ok(data));
    }

    pub fn close_locally(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            *self.die_err.lock().unwrap() = Some("stream closed".to_string());
            let _ = self.tx.send(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream closed",
            )));
            if let Some(hook) = self.die_hook.lock().unwrap().take() {
                hook();
            }
        }
    }

    pub fn close_with_remote_error(&self, session: &Arc<Session>, sid: u32, msg: String) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            *self.die_err.lock().unwrap() = Some(msg.clone());
            let _ = self
                .tx
                .send(Err(io::Error::new(io::ErrorKind::Other, msg)));
            let sess = session.clone();
            tokio::spawn(async move {
                let _ = sess.stream_closed(sid).await;
            });
            if let Some(hook) = self.die_hook.lock().unwrap().take() {
                hook();
            }
        }
    }
}

impl AnyTlsStream {
    pub(crate) fn new(id: u32, session: Arc<Session>) -> (Self, StreamHandle) {
        let (tx, rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let die_err = Arc::new(Mutex::new(None));
        let die_hook: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>> = Arc::new(Mutex::new(None));

        let handle = StreamHandle {
            tx,
            closed: closed.clone(),
            die_err: die_err.clone(),
            die_hook: die_hook.clone(),
        };
        let stream = Self {
            id,
            session,
            rx,
            read_buf: Bytes::new(),
            eof: false,
            closed,
            die_err,
            die_hook,
            report_once: AtomicBool::new(false),
            write_fut: None,
            transferred: false,
        };
        (stream, handle)
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn set_die_hook<F>(&self, hook: F)
    where
        F: FnOnce() + Send + 'static,
    {
        *self.die_hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// Server-side v2 handshake success notification (cmdSYNACK with empty payload).
    pub async fn handshake_success(&mut self) -> io::Result<()> {
        if !self.report_once.swap(true, Ordering::SeqCst) && self.session.peer_version() >= 2 {
            self.session
                .write_control_frame(Frame::new(CMD_SYNACK, self.id))
                .await?;
        }
        Ok(())
    }

    /// Server-side v2 handshake failure notification (cmdSYNACK with error message).
    pub async fn handshake_failure(&mut self, err_msg: &str) -> io::Result<()> {
        if !self.report_once.swap(true, Ordering::SeqCst) && self.session.peer_version() >= 2 {
            self.session
                .write_control_frame(Frame::with_data(
                    CMD_SYNACK,
                    self.id,
                    err_msg.as_bytes().to_vec(),
                ))
                .await?;
        }
        Ok(())
    }

    /// Close stream, notify peer with cmdFIN, and fire die_hook (returning idle session to pool).
    pub async fn close(&mut self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            *self.die_err.lock().unwrap() = Some("closed".to_string());
            let _ = self.session.stream_closed(self.id).await;
            if let Some(hook) = self.die_hook.lock().unwrap().take() {
                hook();
            }
        }
    }

    /// Split into lock-free independent read/write halves for high-throughput zero-extra-copy relay.
    pub fn split_io(mut self) -> (AnyTlsReader, AnyTlsWriter) {
        let reader = AnyTlsReader {
            rx: std::mem::replace(&mut self.rx, mpsc::unbounded_channel().1),
            read_buf: std::mem::take(&mut self.read_buf),
            eof: self.eof,
        };
        let writer = AnyTlsWriter {
            id: self.id,
            session: self.session.clone(),
            closed: self.closed.clone(),
            die_err: self.die_err.clone(),
            die_hook: self.die_hook.clone(),
        };
        self.transferred = true;
        (reader, writer)
    }
}

pub struct AnyTlsReader {
    rx: mpsc::UnboundedReceiver<Result<Bytes, io::Error>>,
    read_buf: Bytes,
    eof: bool,
}

impl AnyTlsReader {
    pub async fn recv_chunk(&mut self) -> io::Result<Option<Bytes>> {
        if !self.read_buf.is_empty() {
            return Ok(Some(std::mem::take(&mut self.read_buf)));
        }
        if self.eof {
            return Ok(None);
        }
        match self.rx.recv().await {
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(e)) => {
                self.eof = true;
                if e.kind() == io::ErrorKind::BrokenPipe {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
            None => {
                self.eof = true;
                Ok(None)
            }
        }
    }
}

impl AsyncRead for AnyTlsReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let to_copy = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf[..to_copy]);
            self.read_buf.advance(to_copy);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(mut chunk))) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let to_copy = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..to_copy]);
                chunk.advance(to_copy);
                self.read_buf = chunk;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => {
                self.eof = true;
                if e.kind() == io::ErrorKind::BrokenPipe {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(e))
                }
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct AnyTlsWriter {
    id: u32,
    session: Arc<Session>,
    closed: Arc<AtomicBool>,
    die_err: Arc<Mutex<Option<String>>>,
    die_hook: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>,
}

impl AnyTlsWriter {
    pub async fn write_chunk(&self, data: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            let msg = self
                .die_err
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "broken pipe".to_string());
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, msg));
        }
        self.session.write_data_frame(self.id, data).await?;
        Ok(())
    }

    pub async fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            *self.die_err.lock().unwrap() = Some("closed".to_string());
            let _ = self.session.stream_closed(self.id).await;
            if let Some(hook) = self.die_hook.lock().unwrap().take() {
                hook();
            }
        }
    }
}

impl Drop for AnyTlsWriter {
    fn drop(&mut self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            let sess = self.session.clone();
            let sid = self.id;
            let hook = self.die_hook.lock().unwrap().take();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = sess.stream_closed(sid).await;
                    if let Some(h) = hook {
                        h();
                    }
                });
            } else if let Some(h) = hook {
                h();
            }
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        if !self.transferred && !self.closed.swap(true, Ordering::SeqCst) {
            let sess = self.session.clone();
            let sid = self.id;
            let hook = self.die_hook.lock().unwrap().take();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = sess.stream_closed(sid).await;
                    if let Some(h) = hook {
                        h();
                    }
                });
            } else if let Some(h) = hook {
                h();
            }
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let to_copy = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf[..to_copy]);
            self.read_buf.advance(to_copy);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(mut chunk))) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let to_copy = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..to_copy]);
                chunk.advance(to_copy);
                self.read_buf = chunk;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => {
                self.eof = true;
                if e.kind() == io::ErrorKind::BrokenPipe {
                    // Clean remote FIN -> EOF
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(e))
                }
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::SeqCst) {
            let msg = self
                .die_err
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "broken pipe".to_string());
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, msg)));
        }

        if self.write_fut.is_none() {
            let data = buf.to_vec();
            let sess = self.session.clone();
            let sid = self.id;
            self.write_fut = Some(Box::pin(async move {
                sess.write_data_frame(sid, &data).await
            }));
        }

        let fut = self.write_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => {
                self.write_fut = None;
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(fut) = self.write_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(res) => {
                    self.write_fut = None;
                    Poll::Ready(res.map(|_| ()))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // AnyTLS has no half-close frame; full close happens via AnyTlsStream::close() / Drop.
        Poll::Ready(Ok(()))
    }
}
