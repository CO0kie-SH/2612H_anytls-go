use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{debug, info};

use crate::padding::SharedPadding;
use crate::session::session::{BoxedStream, Session};
use crate::session::stream::AnyTlsStream;

pub type DialOutFut = Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send>>;
pub type DialOutFn = Arc<dyn Fn() -> DialOutFut + Send + Sync>;

pub struct Client {
    closed: AtomicBool,
    dial_out: DialOutFn,
    session_counter: AtomicU64,
    stream_counter: AtomicU64,

    // Keyed by (u64::MAX - seq) so first entry is ALWAYS the highest seq (newest session).
    idle_sessions: Mutex<BTreeMap<u64, Arc<Session>>>,
    sessions: Mutex<HashMap<u64, Arc<Session>>>,

    padding: SharedPadding,
    idle_session_timeout: Duration,
    min_idle_session: usize,
    disable_reuse: bool,
    debug_pool: bool,
}

impl Client {
    pub fn new(
        dial_out: DialOutFn,
        padding: SharedPadding,
        mut idle_session_check_interval: Duration,
        mut idle_session_timeout: Duration,
        min_idle_session: usize,
        disable_reuse: bool,
    ) -> Arc<Self> {
        if idle_session_check_interval <= Duration::from_secs(5) {
            idle_session_check_interval = Duration::from_secs(30);
        }
        if idle_session_timeout <= Duration::from_secs(5) {
            idle_session_timeout = Duration::from_secs(30);
        }
        let debug_pool = std::env::var("CLIENT_DEBUG_SESSION_POOL").as_deref() == Ok("1");

        let client = Arc::new(Self {
            closed: AtomicBool::new(false),
            dial_out,
            session_counter: AtomicU64::new(0),
            stream_counter: AtomicU64::new(0),
            idle_sessions: Mutex::new(BTreeMap::new()),
            sessions: Mutex::new(HashMap::new()),
            padding,
            idle_session_timeout,
            min_idle_session,
            disable_reuse,
            debug_pool,
        });

        if !disable_reuse {
            let weak = Arc::downgrade(&client);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(idle_session_check_interval).await;
                    let Some(c) = weak.upgrade() else {
                        break;
                    };
                    if c.closed.load(Ordering::SeqCst) {
                        break;
                    }
                    c.idle_cleanup().await;
                }
            });
        }

        client
    }

    pub async fn create_stream(self: &Arc<Self>) -> io::Result<AnyTlsStream> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "client closed"));
        }

        let mut session = if !self.disable_reuse {
            self.get_idle_session()
        } else {
            None
        };

        if session.is_none() {
            let created = self.create_session().await?;
            if self.debug_pool {
                info!("create session: {}", created.seq);
            }
            session = Some(created);
        } else if self.debug_pool {
            info!("get session: {}", session.as_ref().unwrap().seq);
        }

        let session = session.unwrap();
        let stream = match session.open_stream().await {
            Ok(s) => s,
            Err(e) => {
                session.close().await;
                return Err(io::Error::new(
                    e.kind(),
                    format!("failed to create stream: {e}"),
                ));
            }
        };

        if self.debug_pool {
            let cn = self.stream_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let s = self.session_counter.load(Ordering::Relaxed);
            info!(
                "cumulative session: {} cumulative stream: {} avg: {:.2}",
                s,
                cn,
                cn as f64 / s.max(1) as f64
            );
        }

        let client_weak = Arc::downgrade(self);
        let sess_for_hook = session.clone();
        let stream_id = stream.id();
        let disable_reuse = self.disable_reuse;
        let debug_pool = self.debug_pool;

        stream.set_die_hook(move || {
            if !sess_for_hook.is_closed() {
                if disable_reuse {
                    let s = sess_for_hook.clone();
                    tokio::spawn(async move {
                        s.close().await;
                    });
                    return;
                }

                if let Some(c) = client_weak.upgrade() {
                    if c.closed.load(Ordering::SeqCst) {
                        let s = sess_for_hook.clone();
                        tokio::spawn(async move {
                            s.close().await;
                        });
                    } else {
                        if debug_pool {
                            info!("put session: {} {}", sess_for_hook.seq, stream_id);
                        }
                        sess_for_hook.set_idle_since(Instant::now());
                        c.idle_sessions
                            .lock()
                            .unwrap()
                            .insert(u64::MAX - sess_for_hook.seq, sess_for_hook);
                    }
                } else {
                    let s = sess_for_hook.clone();
                    tokio::spawn(async move {
                        s.close().await;
                    });
                }
            } else if debug_pool {
                info!("discard session stream: {} {}", sess_for_hook.seq, stream_id);
            }
        });

        Ok(stream)
    }

    fn get_idle_session(&self) -> Option<Arc<Session>> {
        let mut map = self.idle_sessions.lock().unwrap();
        let first_key = *map.keys().next()?;
        map.remove(&first_key)
    }

    async fn create_session(self: &Arc<Self>) -> io::Result<Arc<Session>> {
        let underlying = (self.dial_out)().await?;
        let seq = self.session_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let session = Session::new_client(underlying, seq, self.padding.clone());

        let client_weak = Arc::downgrade(self);
        let disable_reuse = self.disable_reuse;
        let debug_pool = self.debug_pool;
        let sess_weak = Arc::downgrade(&session);
        session.set_die_hook(move || {
            if debug_pool {
                if let Some(s) = sess_weak.upgrade() {
                    info!("session died: {} streams={}", s.seq, s.stream_count_total());
                }
            }
            if let Some(c) = client_weak.upgrade() {
                if !disable_reuse {
                    c.idle_sessions.lock().unwrap().remove(&(u64::MAX - seq));
                }
                c.sessions.lock().unwrap().remove(&seq);
            }
        });

        self.sessions.lock().unwrap().insert(seq, session.clone());
        session.run_client().await?;
        Ok(session)
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let to_close: Vec<Arc<Session>> = {
            let mut map = self.sessions.lock().unwrap();
            map.drain().map(|(_, v)| v).collect()
        };
        self.idle_sessions.lock().unwrap().clear();
        for s in to_close {
            s.close().await;
        }
    }

    async fn idle_cleanup(&self) {
        let now = Instant::now();
        let exp_time = now.checked_sub(self.idle_session_timeout).unwrap_or(now);

        let mut active_count = 0usize;
        let mut to_close = Vec::new();
        let mut keys_to_remove = Vec::new();

        {
            let map = self.idle_sessions.lock().unwrap();
            for (&key, session) in map.iter() {
                let idle_since = session.idle_since();
                if self.debug_pool {
                    debug!("check session: {} idle={:?}", session.seq, now.saturating_duration_since(idle_since));
                }
                if idle_since >= exp_time {
                    active_count += 1;
                    continue;
                }
                if active_count < self.min_idle_session {
                    session.set_idle_since(now);
                    active_count += 1;
                    continue;
                }
                keys_to_remove.push(key);
                to_close.push(session.clone());
            }
        }

        if !keys_to_remove.is_empty() {
            let mut map = self.idle_sessions.lock().unwrap();
            for k in keys_to_remove {
                map.remove(&k);
            }
        }

        for s in to_close {
            if self.debug_pool {
                info!("local cleanup session: {}", s.seq);
            }
            s.close().await;
        }
    }
}
