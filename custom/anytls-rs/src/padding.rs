use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rand::Rng;

use crate::util::{md5_hex, string_map_from_bytes};

pub const CHECK_MARK: i32 = -1;

/// Default padding scheme (exact LF-separated bytes matching anytls-go).
pub const DEFAULT_PADDING_SCHEME: &[u8] = b"stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

#[derive(Debug, Clone)]
pub struct PaddingFactory {
    scheme: HashMap<String, String>,
    pub raw_scheme: Vec<u8>,
    pub stop: u32,
    pub md5: String,
}

impl PaddingFactory {
    pub fn new(raw_scheme: Vec<u8>) -> Option<Self> {
        let md5 = md5_hex(&raw_scheme);
        let scheme = string_map_from_bytes(&raw_scheme);
        if scheme.is_empty() {
            return None;
        }
        let stop: u32 = scheme.get("stop")?.parse().ok()?;
        Some(Self {
            scheme,
            raw_scheme,
            stop,
            md5,
        })
    }

    pub fn default_factory() -> Self {
        Self::new(DEFAULT_PADDING_SCHEME.to_vec()).expect("valid default padding scheme")
    }

    pub fn generate_record_payload_sizes(&self, pkt: u32) -> Vec<i32> {
        let mut pkt_sizes = Vec::new();
        let key = pkt.to_string();
        if let Some(s) = self.scheme.get(&key) {
            let mut rng = rand::thread_rng();
            for s_range in s.split(',') {
                if s_range == "c" {
                    pkt_sizes.push(CHECK_MARK);
                    continue;
                }
                let mut parts = s_range.split('-');
                if let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) {
                    let Ok(mut min_v) = a.parse::<i64>() else {
                        continue;
                    };
                    let Ok(mut max_v) = b.parse::<i64>() else {
                        continue;
                    };
                    if min_v > max_v {
                        std::mem::swap(&mut min_v, &mut max_v);
                    }
                    if min_v <= 0 || max_v <= 0 {
                        continue;
                    }
                    if min_v == max_v {
                        pkt_sizes.push(min_v as i32);
                    } else {
                        let val = rng.gen_range(min_v..max_v);
                        pkt_sizes.push(val as i32);
                    }
                }
            }
        }
        pkt_sizes
    }
}

#[derive(Clone)]
pub struct SharedPadding {
    inner: Arc<RwLock<Arc<PaddingFactory>>>,
}

impl SharedPadding {
    pub fn new_default() -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(PaddingFactory::default_factory()))),
        }
    }

    pub fn load(&self) -> Arc<PaddingFactory> {
        self.inner.read().unwrap().clone()
    }

    pub fn update(&self, raw_scheme: Vec<u8>) -> bool {
        if let Some(factory) = PaddingFactory::new(raw_scheme) {
            *self.inner.write().unwrap() = Arc::new(factory);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scheme_parses_and_generates() {
        let f = PaddingFactory::default_factory();
        assert_eq!(f.stop, 8);
        assert_eq!(f.generate_record_payload_sizes(0), vec![30]);
        let p2 = f.generate_record_payload_sizes(2);
        assert_eq!(p2.len(), 9);
        assert_eq!(p2[1], CHECK_MARK);
        assert_eq!(p2[3], CHECK_MARK);
    }
}
