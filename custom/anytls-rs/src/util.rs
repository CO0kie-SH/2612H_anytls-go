use std::collections::{BTreeMap, HashMap};

use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;

/// Serialize key=value pairs separated by '\n' (matching anytls-go util.StringMap).
pub fn string_map_to_bytes(map: &BTreeMap<&str, String>) -> Vec<u8> {
    let lines: Vec<String> = map.iter().map(|(k, v)| format!("{k}={v}")).collect();
    lines.join("\n").into_bytes()
}

/// Deserialize '\n'-delimited key=value pairs (matching anytls-go util.StringMapFromBytes).
pub fn string_map_from_bytes(bytes: &[u8]) -> HashMap<String, String> {
    let s = String::from_utf8_lossy(bytes);
    let mut map = HashMap::new();
    for line in s.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

pub fn sha256_password(password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

pub fn md5_hex(data: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_string_map() {
        let mut m = BTreeMap::new();
        m.insert("v", "2".to_string());
        m.insert("client", "anytls-rs/0.0.13".to_string());
        let raw = string_map_to_bytes(&m);
        let parsed = string_map_from_bytes(&raw);
        assert_eq!(parsed.get("v").map(String::as_str), Some("2"));
        assert_eq!(
            parsed.get("client").map(String::as_str),
            Some("anytls-rs/0.0.13")
        );
    }
}
