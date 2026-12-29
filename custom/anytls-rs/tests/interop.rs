use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_tcp_ready(addr: &str) {
    for _ in 0..80 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {addr}");
}

async fn start_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn start_udp_echo_server() -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn socks5_udp_echo(proxy_addr: &str, target: SocketAddr, payloads: &[&[u8]]) {
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut auth = [0u8; 2];
    tcp.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [0x05, 0x00], "socks5 udp auth failed");

    // Request: VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1, 0.0.0.0:0
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();

    let mut head = [0u8; 4];
    tcp.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "socks5 udp associate failed: {:?}", head);

    let relay_addr: SocketAddr = match head[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            tcp.read_exact(&mut ip).await.unwrap();
            let port = tcp.read_u16().await.unwrap();
            let ip = if ip == [0, 0, 0, 0] {
                [127, 0, 0, 1]
            } else {
                ip
            };
            SocketAddr::from((ip, port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            tcp.read_exact(&mut ip).await.unwrap();
            let port = tcp.read_u16().await.unwrap();
            SocketAddr::from((ip, port))
        }
        other => panic!("unexpected socks5 udp bind atyp: {other}"),
    };

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(v4) = target else {
        panic!("expected ipv4 target");
    };

    let mut rx_buf = vec![0u8; 65535];
    for payload in payloads {
        let mut pkt = Vec::with_capacity(10 + payload.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        pkt.extend_from_slice(&v4.ip().octets());
        pkt.extend_from_slice(&v4.port().to_be_bytes());
        pkt.extend_from_slice(payload);

        udp.send_to(&pkt, relay_addr).await.unwrap();

        let (n, _) = udp.recv_from(&mut rx_buf).await.unwrap();
        assert!(n >= 10, "short socks5 udp reply: {n}");
        assert_eq!(&rx_buf[0..4], &[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(&rx_buf[4..8], &v4.ip().octets());
        assert_eq!(&rx_buf[8..10], &v4.port().to_be_bytes());
        assert_eq!(&rx_buf[10..n], *payload);
    }

    drop(tcp);
}

async fn socks5_echo(proxy_addr: &str, target: SocketAddr, payload: &[u8]) {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00], "socks5 auth failed");

    // CONNECT IPv4
    let SocketAddr::V4(v4) = target else {
        panic!("expected ipv4");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "socks5 connect failed: {:?}", head);
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).await.unwrap();
        }
        0x03 => {
            let len = s.read_u8().await.unwrap() as usize;
            let mut rest = vec![0u8; len + 2];
            s.read_exact(&mut rest).await.unwrap();
        }
        other => panic!("unexpected atyp {other}"),
    }

    s.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

async fn http_connect_echo(proxy_addr: &str, target: SocketAddr, payload: &[u8]) {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();

    let mut resp = Vec::new();
    let mut byte = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).await.unwrap();
        resp.push(byte[0]);
    }
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.contains("200"),
        "expected HTTP 200 CONNECT response, got: {resp_str}"
    );

    s.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

async fn socks5_domain_echo(proxy_addr: &str, domain: &str, port: u16, payload: &[u8]) {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [0x05, 0x00], "socks5h auth failed");

    // CONNECT with ATYP=0x03 (domain name -> remote DNS, identical to socks5h://)
    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "socks5h connect failed: {:?}", head);
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).await.unwrap();
        }
        0x03 => {
            let len = s.read_u8().await.unwrap() as usize;
            let mut rest = vec![0u8; len + 2];
            s.read_exact(&mut rest).await.unwrap();
        }
        other => panic!("unexpected atyp {other}"),
    }

    s.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

fn rust_unified_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_anytls"))
}

fn go_unified_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("releases")
        .join("go")
        .join("anytls-go-windows-amd64.exe")
}

async fn run_pair_test(
    label: &str,
    server_bin: PathBuf,
    client_bin: PathBuf,
    use_uri: bool,
) {
    let echo_addr = start_echo_server().await;
    let udp_echo_addr = start_udp_echo_server().await;
    let server_port = free_port();
    let client_port = free_port();
    let server_addr = format!("127.0.0.1:{server_port}");
    let client_addr = format!("127.0.0.1:{client_port}");
    let password = "test-anytls-secret-123";

    let _server = ChildGuard(
        Command::new(&server_bin)
            .env("LOG_LEVEL", "debug")
            .args(["server", "-l", &server_addr, "-p", password])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("[{label}] failed to spawn server {:?}: {e}", server_bin)),
    );
    wait_tcp_ready(&server_addr).await;

    let mut client_cmd = Command::new(&client_bin);
    client_cmd
        .env("LOG_LEVEL", "info")
        .env("CLIENT_DEBUG_SESSION_POOL", "1");
    if use_uri {
        let uri = format!("anytls://{password}@{server_addr}?sni=example.com");
        client_cmd.args(["client", "-l", &client_addr, "-s", &uri]);
    } else {
        client_cmd.args(["client", "-l", &client_addr, "-s", &server_addr, "-p", password]);
    }
    let _client = ChildGuard(
        client_cmd
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("[{label}] failed to spawn client {:?}: {e}", client_bin)),
    );
    wait_tcp_ready(&client_addr).await;

    // 1. First stream via SOCKS5 (new session, pkt 1 + pkt 2 padding)
    println!("[{label}] step 1: socks5 stream 1");
    tokio::time::timeout(Duration::from_secs(10), socks5_echo(&client_addr, echo_addr, b"hello-socks5-stream-1"))
        .await
        .expect("step 1 timed out");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2. Second stream via SOCKS5 (reuses idle session + v2 SYNACK)
    println!("[{label}] step 2: socks5 stream 2 (16KB + reuse)");
    let large_payload: Vec<u8> = (0..16384).map(|i| (i % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(10), socks5_echo(&client_addr, echo_addr, &large_payload))
        .await
        .expect("step 2 timed out");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Third stream via HTTP CONNECT (also reuses session)
    println!("[{label}] step 3: http connect stream 3");
    tokio::time::timeout(Duration::from_secs(10), http_connect_echo(&client_addr, echo_addr, b"hello-http-connect-stream-3"))
        .await
        .expect("step 3 timed out");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 4. Fourth stream via SOCKS5 UDP ASSOCIATE + UoT v2 (reuses session!)
    println!("[{label}] step 4: socks5 UDP (UoT v2) stream 4");
    let udp_large: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
    tokio::time::timeout(
        Duration::from_secs(10),
        socks5_udp_echo(
            &client_addr,
            udp_echo_addr,
            &[b"hello-udp-uot-v2-pkt1", udp_large.as_slice()],
        ),
    )
    .await
    .expect("step 4 (UDP) timed out");
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 5. Fifth stream via SOCKS5h ATYP=0x03 domain ("localhost") -> remote DNS resolution
    println!("[{label}] step 5: socks5h domain (ATYP=0x03) stream 5");
    tokio::time::timeout(
        Duration::from_secs(10),
        socks5_domain_echo(&client_addr, "localhost", echo_addr.port(), b"hello-socks5h-remote-dns"),
    )
    .await
    .expect("step 5 (socks5h) timed out");

    println!("[PASS] {label} (SOCKS5 TCP + 16KB + HTTP CONNECT + UDP UoT v2 + SOCKS5h + session reuse)");
}

#[tokio::test]
async fn interop_rust_client_and_rust_server() {
    let rs = rust_unified_bin();
    run_pair_test("Rust <-> Rust (unified URI)", rs.clone(), rs, true).await;
}

#[tokio::test]
async fn interop_rust_client_and_go_server() {
    let go = go_unified_bin();
    assert!(go.exists(), "missing Go unified binary: {:?}", go);
    run_pair_test("Rust Client <-> Go Server (unified)", go, rust_unified_bin(), false).await;
}

#[tokio::test]
async fn interop_go_client_and_rust_server() {
    let go = go_unified_bin();
    assert!(go.exists(), "missing Go unified binary: {:?}", go);
    run_pair_test("Go Client <-> Rust Server (unified)", rust_unified_bin(), go, false).await;
}

#[tokio::test]
async fn interop_go_client_and_go_server() {
    let go = go_unified_bin();
    assert!(go.exists(), "missing Go unified binary: {:?}", go);
    run_pair_test("Go <-> Go (unified)", go.clone(), go, true).await;
}
