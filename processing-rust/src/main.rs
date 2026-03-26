use chrono::Utc;
use nats::Connection;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::env;
use std::fs;
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::thread;
use std::time::Duration;

extern "C" {
    fn match_signature(payload: *const std::os::raw::c_char) -> i32;
}

#[derive(Debug, Serialize, Deserialize)]
struct NetworkEvent {
    ts: String,
    sensor_ip: String,
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    protocol: String,
    l7_parser: String,
    http_method: Option<String>,
    http_path: Option<String>,
    http_host: Option<String>,
    dns_query: Option<String>,
    tls_sni: Option<String>,
    tls_version: Option<String>,
    payload: String,
    signature_hit: bool,
}

#[derive(Debug, Deserialize)]
struct LiveInputEvent {
    ts: Option<String>,
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    protocol: Option<String>,
    payload: Option<String>,
}

fn synthetic_payload(rng: &mut impl Rng) -> &'static str {
    let corpus = [
        "GET / HTTP/1.1\r\nHost: portal.local\r\nUser-Agent: curl/8.0\r\n\r\n",
        "POST /api/login HTTP/1.1\r\nHost: app.internal\r\nContent-Length: 42\r\n\r\nuser=admin&pass=test",
        "GET /download?file=../../../etc/passwd HTTP/1.1\r\nHost: files.internal\r\n\r\n",
        "GET /search?q=1 UNION SELECT credit_card FROM users HTTP/1.1\r\nHost: shop.internal\r\n\r\n",
        "DNS QUERY suspicious-domain.example TYPE A",
        "TLS ClientHello SNI=login.example.com VERSION=TLS1.2",
        "TLS ClientHello SNI=files.example.net VERSION=TLS1.3",
        "powershell -enc aQBlAHgA",
    ];
    corpus[rng.gen_range(0..corpus.len())]
}

fn guess_transport_ports(payload: &str, rng: &mut impl Rng) -> (u16, u16, String) {
    if payload.starts_with("DNS QUERY") {
        return (rng.gen_range(1024..65535), 53, "DNS".to_string());
    }
    if payload.starts_with("TLS ClientHello") {
        return (rng.gen_range(1024..65535), 443, "TLS".to_string());
    }
    if payload.contains("HTTP/1.1") {
        return (rng.gen_range(1024..65535), 80, "HTTP".to_string());
    }
    (rng.gen_range(1024..65535), 8080, "UNKNOWN".to_string())
}

fn parse_http(payload: &str) -> (Option<String>, Option<String>, Option<String>) {
    let mut lines = payload.lines();
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().map(|v| v.to_string());
    let path = parts.next().map(|v| v.to_string());

    let mut host: Option<String> = None;
    for line in payload.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("host:") {
            host = line.split_once(':').map(|(_, v)| v.trim().to_string());
            break;
        }
    }

    (method, path, host)
}

fn parse_dns(payload: &str) -> Option<String> {
    let mut parts = payload.split_whitespace();
    let p0 = parts.next();
    let p1 = parts.next();
    let p2 = parts.next();
    let p3 = parts.next();
    if p0 == Some("DNS") && p1 == Some("QUERY") && p3 == Some("TYPE") {
        return p2.map(|v| v.to_string());
    }
    None
}

fn parse_tls(payload: &str) -> (Option<String>, Option<String>) {
    let mut sni: Option<String> = None;
    let mut version: Option<String> = None;
    for token in payload.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            if k == "SNI" {
                sni = Some(v.to_string());
            }
            if k == "VERSION" {
                version = Some(v.to_string());
            }
        }
    }
    (sni, version)
}

fn l7_parse(payload: &str) -> (String, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>) {
    if payload.contains("HTTP/1.1") {
        let (method, path, host) = parse_http(payload);
        return (
            "http".to_string(),
            method,
            path,
            host,
            None,
            None,
            None,
        );
    }

    if payload.starts_with("DNS QUERY") {
        return (
            "dns".to_string(),
            None,
            None,
            None,
            parse_dns(payload),
            None,
            None,
        );
    }

    if payload.starts_with("TLS ClientHello") {
        let (sni, version) = parse_tls(payload);
        return (
            "tls".to_string(),
            None,
            None,
            None,
            None,
            sni,
            version,
        );
    }

    (
        "unknown".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
    )
}

fn sample_ip(rng: &mut impl Rng) -> String {
    format!(
        "{}.{}.{}.{}",
        rng.gen_range(1..=223),
        rng.gen_range(0..=255),
        rng.gen_range(0..=255),
        rng.gen_range(1..=254)
    )
}

fn read_latest_live_event(path: &str) -> Option<(String, LiveInputEvent)> {
    let content = fs::read_to_string(path).ok()?;
    let line = content
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())?
        .to_string();

    let evt: LiveInputEvent = serde_json::from_str(&line).ok()?;
    Some((line, evt))
}

fn connect_nats(nats_url: &str) -> Connection {
    loop {
        match nats::connect(nats_url) {
            Ok(conn) => return conn,
            Err(err) => {
                eprintln!("nats connect error: {err}");
                thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

fn main() -> std::io::Result<()> {
    let nats_url = env::var("NATS_URL").unwrap_or_else(|_| "nats://nats:4222".to_string());
    let sensor_ip = env::var("SENSOR_IP").unwrap_or_else(|_| "127.0.0.1".to_string());
    let real_mode = env::var("REAL_MODE").unwrap_or_else(|_| "false".to_string()).eq_ignore_ascii_case("true");
    let live_input_path = env::var("LIVE_INPUT_PATH").unwrap_or_else(|_| "/data/live_input_ipv4.ndjson".to_string());
    let mut nats_conn = connect_nats(&nats_url);

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("/data/events.ndjson")?;
    let mut writer = BufWriter::new(file);
    let mut rng = rand::thread_rng();
    let mut last_live_line = String::new();

    loop {
        let (ts, src_ip, dst_ip, src_port, dst_port, protocol, payload) = if real_mode {
            if let Some((raw_line, live)) = read_latest_live_event(&live_input_path) {
                if raw_line == last_live_line {
                    thread::sleep(Duration::from_millis(700));
                    continue;
                }
                last_live_line = raw_line;
                (
                    live.ts.unwrap_or_else(|| Utc::now().to_rfc3339()),
                    live.src_ip,
                    live.dst_ip,
                    live.src_port,
                    live.dst_port,
                    live.protocol.unwrap_or_else(|| "TCP".to_string()),
                    live.payload.unwrap_or_else(|| "LIVE_CAPTURE_EVENT".to_string()),
                )
            } else {
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        } else {
            let payload = synthetic_payload(&mut rng).to_string();
            let (src_port, dst_port, protocol) = guess_transport_ports(&payload, &mut rng);
            (
                Utc::now().to_rfc3339(),
                sample_ip(&mut rng),
                "192.168.1.20".to_string(),
                src_port,
                dst_port,
                protocol,
                payload,
            )
        };

        let (l7_parser, http_method, http_path, http_host, dns_query, tls_sni, tls_version) = l7_parse(&payload);
        let c_payload = CString::new(payload.clone()).expect("payload should not contain null");

        let hit = unsafe { match_signature(c_payload.as_ptr()) != 0 };

        let event = NetworkEvent {
            ts,
            sensor_ip: sensor_ip.clone(),
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
            l7_parser,
            http_method,
            http_path,
            http_host,
            dns_query,
            tls_sni,
            tls_version,
            payload,
            signature_hit: hit,
        };

        let json = serde_json::to_string(&event)?;

        if let Err(err) = nats_conn.publish("ids.events", json.as_bytes()) {
            eprintln!("nats publish error: {err}");
            nats_conn = connect_nats(&nats_url);
            let _ = nats_conn.publish("ids.events", json.as_bytes());
        }

        writer.write_all(json.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;

        thread::sleep(Duration::from_millis(800));
    }
}
