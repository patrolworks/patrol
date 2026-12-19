//! Deterministic loopback fake of the trace receiver for R6.3.2 tests (no external
//! network). It records every request and answers through a script; the default script emulates
//! the `patrol.v1` contract: `(project, repository, id)` idempotency with `200 {accepted,
//! duplicates}`, typed `400 conflict` for a divergent payload, static `/capabilities` and an
//! authenticated `/v1/preflight`.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const TOKEN: &str = "synthetic-bearer-fixture";

#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub at: Instant,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

pub enum Reply {
    Raw(Vec<u8>),
    /// Read the request, then close without a response (lost ack).
    Close,
    /// Wait, then send the inner reply.
    Delay(Duration, Box<Reply>),
}

pub type Script = Arc<dyn Fn(&Recorded, usize) -> Reply + Send + Sync>;

pub fn json_reply(status: u16, body: &str) -> Reply {
    Reply::Raw(
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )
}

pub const CAPABILITIES: &str = r#"{"schema":"tracepatrol.capabilities/1","service":"trace-receiver","protocol":"trace/1","schema_version":1,"capabilities":["trace.ingest.http.ndjson","trace.query.export","flow.stage.v1","flow.card_ref.v1","patrol.profile.v1"]}"#;

/// Contract emulation; `ready` controls the preflight answer.
pub fn contract_script(ready: Arc<AtomicBool>) -> Script {
    let seen: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    Arc::new(move |req: &Recorded, _n: usize| {
        if req.method == "GET" && req.path == "/capabilities" {
            return json_reply(200, CAPABILITIES);
        }
        if req.method == "GET" && req.path.starts_with("/v1/preflight?") {
            if req.header("authorization") != Some(&format!("Bearer {TOKEN}")) {
                return json_reply(401, r#"{"code":16,"message":"unauthorized"}"#);
            }
            let ready = ready.load(Ordering::SeqCst);
            return json_reply(
                200,
                &format!(
                    r#"{{"ready":{ready},"profile":"patrol.v1","capabilities":[],"pair_allowed":{ready},"metric_names_allowed":true}}"#
                ),
            );
        }
        if req.method == "POST" && req.path == "/v1/trace" {
            if req.header("authorization") != Some(&format!("Bearer {TOKEN}")) {
                return json_reply(401, r#"{"code":16,"message":"unauthorized"}"#);
            }
            let value: serde_json::Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => return json_reply(400, r#"{"code":3,"message":"invalid trace event"}"#),
            };
            let key = format!(
                "{}/{}/{}",
                value["project"].as_str().unwrap_or(""),
                value["repository"].as_str().unwrap_or(""),
                value["id"].as_str().unwrap_or("")
            );
            let mut map = seen.lock().unwrap();
            return match map.get(&key) {
                None => {
                    map.insert(key, req.body.clone());
                    json_reply(200, r#"{"accepted":1,"duplicates":0}"#)
                }
                Some(previous) if *previous == req.body => {
                    json_reply(200, r#"{"accepted":0,"duplicates":1}"#)
                }
                Some(_) => json_reply(
                    400,
                    r#"{"code":3,"message":"idempotency conflict","error":{"code":"conflict"}}"#,
                ),
            };
        }
        json_reply(404, r#"{"code":5,"message":"not found"}"#)
    })
}

pub struct FakeReceiver {
    pub addr: SocketAddr,
    pub requests: Arc<Mutex<Vec<Recorded>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeReceiver {
    pub fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut count = 0usize;
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(req) = read_request(&stream) {
                            thread_requests.lock().unwrap().push(req.clone());
                            let reply = script(&req, count);
                            count += 1;
                            send(stream, reply, &thread_stop);
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Self {
            addr,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    pub fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn snapshot(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }

    pub fn traces(&self) -> Vec<Recorded> {
        self.snapshot()
            .into_iter()
            .filter(|r| r.path == "/v1/trace")
            .collect()
    }

    /// Wait until at least `n` `/v1/trace` requests arrived.
    pub fn wait_traces(&self, n: usize, timeout: Duration) -> Vec<Recorded> {
        let started = Instant::now();
        loop {
            let traces = self.traces();
            if traces.len() >= n || started.elapsed() > timeout {
                return traces;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for FakeReceiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_request(mut stream: &TcpStream) -> Option<Recorded> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let path = first.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    let length = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(Recorded {
        method,
        path,
        headers,
        body,
        at: Instant::now(),
    })
}

fn send(mut stream: TcpStream, reply: Reply, stop: &AtomicBool) {
    match reply {
        Reply::Raw(bytes) => {
            let _ = stream.write_all(&bytes);
            let _ = stream.flush();
        }
        Reply::Close => {}
        Reply::Delay(wait, inner) => {
            let until = Instant::now() + wait;
            while Instant::now() < until && !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            send(stream, *inner, stop);
        }
    }
}

/// Validate one exported NDJSON line against the pinned `patrol.v1` receiver shape.
pub fn assert_closed_shape(line: &serde_json::Value, shape: &serde_json::Value) {
    let obj = line.as_object().expect("event object");
    let kind = obj["kind"].as_str().unwrap();
    let top: Vec<&str> = shape[if kind == "metric" {
        "top_level_metric"
    } else {
        "top_level_log"
    }]
    .as_array()
    .unwrap()
    .iter()
    .map(|v| v.as_str().unwrap())
    .collect();
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort();
    let mut expected = top.clone();
    expected.sort();
    assert_eq!(keys, expected, "top-level keys drift: {line}");
    assert_eq!(obj["schema"], "trace/1");
    let id = obj["id"].as_str().unwrap();
    assert!((1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit()));
    let attrs = obj["attributes"].as_object().unwrap();
    let required: Vec<&str> = shape["attributes_required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let optional: Vec<&str> = shape["attributes_optional"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for key in &required {
        assert!(attrs.contains_key(*key), "missing {key}: {line}");
    }
    for key in attrs.keys() {
        assert!(
            required.contains(&key.as_str()) || optional.contains(&key.as_str()),
            "attribute outside closed shape: {key}"
        );
    }
    assert_eq!(attrs["tracepatrol.profile"], shape["profile"]);
    assert_eq!(attrs["tracepatrol.visibility"], "public");
    let card_ref = attrs["tracepatrol.card_ref"].as_str().unwrap();
    assert!(card_ref.len() == 35 && card_ref.starts_with("cr-"));
    assert!(card_ref[3..]
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let run_id = attrs["tracepatrol.run_id"].as_str().unwrap();
    assert!(
        run_id.len() == 32
            && run_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let stages: Vec<&str> = shape["stage_enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(stages.contains(&attrs["tracepatrol.stage"].as_str().unwrap()));
    if kind == "metric" {
        let name = obj["metric_name"].as_str().unwrap();
        let unit = shape["metrics"][name]
            .as_str()
            .expect("allowed metric name");
        assert_eq!(obj["unit"], unit);
        assert_eq!(obj["instrument"], "gauge");
        assert!(obj["value"].is_u64());
        assert!(!obj.contains_key("temporality"));
    }
}

pub fn pinned_shape() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/trace/patrol_v1_receiver_shape.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
