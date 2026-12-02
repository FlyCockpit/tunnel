//! A local API and real WebSocket/Yamux peer; no tunnel-server dependency.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tunnel_protocol::{ClientMsg, CloseReason, IceConfig, ServerMsg, mux, read_json_line, write_json_line, ws_bridge};

#[derive(Default)]
pub struct Data {
    tunnels: BTreeMap<String, Tunnel>,
    next: u32,
    pub link_ttls: Vec<u64>,
    pub sessions: BTreeMap<String, u32>,
    pub fail_delete: bool,
    pub patches: usize,
    pub create_ttl: Option<u64>,
    gate: Option<(String, String, Arc<Gate>)>,
}

#[derive(Default)]
pub struct Gate {
    entered: Notify,
    release: Notify,
}

impl Gate {
    pub async fn entered(&self) {
        tokio::time::timeout(Duration::from_secs(20), self.entered.notified()).await.expect("request not received");
    }
    pub fn release(&self) {
        self.release.notify_one();
    }
}

struct Tunnel {
    body: Value,
    links: Vec<Value>,
    end: watch::Sender<Option<CloseReason>>,
}

pub struct Server {
    pub api: String,
    pub ws: String,
    pub data: Arc<Mutex<Data>>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let data = Arc::new(Mutex::new(Data::default()));
        let state = data.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let data = state.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, data).await;
                });
            }
        });
        Self { api: format!("http://{addr}"), ws: format!("ws://{addr}"), data, task }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.data.lock().unwrap().tunnels.contains_key(id)
    }
    pub fn pause(&self, method: &str, path: &str) -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        self.data.lock().unwrap().gate = Some((method.into(), path.into(), gate.clone()));
        gate
    }
    pub fn count(&self) -> usize {
        self.data.lock().unwrap().tunnels.len()
    }
    pub fn rename(&self, id: &str, name: &str) {
        self.data.lock().unwrap().tunnels.get_mut(id).unwrap().body["name"] = name.into();
    }
    pub fn replace(&self, id: &str) {
        self.data.lock().unwrap().tunnels.get(id).unwrap().end.send_replace(Some(CloseReason::Replaced));
    }
    pub fn expire(&self, id: &str) {
        let mut data = self.data.lock().unwrap();
        let tunnel = data.tunnels.get_mut(id).unwrap();
        tunnel.body["expires_at"] = (now() - 1).into();
        tunnel.body["expired"] = true.into();
        tunnel.end.send_replace(Some(CloseReason::Expired));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

async fn serve(mut stream: TcpStream, data: Arc<Mutex<Data>>) -> anyhow::Result<()> {
    let mut peek = [0u8; 1024];
    let n = stream.peek(&mut peek).await?;
    if String::from_utf8_lossy(&peek[..n]).starts_with("GET /v1/connect") {
        return session(stream, data).await;
    }
    let (method, path, body) = {
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let mut words = line.split_whitespace();
        let method = words.next().unwrap_or("").to_string();
        let path = words.next().unwrap_or("").to_string();
        let mut len = 0;
        loop {
            line.clear();
            if reader.read_line(&mut line).await? == 0 || line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                len = value.trim().parse::<usize>()?;
            }
        }
        let mut bytes = vec![0; len];
        reader.read_exact(&mut bytes).await?;
        (method, path, serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null))
    };
    let gate = {
        let mut data = data.lock().unwrap();
        if data.gate.as_ref().is_some_and(|(m, p, _)| *m == method && *p == path) {
            data.gate.take().map(|(_, _, gate)| gate)
        } else {
            None
        }
    };
    if let Some(gate) = gate {
        gate.entered.notify_one();
        gate.release.notified().await;
    }
    let (code, response) = route(&mut data.lock().unwrap(), &method, &path, body);
    let body = if code == 204 { String::new() } else { response.to_string() };
    stream.write_all(format!("HTTP/1.1 {code} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await?;
    Ok(())
}

fn route(data: &mut Data, method: &str, path: &str, body: Value) -> (u16, Value) {
    if method == "PATCH" {
        data.patches += 1;
    }
    if path == "/v1/server" {
        return (200, json!({"ui_origin":"https://ui.example.com"}));
    }
    if method == "POST" && path == "/v1/tunnels" {
        data.next += 1;
        let id = format!("a{:09}", data.next);
        let expiry = if body["never_expires"] == true {
            253_402_300_799
        } else {
            now() + data.create_ttl.unwrap_or_else(|| body["ttl_s"].as_u64().unwrap())
        };
        let token = format!("tntun_{id}");
        let info = json!({"expired":false,"expires_at":expiry,"access":body["access"],"name":body["name"]});
        data.tunnels.insert(id.clone(), Tunnel { body: info, links: Vec::new(), end: watch::channel(None).0 });
        return (200, json!({"id":id,"expires_at":expiry,"tunnel_token":token}));
    }
    if method == "DELETE" && path.starts_with("/v1/access-links/") {
        let id = path.rsplit('/').next().unwrap();
        for tunnel in data.tunnels.values_mut() {
            tunnel.links.retain(|l| l["id"] != id);
        }
        return (204, Value::Null);
    }
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    if parts.len() < 3 || parts[..2] != ["v1", "tunnels"] {
        return (404, Value::Null);
    }
    let id = parts[2];
    if method == "DELETE" {
        if data.fail_delete {
            return (500, Value::Null);
        }
        if let Some(tunnel) = data.tunnels.remove(id) {
            tunnel.end.send_replace(Some(CloseReason::Deleted));
        }
        return (204, Value::Null);
    }
    let Some(tunnel) = data.tunnels.get_mut(id) else { return (404, Value::Null) };
    if parts.len() == 3 {
        if method == "PATCH" {
            for key in ["name", "access"] {
                if let Some(value) = body.get(key) {
                    tunnel.body[key] = value.clone();
                }
            }
        }
        return (200, tunnel.body.clone());
    }
    if method == "GET" {
        return (200, json!({"links":tunnel.links}));
    }
    let ttl = body["ttl_s"].as_u64().unwrap();
    data.link_ttls.push(ttl);
    let link_id = format!("link-{id}-{}", tunnel.links.len());
    let expiry = now() + ttl;
    tunnel.links.push(json!({"id":link_id,"label":body["label"],"single_use":body["single_use"],
        "used_at":null,"created_at":now(),"expires_at":expiry}));
    (200, json!({"id":link_id,"url":format!("https://preview.example.com/{link_id}"),"expires_at":expiry}))
}

// The handshake callback's error type is tungstenite's.
#[allow(clippy::result_large_err)]
async fn session(stream: TcpStream, data: Arc<Mutex<Data>>) -> anyhow::Result<()> {
    let token = Arc::new(Mutex::new(String::new()));
    let captured = token.clone();
    let ws = tokio_tungstenite::accept_hdr_async(
        stream,
        move |req: &tokio_tungstenite::tungstenite::handshake::server::Request, response| {
            *captured.lock().unwrap() = req.headers().get("authorization").unwrap().to_str().unwrap().to_string();
            Ok(response)
        },
    )
    .await?;
    let id = token.lock().unwrap().strip_prefix("Bearer tntun_").unwrap().to_string();
    let mut end = {
        let mut data = data.lock().unwrap();
        *data.sessions.entry(id.clone()).or_default() += 1;
        data.tunnels.get(&id).ok_or_else(|| anyhow::anyhow!("deleted"))?.end.subscribe()
    };
    let (io, pump) = ws_bridge::bridge(ws, Duration::from_secs(25));
    struct Abort(tokio::task::JoinHandle<()>);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _pump = Abort(pump);
    let mut mux = mux::Session::new_server(io);
    let control = mux.next().await.unwrap();
    let (rd, mut wr) = tokio::io::split(control);
    let mut rd = BufReader::new(rd);
    let mut buf = String::new();
    let Some(ClientMsg::Hello { ports, .. }) = read_json_line(&mut rd, &mut buf).await? else {
        anyhow::bail!("hello");
    };
    write_json_line(
        &mut wr,
        &ServerMsg::Welcome {
            tunnel_id: id.clone(),
            host_template: format!("{{port}}-{id}.preview.example.com"),
            max_ports: 32,
            ports,
            webrtc: true,
        },
    )
    .await?;
    loop {
        let msg = tokio::select! {
            result = read_json_line::<_, ClientMsg>(&mut rd, &mut buf) => result?,
            _ = end.changed() => {
                let reason = *end.borrow();
                if let Some(reason) = reason { write_json_line(&mut wr, &ServerMsg::Close { reason }).await?; }
                tokio::time::sleep(Duration::from_millis(100)).await;
                return Ok(());
            }
        };
        let (id, ice) = match msg {
            Some(ClientMsg::Expose { id, .. } | ClientMsg::Unexpose { id, .. }) => (id, None),
            Some(ClientMsg::IceRequest { id }) => {
                (id, Some(IceConfig { ice_servers: Vec::new(), expires_at: now() + 86400, ttl_s: 86400 }))
            }
            None => return Ok(()),
            _ => anyhow::bail!("unexpected Hello"),
        };
        write_json_line(&mut wr, &ServerMsg::Reply { id, ok: true, error: None, ice }).await?;
    }
}
