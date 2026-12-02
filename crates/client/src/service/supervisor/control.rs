//! Bounded newline JSON IPC; handlers pass work to the single supervisor loop.
use crate::paths::Paths;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tunnel_protocol::{read_json_line, write_json_line};

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Request {
    Start { tunnel_id: String },
    Status,
}
#[derive(Deserialize, Serialize)]
pub(crate) struct Status {
    pub(crate) version: String,
    pub(crate) exe: PathBuf,
    pub(crate) pid: u32,
    pub(crate) shares: Vec<Share>,
}
#[derive(Deserialize, Serialize)]
pub(crate) struct Share {
    pub(crate) tunnel_id: String,
    pub(crate) runtime_dir: PathBuf,
    pub(crate) pid: Option<u32>,
    pub(crate) replaced: bool,
    pub(crate) removing: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Response {
    Started,
    Status { status: Status },
    Error { message: String },
}
pub(super) struct Work {
    pub(super) request: Request,
    pub(super) reply: oneshot::Sender<Response>,
}

pub(super) async fn serve(listener: UnixListener, tx: mpsc::Sender<Work>) {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    while let Ok((stream, _)) = listener.accept().await {
        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
        let tx = tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                let (rd, mut wr) = stream.into_split();
                let request = read_json_line::<_, Request>(&mut BufReader::new(rd), &mut String::new())
                    .await?
                    .context("empty request")?;
                let (reply, rx) = oneshot::channel();
                tx.try_send(Work { request, reply }).map_err(|_| anyhow::anyhow!("service busy"))?;
                let response = rx.await?;
                write_json_line(&mut wr, &response).await?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
        });
    }
}
async fn call(socket: &std::path::Path, request: &Request) -> anyhow::Result<Response> {
    tokio::time::timeout(Duration::from_millis(750), async {
        let mut stream = UnixStream::connect(socket).await?;
        write_json_line(&mut stream, request).await?;
        read_json_line(&mut BufReader::new(stream), &mut String::new()).await?.context("service closed socket")
    })
    .await
    .context("service did not answer")?
}
fn sockets(root: &Paths, explicit: bool, user_runtime: Option<PathBuf>) -> Vec<PathBuf> {
    let mut sockets = vec![root.dir.join("service.sock")];
    if !explicit && let Some(runtime) = user_runtime {
        let socket = runtime.join("tunnel/service.sock");
        if !sockets.contains(&socket) {
            sockets.push(socket);
        }
    }
    sockets
}
async fn discover(root: &Paths, request: Request) -> Option<Response> {
    let explicit = crate::paths::explicit_state_dir().ok()?.is_some();
    discover_at(root, request, explicit, crate::paths::user_runtime_dir()).await
}
async fn discover_at(
    root: &Paths,
    request: Request,
    explicit: bool,
    user_runtime: Option<PathBuf>,
) -> Option<Response> {
    for socket in sockets(root, explicit, user_runtime) {
        if let Ok(response) = call(&socket, &request).await
            && !matches!(response, Response::Error { .. })
        {
            return Some(response);
        }
    }
    None
}
pub(crate) async fn request_start(root: &Paths, id: &str) -> bool {
    matches!(discover(root, Request::Start { tunnel_id: id.into() }).await, Some(Response::Started))
}
pub(crate) async fn status(root: &Paths) -> Option<Status> {
    match discover(root, Request::Status).await? {
        Response::Status { status } => Some(status),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_socket_discovery_preserves_explicit_isolation_and_cli_order() {
        let root = Paths::at("/tmp/tunnel-1000".into());
        let runtime = Some(PathBuf::from("/run/user/1000"));
        assert_eq!(
            sockets(&root, false, runtime.clone()),
            vec![PathBuf::from("/tmp/tunnel-1000/service.sock"), PathBuf::from("/run/user/1000/tunnel/service.sock"),]
        );
        assert_eq!(sockets(&root, true, runtime), vec![PathBuf::from("/tmp/tunnel-1000/service.sock")]);
        assert_eq!(sockets(&root, false, None).len(), 1);
    }
    #[tokio::test]
    async fn service_start_discovers_manager_socket_after_current_root_fails() {
        let dir = std::env::temp_dir().join(format!("tn-control-{:x}", rand::random::<u32>()));
        let root = Paths::at(dir.join("cli"));
        let user_runtime = dir.join("manager");
        std::fs::create_dir_all(&root.dir).unwrap();
        std::fs::create_dir_all(user_runtime.join("tunnel")).unwrap();
        let current = UnixListener::bind(root.dir.join("service.sock")).unwrap();
        let fallback = UnixListener::bind(user_runtime.join("tunnel/service.sock")).unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = current.accept().await.unwrap();
            let _: Request =
                read_json_line(&mut BufReader::new(&mut stream), &mut String::new()).await.unwrap().unwrap();
            write_json_line(&mut stream, &Response::Error { message: "unavailable".into() }).await.unwrap();
            let (mut stream, _) = fallback.accept().await.unwrap();
            let request: Request =
                read_json_line(&mut BufReader::new(&mut stream), &mut String::new()).await.unwrap().unwrap();
            assert!(matches!(request, Request::Start { tunnel_id } if tunnel_id == "abcdefghij"));
            write_json_line(&mut stream, &Response::Started).await.unwrap();
        });
        assert!(matches!(
            discover_at(&root, Request::Start { tunnel_id: "abcdefghij".into() }, false, Some(user_runtime)).await,
            Some(Response::Started)
        ));
        peer.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
