//! `secrets-chad serve`: the Unix socket, the HTTP server and the thread that fetches.

use std::convert::Infallible;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener as StdListener, UnixStream as StdStream};
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{ACCEPT, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, TRANSFER_ENCODING};
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::UnixStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use zeroize::Zeroizing;

use crate::error::Failure;
use crate::serve::{self, Begin, Cache, Entry, Head, Next, Outcome, Peers, Reply};

const MAX_CONNECTIONS: u32 = 64;
const HEAD_BYTES: usize = 8 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_WAIT: Duration = Duration::from_secs(10);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(20);
const GRACE: Duration = Duration::from_secs(2);

pub trait Monotonic: Copy + Send + Sync + 'static {
    fn millis(&self) -> u64;
}

#[derive(Clone, Copy)]
pub struct Since {
    start: Instant,
    speed: u32,
}

impl Since {
    pub fn now() -> Self {
        Self { start: Instant::now(), speed: crate::adapters::speed() }
    }
}

impl Monotonic for Since {
    fn millis(&self) -> u64 {
        u64::try_from(self.start.elapsed().saturating_mul(self.speed).as_millis()).unwrap_or(u64::MAX)
    }
}

/// A response body that clears its bytes when dropped.
#[derive(Default)]
pub struct Body {
    bytes: Zeroizing<Vec<u8>>,
    at: usize,
}

impl bytes::Buf for Body {
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    fn advance(&mut self, n: usize) {
        self.at = self.at.saturating_add(n).min(self.bytes.len());
    }
}

/// The group of the socket: its ID and who is in it.
pub fn group(spec: &str) -> Result<serve::Group, Failure> {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    serve::group(spec, &read("/etc/group"), &read("/etc/passwd"))
        .ok_or_else(|| Failure::new(2, format!("no group {spec}: give a group name or a numeric group ID")))
}

/// A listening socket at `path`, readable only by this user, or by this user and `gid`. Returns this user's ID.
pub fn bind(path: &Path, gid: Option<u32>) -> Result<(StdListener, u32), Failure> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or_else(|| Failure::new(2, format!("{} names no file", path.display())))?;
    let dir = std::fs::metadata(parent)
        .ok()
        .filter(std::fs::Metadata::is_dir)
        .ok_or_else(|| Failure::new(2, format!("{} is not a directory", parent.display())))?;
    let euid = effective_uid()?;
    if !serve::safe_parent(dir.mode(), dir.uid(), euid) {
        return Err(Failure::new(
            2,
            format!(
                "{} must belong to this user or root, and only its owner may write it: put the socket in such a directory",
                parent.display()
            ),
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            if StdStream::connect(path).is_ok() {
                return Err(Failure::new(2, format!("another server listens on {}", path.display())));
            }
        }
        Ok(_) => return Err(Failure::new(2, format!("{} exists and is not a socket", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Failure::new(1, format!("cannot read {}", path.display()))),
    }
    let scratch = Scratch::create(parent.join(format!(".{}.{}", name.to_string_lossy(), std::process::id())))?;
    let staged = scratch.0.join("s");
    let listener =
        StdListener::bind(&staged).map_err(|_| Failure::new(1, format!("cannot listen on {}", path.display())))?;
    restrict(&staged, gid)?;
    listener.set_nonblocking(true).map_err(|_| Failure::new(1, "cannot configure the socket"))?;
    std::fs::rename(&staged, path).map_err(|_| Failure::new(1, format!("cannot listen on {}", path.display())))?;
    Ok((listener, euid))
}

/// The effective user ID of this process, as the kernel reports it for one end of a socket pair.
fn effective_uid() -> Result<u32, Failure> {
    let failed = |_| Failure::new(1, "cannot read the user of this process");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_io().build().map_err(failed)?;
    runtime.block_on(async { Ok(UnixStream::pair().map_err(failed)?.0.peer_cred().map_err(failed)?.uid()) })
}

/// A private directory next to the socket, where it is bound and given its mode before it moves into place.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn create(dir: std::path::PathBuf) -> Result<Self, Failure> {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| Failure::new(1, format!("cannot create {}", dir.display())))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_file(self.0.join("s")).ok();
        std::fs::remove_dir(&self.0).ok();
    }
}

fn restrict(path: &Path, gid: Option<u32>) -> Result<(), Failure> {
    let mode = |m: u32| std::fs::set_permissions(path, std::fs::Permissions::from_mode(m));
    mode(0o600).map_err(|_| Failure::new(1, "cannot set the mode of the socket"))?;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(path, None, Some(gid))
            .map_err(|_| Failure::new(1, format!("cannot give the socket to group {gid}: is this user in it?")))?;
        mode(0o660).map_err(|_| Failure::new(1, "cannot set the mode of the socket"))?;
    }
    Ok(())
}

fn remove(path: &Path) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        std::fs::remove_file(path).ok();
    }
}

struct Shared {
    cache: Mutex<Cache>,
    generation: watch::Sender<u64>,
    stop: Notify,
}

impl Shared {
    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Local<C> {
    shared: Arc<Shared>,
    want: mpsc::Sender<()>,
    peers: Peers,
    ttl: u64,
    clock: C,
}

/// Serves until a signal, or until a fetch fails in a way that serving cannot outlive. Fetches run on this thread.
pub fn run<C: Monotonic>(
    listener: StdListener,
    path: &Path,
    peers: Peers,
    ttl_seconds: u64,
    clock: C,
    mut fetch: impl FnMut() -> Result<Vec<Entry>, Failure>,
) -> Result<u8, Failure> {
    let shared =
        Arc::new(Shared { cache: Mutex::new(Cache::starting()), generation: watch::channel(0).0, stop: Notify::new() });
    let (want, wanted) = mpsc::channel();
    let ttl = ttl_seconds.saturating_mul(1000);
    let local = Local { shared: Arc::clone(&shared), want, peers, ttl, clock };
    std::thread::scope(|scope| {
        let thread = scope.spawn(move || {
            let served = server(listener, local);
            remove(path);
            served
        });
        let mut stopped = None;
        loop {
            let (outcome, failure) = match fetch() {
                Ok(entries) => (Outcome::Fetched(entries), None),
                Err(failure) => (Outcome::Failed(failure.code), Some(failure)),
            };
            let next = shared.cache().apply(clock.millis(), outcome);
            shared.generation.send_modify(|g| *g = g.wrapping_add(1));
            if let Next::Stop(_) = next {
                stopped = failure;
                shared.stop.notify_one();
                break;
            }
            if wanted.recv().is_err() {
                break;
            }
        }
        let ended = thread.join().unwrap_or_else(|_| Err(Failure::new(1, "the server stopped")));
        match stopped {
            Some(failure) => Err(failure),
            None => ended.map(|()| 0),
        }
    })
}

fn server<C: Monotonic>(listener: StdListener, local: Local<C>) -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Failure::new(1, "cannot start the server"))?;
    runtime.block_on(accept(listener, Arc::new(local)))
}

async fn accept<C: Monotonic>(listener: StdListener, local: Arc<Local<C>>) -> Result<(), Failure> {
    use tokio::signal::unix::{SignalKind, signal};
    let failed = |_| Failure::new(1, "cannot start the server");
    let listener = tokio::net::UnixListener::from_std(listener).map_err(failed)?;
    let mut term = signal(SignalKind::terminate()).map_err(failed)?;
    let mut int = signal(SignalKind::interrupt()).map_err(failed)?;
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            () = local.shared.stop.notified() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else { continue };
                tokio::spawn(connection(stream, Arc::clone(&local), slot));
            }
        }
    }
    drop(listener);
    tokio::time::timeout(GRACE, slots.acquire_many(MAX_CONNECTIONS)).await.ok();
    Ok(())
}

async fn connection<C: Monotonic>(stream: UnixStream, local: Arc<Local<C>>, _slot: OwnedSemaphorePermit) {
    let Ok(peer) = stream.peer_cred() else { return };
    let allowed = local.peers.allows(peer.uid(), peer.gid());
    let service = hyper::service::service_fn(|request: Request<Incoming>| {
        let local = Arc::clone(&local);
        async move {
            let reply =
                if allowed { handle(&local, &request).await } else { response(serve::refused(serve::Refusal::Peer)) };
            Ok::<_, Infallible>(reply)
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT)
        .max_buf_size(HEAD_BYTES)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service);
    tokio::time::timeout(CONNECTION_TIMEOUT, conn).await.ok();
}

async fn handle<C: Monotonic>(local: &Local<C>, request: &Request<Incoming>) -> Response<Full<Body>> {
    let headers = request.headers();
    let body = headers.contains_key(TRANSFER_ENCODING) || headers.get(CONTENT_LENGTH).is_some_and(|v| v != "0");
    let head = Head {
        method: request.method().as_str(),
        path: request.uri().path(),
        query: request.uri().query(),
        accept: headers.get(ACCEPT).and_then(|v| v.to_str().ok()),
        body,
    };
    let reply = match serve::route(&head) {
        Err(refusal) => serve::refused(refusal),
        Ok(route) => {
            current(local).await;
            let cache = local.shared.cache();
            serve::answer(&route, cache.view(local.clock.millis(), local.ttl))
        }
    };
    response(reply)
}

/// Waits for a fetch when the cache is older than the TTL, or for one that runs.
async fn current<C: Monotonic>(local: &Local<C>) {
    let mut generation = local.shared.generation.subscribe();
    let seen = *generation.borrow_and_update();
    let begin = local.shared.cache().begin(local.clock.millis(), local.ttl);
    if begin == Begin::Answer {
        return;
    }
    if begin == Begin::Fetch && local.want.send(()).is_err() {
        return;
    }
    tokio::time::timeout(FETCH_WAIT, generation.wait_for(|g| *g != seen)).await.ok();
}

fn response(reply: Reply) -> Response<Full<Body>> {
    let Reply { status, content_type, headers, body } = reply;
    let mut response = Response::new(Full::new(Body { bytes: body, at: 0 }));
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    let map = response.headers_mut();
    map.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    map.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::try_from(value)) {
            map.insert(name, value);
        }
    }
    response
}
