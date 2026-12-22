//! nazelo-guest-agent — Minimal vsock agent for Firecracker microVMs.
//!
//! Listens on AF_VSOCK port 1024 (CID_ANY), reads a single JSON request
//! per connection, executes the command, and writes back a JSON response.
//!
//! Protocol (one JSON object per connection, newline-terminated):
//!
//! Request:
//! ```json
//! {"token": "<hex>", "command": ["echo", "hello"], "env": {"KEY": "VAL"}, "cwd": "/"}
//! ```
//!
//! Response:
//! ```json
//! {"exit_code": 0, "stdout": "hello\n", "stderr": ""}
//! ```
//!
//! The host is the CLIENT of this agent (it connects to CID 3, port 1024). The
//! `token` authenticates THAT caller: a per-run capability the host provisions on
//! the kernel command line (`nazelo_agent_token=<hex>`) and echoes in every
//! request. The agent refuses any request whose token does not match, and fails
//! closed — refusing every request — when none was provisioned. This keeps the
//! agent a per-run channel, never a general host API a stray host process could
//! drive by reaching the per-run UDS.
//!
//! The agent runs as PID 1 (or under an init) inside the Firecracker guest.
//! It is compiled as a static musl binary (~500KB) for portability.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::{size_of, zeroed};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::time::Duration;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// vsock port the host-side FirecrackerOTBackend expects.
const VSOCK_PORT: u32 = 1024;

/// The host's context id. A guest dialling it on port P reaches the host-side
/// Unix socket `<vsock uds>_<P>`, where naZelo serves the service door for P.
const VMADDR_CID_HOST: u32 = 2;

/// Default cap (per stream) when the host does not send `max_output_bytes`.
/// Mirrors the host `_MAX_OUTPUT_BYTES` (10 MiB) so a runaway command cannot
/// balloon the guest's memory before the host ever reads a byte.
const DEFAULT_MAX_OUTPUT_BYTES: usize = 10 * 1024 * 1024;

/// Where the interception authority is written for the workload. The rootfs is
/// mounted read-only on purpose, so this lives on a tmpfs the agent mounts —
/// the authority is per RUN and must not survive it on any disk.
const CA_DIR: &str = "/tmp";
const CA_PATH: &str = "/tmp/nazelo-proxy-ca.pem";

/// The variables a client reads to find an extra authority. Set only when the
/// caller has not set them: an explicit value from the host is a decision, and
/// silently replacing it would police a run the caller thought it controlled.
const CA_ENV_VARS: [&str; 4] = [
    "SSL_CERT_FILE",        // OpenSSL, Python's ssl
    "REQUESTS_CA_BUNDLE",   // requests
    "CURL_CA_BUNDLE",       // curl
    "NODE_EXTRA_CA_CERTS",  // node
];

#[derive(Debug, Deserialize)]
struct ExecRequest {
    /// Per-run capability token authenticating the host caller. Verified against
    /// the token provisioned on the kernel cmdline before anything is executed.
    #[serde(default)]
    token: Option<String>,
    command: Vec<String>,
    #[serde(default)]
    env: HashMap<String, String>,
    #[serde(default = "default_cwd")]
    cwd: String,
    /// Per-stream output cap. `None` → [`DEFAULT_MAX_OUTPUT_BYTES`].
    #[serde(default)]
    max_output_bytes: Option<u64>,
    /// The L7 proxy's interception authority, PEM, when the host terminates
    /// TLS for this run. Installed for the workload before it starts; without
    /// it the workload rejects the proxy's certificate and the request leaves
    /// encrypted, which the sandbox would then have to report as unpoliced.
    #[serde(default)]
    ca_pem: Option<String>,
    /// Host services to make reachable at `127.0.0.1:<port>` in the guest for
    /// this run. Each connection is relayed over vsock to the host, which has
    /// opened a door for exactly these ports.
    #[serde(default)]
    services: Vec<u16>,
}

fn default_cwd() -> String {
    "/".to_string()
}

/// The per-run capability token the host provisioned on the kernel command line
/// (`nazelo_agent_token=<hex>`), or `None` when the cmdline carries none — in
/// which case the agent fails closed and refuses every request.
fn provisioned_token() -> Option<String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok()?;
    cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("nazelo_agent_token="))
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string())
}

/// Constant-time equality. The token is a secret, so a comparison that returns
/// early on the first differing byte would leak how much of it matched.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Whether *req* carries the expected capability token. Fail-closed: a `None`
/// expected token (nothing provisioned) authorises nothing, and a request with
/// no token never matches.
fn is_authorized(req: &ExecRequest, expected: &Option<String>) -> bool {
    match expected {
        Some(exp) => req
            .token
            .as_deref()
            .map(|t| ct_eq(t.as_bytes(), exp.as_bytes()))
            .unwrap_or(false),
        None => false,
    }
}

#[derive(Debug, Serialize)]
struct ExecResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
    /// True when stdout OR stderr crossed the cap (the command was killed and
    /// the captured output is a prefix). The host surfaces this as
    /// `ExecutionResult.truncated`.
    #[serde(default)]
    truncated: bool,
    /// The ports whose doors this agent opened for the run. The host reads it
    /// to tell an agent that predates service doors — which ignores the
    /// request's `services` — from one that opened them.
    #[serde(default)]
    doors: Vec<u16>,
}

/// Drain *stream* into a buffer capped at *cap* bytes. Excess is discarded (so
/// the child cannot block on a full pipe), and the FIRST overflow signals
/// *overflow* and SIGKILLs *pid* — bounding both guest memory and runtime rather
/// than buffering an unbounded `Command::output()`.
fn drain_capped(mut stream: impl Read, cap: usize, overflow: &AtomicBool, pid: i32) -> (Vec<u8>, bool) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 65536];
    let mut truncated = false;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let room = cap.saturating_sub(buf.len());
                if room > 0 {
                    let take = n.min(room);
                    buf.extend_from_slice(&chunk[..take]);
                }
                if n > room {
                    truncated = true;
                    // Kill the child ONCE, the moment either stream overflows.
                    if !overflow.swap(true, Ordering::SeqCst) {
                        unsafe {
                            libc::kill(pid, libc::SIGKILL);
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    (buf, truncated)
}

/// Write *pem* where the workload can find it, and return that path.
///
/// The rootfs is read-only by design, so the first write fails and a tmpfs is
/// mounted over `/tmp` before retrying. Mounting rather than relaxing the
/// rootfs keeps the authority out of any disk image: it is issued per run and
/// must not outlive it.
fn install_ca(pem: &str) -> Result<String, String> {
    if fs::write(CA_PATH, pem).is_ok() {
        return Ok(CA_PATH.to_string());
    }

    let target = CString::new(CA_DIR).map_err(|e| e.to_string())?;
    let fstype = CString::new("tmpfs").map_err(|e| e.to_string())?;
    // SAFETY: every pointer is a live CString for the duration of the call,
    // and the data argument is NULL, which mount() accepts for tmpfs.
    let rc = unsafe {
        libc::mount(
            fstype.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "cannot mount a tmpfs on {CA_DIR} to install the proxy authority: {}",
            std::io::Error::last_os_error()
        ));
    }
    fs::write(CA_PATH, pem)
        .map(|_| CA_PATH.to_string())
        .map_err(|e| format!("cannot write the proxy authority to {CA_PATH}: {e}"))
}

/// Dial the host on vsock port *port*.
fn vsock_connect_host(port: u32) -> std::io::Result<fs::File> {
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
    addr.svm_family = libc::AF_VSOCK as u16;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = port;
    let ret = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            size_of::<libc::sockaddr_vm>() as u32,
        )
    };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

/// Copy guest client -> host until EOF, then half-close the host side.
fn pump_to_host(mut client: TcpStream, mut host: fs::File) {
    let _ = std::io::copy(&mut client, &mut host);
    unsafe { libc::shutdown(host.as_raw_fd(), libc::SHUT_WR) };
}

/// Copy host -> guest client until EOF, then half-close the client.
fn pump_to_client(mut host: fs::File, mut client: TcpStream) {
    let _ = std::io::copy(&mut host, &mut client);
    let _ = client.shutdown(Shutdown::Write);
}

/// The listeners for one run's service doors. Dropping them is not enough to
/// stop the accept loops, so `close` signals and joins them.
struct ServiceDoors {
    stop: Arc<AtomicBool>,
    loops: Vec<std::thread::JoinHandle<()>>,
}

impl ServiceDoors {
    fn open(ports: &[u16]) -> Result<ServiceDoors, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut loops = Vec::new();
        if ports.is_empty() {
            return Ok(ServiceDoors { stop, loops });
        }
        // The guest's loopback is not configured by every init; a door listens
        // on it, so bring it up. Harmless when it already is.
        let _ = Command::new("ip").args(["link", "set", "lo", "up"]).status();
        for &port in ports {
            let listener = TcpListener::bind(("127.0.0.1", port))
                .map_err(|e| format!("cannot listen on 127.0.0.1:{port}: {e}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("cannot poll 127.0.0.1:{port}: {e}"))?;
            let stop = stop.clone();
            loops.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            let _ = client.set_nonblocking(false);
                            let host = match vsock_connect_host(port as u32) {
                                Ok(h) => h,
                                Err(e) => {
                                    eprintln!("[nazelo-guest-agent] door {port}: host unreachable: {e}");
                                    continue;
                                }
                            };
                            let (Ok(client2), Ok(host2)) = (client.try_clone(), host.try_clone()) else {
                                continue;
                            };
                            std::thread::spawn(move || pump_to_host(client, host));
                            std::thread::spawn(move || pump_to_client(host2, client2));
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(20)),
                    }
                }
            }));
        }
        Ok(ServiceDoors { stop, loops })
    }

    fn close(self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in self.loops {
            let _ = handle.join();
        }
    }
}

fn handle_request(req: ExecRequest) -> ExecResponse {
    if req.command.is_empty() {
        return ExecResponse {
            exit_code: -1,
            stdout: String::new(),
            stderr: "Empty command".to_string(),
            truncated: false,
            doors: Vec::new(),
        };
    }

    let cap = req
        .max_output_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);

    // Install the proxy's authority BEFORE the workload starts, and refuse the
    // run if it cannot be installed. Running anyway would leave the workload
    // rejecting the proxy's certificate: the request goes out encrypted and
    // unread, while the tier is the one that claims to police it.
    let mut env = req.env.clone();
    if let Some(pem) = req.ca_pem.as_deref() {
        match install_ca(pem) {
            Ok(path) => {
                for name in CA_ENV_VARS {
                    env.entry(name.to_string()).or_insert_with(|| path.clone());
                }
            }
            Err(why) => {
                return ExecResponse {
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!(
                        "The host terminates TLS for this run, but its authority \
                         could not be installed in the guest: {why}. Refusing to \
                         run — the request would leave encrypted and unpoliced."
                    ),
                    truncated: false,
                    doors: Vec::new(),
                };
            }
        }
    }

    // The doors listen before the workload starts, and refuse the run when
    // one cannot: the workload would fail on a connection with no reason given.
    let doors = match ServiceDoors::open(&req.services) {
        Ok(d) => d,
        Err(why) => {
            return ExecResponse {
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("Service door could not be opened in the guest: {why}"),
                truncated: false,
                doors: Vec::new(),
            };
        }
    };

    let child = Command::new(&req.command[0])
        .args(&req.command[1..])
        .envs(&env)
        .current_dir(&req.cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            doors.close();
            return ExecResponse {
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("Failed to execute: {e}"),
                truncated: false,
                doors: Vec::new(),
            };
        }
    };

    let pid = child.id() as i32;
    let overflow = Arc::new(AtomicBool::new(false));
    let out = child.stdout.take();
    let err = child.stderr.take();

    // Drain both streams CONCURRENTLY on their own threads, each capped: a
    // command that floods only stdout still has stderr drained (and vice-versa),
    // so it cannot deadlock on a full pipe before the cap kills it.
    let of_out = overflow.clone();
    let h_out = std::thread::spawn(move || match out {
        Some(s) => drain_capped(s, cap, &of_out, pid),
        None => (Vec::new(), false),
    });
    let of_err = overflow.clone();
    let h_err = std::thread::spawn(move || match err {
        Some(s) => drain_capped(s, cap, &of_err, pid),
        None => (Vec::new(), false),
    });

    let status = child.wait();
    let (stdout_buf, t_out) = h_out.join().unwrap_or_default();
    let (stderr_buf, t_err) = h_err.join().unwrap_or_default();
    doors.close();

    ExecResponse {
        exit_code: status.ok().and_then(|s| s.code()).unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
        truncated: t_out || t_err,
        doors: req.services.clone(),
    }
}

fn main() {
    eprintln!("[nazelo-guest-agent] binding AF_VSOCK on port {VSOCK_PORT} (CID_ANY)");

    // Create AF_VSOCK socket
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        eprintln!("[nazelo-guest-agent] FATAL: socket(AF_VSOCK) failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }

    // Bind to CID_ANY (u32::MAX = VMADDR_CID_ANY), port 1024
    let mut addr: libc::sockaddr_vm = unsafe { zeroed() };
    addr.svm_family = libc::AF_VSOCK as u16;
    addr.svm_cid = u32::MAX; // VMADDR_CID_ANY
    addr.svm_port = VSOCK_PORT;

    let ret = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            size_of::<libc::sockaddr_vm>() as u32,
        )
    };
    if ret < 0 {
        eprintln!("[nazelo-guest-agent] FATAL: bind failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }

    let ret = unsafe { libc::listen(fd, 8) };
    if ret < 0 {
        eprintln!("[nazelo-guest-agent] FATAL: listen failed: {}", std::io::Error::last_os_error());
        std::process::exit(1);
    }

    eprintln!("[nazelo-guest-agent] listening on vsock port {VSOCK_PORT}");

    // The per-run capability the host caller must present. Read once at boot;
    // if none was provisioned the agent refuses every request (fail closed).
    let expected_token = provisioned_token();
    if expected_token.is_none() {
        eprintln!(
            "[nazelo-guest-agent] WARNING: no capability token on the kernel \
             cmdline (nazelo_agent_token=) — refusing all requests (fail closed)"
        );
    }

    // Accept connections in a loop (one command per connection).
    // Firecracker microVMs are single-tenant, so no concurrency needed.
    loop {
        let client_fd = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if client_fd < 0 {
            eprintln!("[nazelo-guest-agent] accept error: {}", std::io::Error::last_os_error());
            continue;
        }

        let mut conn = unsafe { std::fs::File::from_raw_fd(client_fd) };
        let reader = BufReader::new(conn.try_clone().unwrap_or_else(|e| {
            eprintln!("[nazelo-guest-agent] clone failed: {e}");
            std::process::exit(1);
        }));

        // Read one newline-terminated JSON request
        let mut line = String::new();
        if let Err(e) = reader.take(1_048_576).read_line(&mut line) {
            eprintln!("[nazelo-guest-agent] read error: {e}");
            continue;
        }

        let response = match serde_json::from_str::<ExecRequest>(&line) {
            Ok(req) if is_authorized(&req, &expected_token) => {
                eprintln!(
                    "[nazelo-guest-agent] exec: {:?} (cwd={})",
                    req.command, req.cwd
                );
                handle_request(req)
            }
            Ok(_) => {
                // Never log the token, and never say which half was wrong.
                eprintln!(
                    "[nazelo-guest-agent] refused: missing or invalid capability token"
                );
                ExecResponse {
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: "unauthorized: missing or invalid capability token"
                        .to_string(),
                    truncated: false,
                    doors: Vec::new(),
                }
            }
            Err(e) => ExecResponse {
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("Invalid request JSON: {e}"),
                truncated: false,
                doors: Vec::new(),
            },
        };

        let payload = serde_json::to_vec(&response).unwrap_or_default();
        let _ = conn.write_all(&payload);
        let _ = conn.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(cmd: &[&str], cap: u64) -> ExecRequest {
        ExecRequest {
            token: Some("t".to_string()),
            command: cmd.iter().map(|s| s.to_string()).collect(),
            env: HashMap::new(),
            cwd: "/".to_string(),
            max_output_bytes: Some(cap),
            ca_pem: None,
            services: Vec::new(),
        }
    }

    fn req_with_token(token: Option<&str>) -> ExecRequest {
        ExecRequest {
            token: token.map(|s| s.to_string()),
            command: vec!["true".to_string()],
            env: HashMap::new(),
            cwd: "/".to_string(),
            max_output_bytes: None,
            ca_pem: None,
            services: Vec::new(),
        }
    }

    #[test]
    fn ct_eq_matches_only_identical_secrets() {
        assert!(ct_eq(b"deadbeef", b"deadbeef"));
        assert!(!ct_eq(b"deadbeef", b"deadbeee"));
        assert!(!ct_eq(b"short", b"longer-token"));
        assert!(!ct_eq(b"", b"x"));
    }

    #[test]
    fn a_matching_token_is_authorized() {
        let expected = Some("cap-123".to_string());
        assert!(is_authorized(&req_with_token(Some("cap-123")), &expected));
    }

    #[test]
    fn a_wrong_or_missing_token_is_refused() {
        let expected = Some("cap-123".to_string());
        assert!(!is_authorized(&req_with_token(Some("cap-xxx")), &expected));
        assert!(!is_authorized(&req_with_token(None), &expected));
    }

    #[test]
    fn no_provisioned_token_refuses_everything_fail_closed() {
        // The agent must not become an open command channel when nothing was
        // provisioned — even a request that carries a token is refused.
        let expected: Option<String> = None;
        assert!(!is_authorized(&req_with_token(Some("anything")), &expected));
        assert!(!is_authorized(&req_with_token(None), &expected));
    }

    #[test]
    fn small_output_is_not_truncated() {
        let resp = handle_request(req(&["sh", "-c", "printf hello"], 1024));
        assert_eq!(resp.exit_code, 0);
        assert_eq!(resp.stdout, "hello");
        assert!(!resp.truncated);
    }

    #[test]
    fn infinite_stdout_is_capped_and_killed() {
        // `yes` floods stdout forever; the cap must bound the capture and the
        // overflow must kill the command (otherwise this test would hang).
        let resp = handle_request(req(&["sh", "-c", "exec yes AAAAAAAA"], 4096));
        assert!(resp.truncated, "infinite stdout must be truncated");
        assert!(
            resp.stdout.len() <= 4096,
            "captured stdout must not exceed the cap, got {}",
            resp.stdout.len()
        );
    }

    #[test]
    fn oversized_stderr_is_capped() {
        let resp = handle_request(req(
            &["sh", "-c", "exec yes ERR 1>&2"], 2048,
        ));
        assert!(resp.truncated);
        assert!(resp.stderr.len() <= 2048);
    }

    #[test]
    fn a_request_without_services_opens_no_door() {
        let r: ExecRequest = serde_json::from_str(r#"{"command": ["true"]}"#).unwrap();
        assert!(r.services.is_empty());
        let doors = ServiceDoors::open(&r.services).unwrap();
        assert!(doors.loops.is_empty());
        doors.close();
    }

    #[test]
    fn a_door_listens_on_the_loopback_port_and_stops_with_the_run() {
        let free = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        let doors = ServiceDoors::open(&[free]).unwrap();
        assert!(TcpStream::connect(("127.0.0.1", free)).is_ok());
        doors.close();
        std::thread::sleep(Duration::from_millis(50));
        assert!(TcpStream::connect(("127.0.0.1", free)).is_err());
    }

    #[test]
    fn a_port_that_cannot_be_opened_refuses_the_run() {
        let taken = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let mut r = req(&["true"], 1024);
        r.services = vec![port];
        let resp = handle_request(r);
        assert_eq!(resp.exit_code, -1);
        assert!(resp.stderr.contains("Service door"), "{}", resp.stderr);
    }
}
