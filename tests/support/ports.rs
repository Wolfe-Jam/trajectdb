//! Deterministic port reservation and managed child-process helpers for integration tests.
//!
//! Reserves TCP ports below the OS ephemeral range (`20_000..=31_999`), partitioned by
//! `NEXTEST_TEST_GLOBAL_SLOT` when running under `cargo-nextest` so parallel test processes do
//! not collide with each other or with OS ephemeral sockets. Every spawned child redirects
//! `stderr` to a file, and wait loops poll `try_wait` so early exits fail immediately with full
//! captured `stderr` (or retry with fresh ports on `EADDRINUSE`).
//!
//! This file is included with `#[path]` by several test crates; each uses only some of it.
#![allow(dead_code)]

use std::collections::HashSet;
use std::fs::{self, File};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PORT_RANGE_START: u16 = 20_000;
const PORT_RANGE_END: u16 = 32_000; // exclusive; below Linux (32768) and macOS/Windows (49152) ephemeral ranges
const SLOT_COUNT: u16 = 64;
const PORTS_PER_SLOT: u16 = 180; // 64 * 180 = 11_520 <= 12_000

static SLOT_CURSOR: OnceLock<AtomicU16> = OnceLock::new();
static RESERVED_IN_PROC: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();

fn slot_cursor() -> &'static AtomicU16 {
    SLOT_CURSOR.get_or_init(|| {
        // Randomize the starting offset within this slot's disjoint block so consecutive test
        // processes on the same nextest slot avoid TIME_WAIT sockets and port-keyed temp state.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let seed = (u64::from(std::process::id()).wrapping_mul(2_654_435_761)) ^ nanos;
        AtomicU16::new((seed % u64::from(PORTS_PER_SLOT)) as u16)
    })
}

fn reserved_set() -> &'static Mutex<HashSet<u16>> {
    RESERVED_IN_PROC.get_or_init(|| Mutex::new(HashSet::new()))
}

fn process_slot() -> u16 {
    if let Ok(raw) = std::env::var("NEXTEST_TEST_GLOBAL_SLOT")
        && let Ok(slot) = raw.trim().parse::<u64>()
    {
        return (slot % u64::from(SLOT_COUNT)) as u16;
    }
    (std::process::id() % u32::from(SLOT_COUNT)) as u16
}

fn try_claim_bound_port(port: u16) -> Option<TcpListener> {
    {
        let mut set = reserved_set().lock().unwrap_or_else(|e| e.into_inner());
        if !set.insert(port) {
            return None;
        }
    }
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => Some(listener),
        Err(_) => {
            let mut set = reserved_set().lock().unwrap_or_else(|e| e.into_inner());
            set.remove(&port);
            None
        }
    }
}

/// Reserve a currently-free localhost TCP port below the OS ephemeral range and return its bound
/// [`TcpListener`] so callers can keep the port claimed until immediately before a server binds.
pub fn reserve_bound_port() -> (u16, TcpListener) {
    let slot = process_slot();
    let slot_base = PORT_RANGE_START + slot * PORTS_PER_SLOT;

    // 1. Scan this process's dedicated slot block first.
    let cursor = slot_cursor();
    for _ in 0..PORTS_PER_SLOT {
        let off = cursor.fetch_add(1, Ordering::Relaxed) % PORTS_PER_SLOT;
        let port = slot_base + off;
        if let Some(listener) = try_claim_bound_port(port) {
            return (port, listener);
        }
    }

    // 2. Fallback across the remaining reserved range below the ephemeral range.
    let total = PORT_RANGE_END - PORT_RANGE_START;
    let start_off = (slot * PORTS_PER_SLOT) % total;
    for step in 0..total {
        let port = PORT_RANGE_START + ((start_off + step) % total);
        if let Some(listener) = try_claim_bound_port(port) {
            return (port, listener);
        }
    }

    // 3. Last resort: ask the OS for an ephemeral port.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fallback ephemeral port");
    let port = listener
        .local_addr()
        .expect("local_addr for fallback port")
        .port();
    (port, listener)
}

/// Reserve `n` distinct localhost TCP ports, keeping every listener bound until the caller drops
/// each guard right before starting its server.
pub fn reserve_bound_ports(n: usize) -> Vec<(u16, TcpListener)> {
    (0..n).map(|_| reserve_bound_port()).collect()
}

/// Reserve a currently-free localhost TCP port below the OS ephemeral range, preferring a
/// disjoint port block keyed by `NEXTEST_TEST_GLOBAL_SLOT` (or PID outside nextest).
pub fn reserve_port() -> u16 {
    reserve_bound_port().0
}

/// Reserve `n` distinct localhost TCP ports.
pub fn reserve_ports(n: usize) -> Vec<u16> {
    let bound = reserve_bound_ports(n);
    bound.into_iter().map(|(port, _)| port).collect()
}

/// Reason returned by [`wait_ready_or_addr_in_use`] when a spawned child exited early due to a
/// port bind collision (`EADDRINUSE`), signaling [`retry_on_addr_in_use`] to pick fresh ports.
#[derive(Debug, Clone)]
pub struct AddrInUseRetry(pub String);

/// Child process guard that always captures `stderr` to a file and kills/reaps on drop.
pub struct ManagedChild {
    label: String,
    child: Option<Child>,
    stderr_path: PathBuf,
}

impl ManagedChild {
    /// Spawn `cmd` with `stdin`/`stdout` set to null and `stderr` written to `stderr_path`.
    pub fn spawn(
        label: impl Into<String>,
        cmd: &mut Command,
        stderr_path: PathBuf,
    ) -> std::io::Result<Self> {
        if let Some(parent) = stderr_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let stderr_file = File::create(&stderr_path)?;
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()?;
        Ok(Self {
            label: label.into(),
            child: Some(child),
            stderr_path,
        })
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn stderr_path(&self) -> &Path {
        &self.stderr_path
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    pub fn stderr_contents(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    pub fn is_addr_in_use_stderr(&self) -> bool {
        let lower = self.stderr_contents().to_ascii_lowercase();
        lower.contains("address already in use")
            || lower.contains("addrinuse")
            || lower.contains("os error 98")
            || lower.contains("os error 48")
            || lower.contains("os error 10048")
            || lower.contains("only one usage of each socket address")
    }

    pub fn stop_now(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    pub fn stop_gracefully(&mut self, timeout: Duration) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        #[cfg(unix)]
        unsafe {
            unsafe extern "C" {
                fn kill(pid: i32, sig: i32) -> i32;
            }
            let _ = kill(child.id() as i32, 15);
        }
        #[cfg(not(unix))]
        let _ = child.kill();

        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    assert!(
                        st.success(),
                        "child `{}` exited with {st}; stderr:\n{}",
                        self.label,
                        self.stderr_contents()
                    );
                    return;
                }
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "child `{}` did not exit within {timeout:?}; stderr:\n{}",
                        self.label,
                        self.stderr_contents()
                    );
                }
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "child `{}` try_wait failed: {e}; stderr:\n{}",
                        self.label,
                        self.stderr_contents()
                    );
                }
            }
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.stop_now();
    }
}

/// Format status + captured stderr for every managed child to include in panic diagnostics.
pub fn dump_children(children: &mut [ManagedChild]) -> String {
    let mut out = String::new();
    for c in children.iter_mut() {
        let status_str = match c.try_wait() {
            Ok(Some(st)) => format!("exited({st})"),
            Ok(None) => "running".to_string(),
            Err(e) => format!("try_wait_err({e})"),
        };
        let stderr = c.stderr_contents();
        out.push_str(&format!(
            "\n--- child `{}` [{}] ({}) ---\n{}",
            c.label(),
            status_str,
            c.stderr_path().display(),
            if stderr.is_empty() {
                "<empty>"
            } else {
                stderr.as_str()
            }
        ));
    }
    out
}

/// Poll `cond` until `timeout`, calling `try_wait` on every child in `children` on each poll.
///
/// - Returns `Ok(())` when `cond()` becomes `true`.
/// - Returns `Err(AddrInUseRetry)` if any child exits early with an `EADDRINUSE` error in stderr.
/// - Panics immediately with full captured stderr if any child exits for another reason or if
///   `timeout` expires.
pub fn wait_ready_or_addr_in_use(
    timeout: Duration,
    desc: &str,
    children: &mut [ManagedChild],
    mut cond: impl FnMut() -> bool,
) -> Result<(), AddrInUseRetry> {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return Ok(());
        }
        let mut exited: Option<(String, ExitStatus, bool)> = None;
        for c in children.iter_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                exited = Some((c.label().to_string(), st, c.is_addr_in_use_stderr()));
                break;
            }
        }
        if let Some((label, st, addr_in_use)) = exited {
            let diag = dump_children(children);
            for c in children.iter_mut() {
                c.stop_now();
            }
            if addr_in_use {
                return Err(AddrInUseRetry(format!(
                    "child `{label}` exited ({st}) with EADDRINUSE while waiting for {desc}:{diag}"
                )));
            }
            panic!(
                "child `{label}` exited early ({st}) while waiting for {desc}:{diag}"
            );
        }
        if Instant::now() >= deadline {
            let diag = dump_children(children);
            panic!("timed out waiting for {desc}:{diag}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Poll `cond` until `timeout`, checking `try_wait` on every child in `children` on each poll
/// and dumping all captured child stderr on early exit or timeout.
pub fn wait_until_with_children(
    timeout: Duration,
    desc: &str,
    children: &mut [ManagedChild],
    mut cond: impl FnMut() -> bool,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        let mut exited: Option<(String, ExitStatus)> = None;
        for c in children.iter_mut() {
            if let Ok(Some(st)) = c.try_wait() {
                exited = Some((c.label().to_string(), st));
                break;
            }
        }
        if let Some((label, st)) = exited {
            let diag = dump_children(children);
            for c in children.iter_mut() {
                c.stop_now();
            }
            panic!(
                "child `{label}` exited early ({st}) while waiting for {desc}:{diag}"
            );
        }
        if Instant::now() >= deadline {
            let diag = dump_children(children);
            panic!("timed out waiting for {desc}:{diag}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Retry `attempt_fn` up to `max_attempts` times when a child fails to bind its port with
/// `EADDRINUSE`. Any non-`EADDRINUSE` failure panics immediately inside `attempt_fn`.
pub fn retry_on_addr_in_use<T>(
    max_attempts: usize,
    desc: &str,
    mut attempt_fn: impl FnMut(usize) -> Result<T, AddrInUseRetry>,
) -> T {
    let attempts = max_attempts.max(1);
    let mut last_err = String::new();
    for attempt in 0..attempts {
        match attempt_fn(attempt) {
            Ok(val) => return val,
            Err(AddrInUseRetry(msg)) => {
                last_err = msg;
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    panic!("{desc}: exhausted {attempts} attempts due to EADDRINUSE: {last_err}");
}
