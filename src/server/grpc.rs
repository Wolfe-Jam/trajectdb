//! Native Zero-Dependency HTTP/2 (RFC 7540) + HPACK (RFC 7541) + gRPC Server (`:4317`).
//!
//! Speaks standard wire-level **gRPC over HTTP/2 (`h2c` prior knowledge & TLS 1.3 ALPN `h2`)**
//! with ZERO `tokio`/`tonic`/`hyper` transitive bloat:
//! 1. **OTLP/gRPC (`:4317`)** — `/opentelemetry.proto.collector.trace.v1.TraceService/Export`
//!    Direct binary Protobuf `ExportTraceServiceRequest` ingestion into TrajectDB's Group Commit WAL!
//! 2. **Apache Arrow Flight & Flight SQL gRPC** — `/arrow.flight.protocol.FlightService/{GetFlightInfo,DoGet,GetSchema,ListFlights,Handshake}`
//!    Speaks standard `google.protobuf.Any`-wrapped **Arrow Flight SQL** (`CommandStatementQuery`,
//!    `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables`, `CommandGetSqlInfo`,
//!    `CommandGetTableTypes`) AND legacy raw-SQL Flight tickets, streaming zero-copy Arrow IPC
//!    `FlightData` RecordBatches straight to DuckDB, Spark, Ray, PyArrow, JDBC / DataGrip / Tableau!
//! 3. **Kubernetes gRPC Health Check** — `/grpc.health.v1.Health/Check`
//!
//! Enforces identical API-key authentication, RBAC role scoping, TLS 1.3/mTLS, and graceful drain!

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;

use arrow_array::builder::{
    BinaryBuilder, BooleanBuilder, Int32Builder, Int64Builder, ListBuilder,
    StringBuilder, UInt32Builder,
};
use arrow_array::{
    Array, ArrayRef, BinaryArray, BinaryViewArray, BooleanArray, Date32Array, Date64Array,
    Decimal128Array, FixedSizeBinaryArray, FixedSizeListArray, Float16Array, Float32Array,
    Float64Array, Int16Array, Int32Array, Int64Array, Int8Array, LargeBinaryArray, LargeListArray,
    LargeStringArray, ListArray, RecordBatch, StringArray, StringViewArray, StructArray,
    Time32MillisecondArray, Time32SecondArray, Time64MicrosecondArray, Time64NanosecondArray,
    TimestampMicrosecondArray, TimestampMillisecondArray, TimestampNanosecondArray,
    TimestampSecondArray, UInt16Array, UInt32Array, UInt64Array, UInt8Array, UnionArray,
};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{
    write_message, DictionaryTracker, EncodedData, IpcDataGenerator, IpcWriteOptions,
};
use arrow_schema::{DataType, Field, Fields, Schema, TimeUnit, UnionFields, UnionMode};

use crate::codec::base64::{base64_decode_bounded, base64_encode};
use crate::codec::json::JsonValue;
use crate::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use crate::crypto::blake3::{self, hmac_sha256};
use crate::crypto::tls::{MaybeTlsStream, TlsServerConfig};
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::ingest::otlp::parse_otlp_protobuf;
use crate::model::span::Span;
use crate::storage::kernel_io::{tune_tcp_listener, tune_tcp_stream};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PUSH_PROMISE: u8 = 0x5;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const MAX_H2_FRAME_SIZE: usize = 4 * 1024 * 1024;
const H2_DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
const H2_MIN_MAX_FRAME_SIZE: usize = 16_384;
const H2_MAX_ALLOWED_FRAME_SIZE: usize = 16_777_215;
const H2_DEFAULT_INITIAL_WINDOW_SIZE: i64 = 65_535;
const H2_MAX_WINDOW_SIZE: i64 = 0x7fff_ffff;
const H2_ERR_NO_ERROR: u32 = 0x0;
const H2_ERR_PROTOCOL_ERROR: u32 = 0x1;
const H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
const H2_ERR_FRAME_SIZE_ERROR: u32 = 0x6;
const H2_ERR_ENHANCE_YOUR_CALM: u32 = 0xb;
const H2_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const H2_DEFAULT_PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const H2_READ_POLL_QUANTUM: Duration = Duration::from_millis(50);
const H2_FRAME_BASE_DEADLINE: Duration = Duration::from_secs(15);
const H2_FRAME_MAX_DEADLINE: Duration = Duration::from_secs(45);
const H2_FRAME_CHUNK_BYTES: usize = 16 * 1024;
const H2_SEND_WINDOW_BASE_STALL: Duration = Duration::from_secs(15);
const H2_SEND_WINDOW_MAX_STALL: Duration = Duration::from_secs(60);
const MAX_QUEUED_H2_FRAMES: usize = 256;
const MAX_QUEUED_H2_BYTES: usize = 512 * 1024;
const MAX_CONTROL_FRAME_WIRE_BYTES: usize = 16 * 1024;
const MAX_KEEPALIVE_PINGS_WITHOUT_RPC: usize = 2;
const MAX_PINGS_WITHOUT_RPC: usize = 16;
const MAX_CONTROL_FRAMES_WITHOUT_RPC: usize = 64;
const MAX_WINDOW_STALL_CYCLES_PER_RPC: usize = 256;
const MAX_HANDSHAKE_DATA_BYTES: usize = 16 * 1024;
const MAX_GRPC_MSG_BYTES: usize = 32 * 1024 * 1024;
const MAX_GRPC_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const MAX_GRPC_STREAM_MESSAGES: usize = 65_536;
const MAX_FLIGHT_RESULT_ROWS: usize = 500_000;
const MAX_FLIGHT_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_FLIGHT_INGEST_ROWS: usize = 250_000;
const MAX_FLIGHT_INGEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_FLIGHT_PARTITIONS: usize = 64;
const MAX_PREPARED_STATEMENTS_GLOBAL: usize = 4_096;
const MAX_PREPARED_STATEMENTS_PER_ROLE: usize = 512;
const MAX_PREPARED_STATEMENTS_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PREPARED_QUERY_PARAM_BYTES: usize = 256 * 1024;
const PREPARED_STATEMENT_TTL: Duration = Duration::from_secs(3600);
const MAX_FLIGHT_TRANSACTIONS_GLOBAL: usize = 1_024;
const MAX_FLIGHT_TRANSACTIONS_PER_ROLE: usize = 64;
const FLIGHT_TRANSACTION_TTL: Duration = Duration::from_secs(600);
const MAX_PARTITION_SNAPSHOTS: usize = 64;
const MAX_PARTITION_SNAPSHOTS_PER_OWNER: usize = 8;
const MAX_PARTITION_SNAPSHOT_TOTAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_PARTITION_SNAPSHOT_BYTES_PER_OWNER: usize = 16 * 1024 * 1024;
const PARTITION_SNAPSHOT_TTL: Duration = Duration::from_secs(300);
const MAX_SINGLE_TICKET_CACHE_ENTRIES: usize = 128;
const MAX_SINGLE_TICKET_CACHE_ENTRIES_PER_OWNER: usize = 16;
const MAX_SINGLE_TICKET_CACHE_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_SINGLE_TICKET_CACHE_BYTES_PER_OWNER: usize = 8 * 1024 * 1024;
const SINGLE_TICKET_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_CANCELLED_TICKETS: usize = 4_096;
const CANCELLED_TICKET_TTL: Duration = Duration::from_secs(600);
const MAX_EXPANDED_FLIGHT_SQL_BYTES: usize = 2 * 1024 * 1024;

// Standard gRPC status codes
const GRPC_OK: u32 = 0;
const GRPC_CANCELLED: u32 = 1;
const GRPC_INVALID_ARGUMENT: u32 = 3;
const GRPC_DEADLINE_EXCEEDED: u32 = 4;
const GRPC_NOT_FOUND: u32 = 5;
const GRPC_PERMISSION_DENIED: u32 = 7;
const GRPC_RESOURCE_EXHAUSTED: u32 = 8;
const GRPC_ABORTED: u32 = 10;
const GRPC_UNIMPLEMENTED: u32 = 12;
const GRPC_INTERNAL: u32 = 13;
const GRPC_UNAVAILABLE: u32 = 14;
const GRPC_UNAUTHENTICATED: u32 = 16;

/// Configuration for the native HTTP/2 + gRPC server (OTLP `:4317` + Arrow Flight + Health).
#[derive(Clone)]
pub struct GrpcServerConfig {
    pub bind_addr: String,
    pub workers: usize,
    pub tls: Option<TlsServerConfig>,
    pub idle_timeout: Duration,
    /// Pre-auth wall-clock deadline (default 2s) applied in the non-blocking pre-auth gate AND
    /// capping unauthenticated frame header/payload reads and send-window stalls on workers when
    /// auth is required (`TRA-50`). Never reset by control frames or unauthenticated
    /// `/grpc.health.v1.Health/Check` probes; cleared immediately upon credential validation at
    /// `END_HEADERS`.
    pub pre_auth_timeout: Duration,
}

impl GrpcServerConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            workers: 16,
            tls: None,
            idle_timeout: H2_DEFAULT_IDLE_TIMEOUT,
            pre_auth_timeout: H2_DEFAULT_PRE_AUTH_TIMEOUT,
        }
    }

    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout.max(Duration::from_millis(50));
        self
    }

    pub fn with_pre_auth_timeout(mut self, pre_auth_timeout: Duration) -> Self {
        self.pre_auth_timeout = pre_auth_timeout.max(Duration::from_millis(50));
        self
    }
}

pub struct GrpcServerHandle {
    pub addr: String,
    pub requests_total: Arc<AtomicU64>,
    draining: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    accept_join: Option<thread::JoinHandle<()>>,
    worker_joins: Vec<thread::JoinHandle<()>>,
}

impl GrpcServerHandle {
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    pub fn stop(mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        for w in self.worker_joins.drain(..) {
            let _ = w.join();
        }
    }
}

impl Drop for GrpcServerHandle {
    fn drop(&mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        for w in self.worker_joins.drain(..) {
            let _ = w.join();
        }
    }
}

/// Spawn a live native HTTP/2 + gRPC server serving OTLP/gRPC (`:4317`), Arrow Flight gRPC,
/// and standard gRPC Health Checks over cleartext `h2c` or TLS 1.3/mTLS `h2`.
pub fn spawn_grpc_server(db: TrajectDb, cfg: GrpcServerConfig) -> Result<GrpcServerHandle> {
    let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
        let hint = if e.kind() == std::io::ErrorKind::AddrInUse {
            " (is an OpenTelemetry collector or another service already listening on this port? Override with --grpc-bind)"
        } else {
            ""
        };
        std::io::Error::new(
            e.kind(),
            format!("cannot bind --grpc-bind {}: {e}{hint}", cfg.bind_addr),
        )
    })?;
    tune_tcp_listener(&listener);
    let addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let draining = Arc::new(AtomicBool::new(false));
    let requests_total = Arc::new(AtomicU64::new(0));
    let num_workers = cfg.workers.clamp(2, 128);
    let mut secret_bytes = [0u8; 32];
    if getrandom::getrandom(&mut secret_bytes).is_err() {
        let seed = crate::model::ids::now_unix_nanos().to_le_bytes();
        secret_bytes = hmac_sha256(b"trajectdb-flight-ticket-fallback", &seed);
    }
    let flight_state = Arc::new(FlightSqlSessionState::new(secret_bytes));

    let (tx, rx) = mpsc::sync_channel::<GrpcWorkItem>(num_workers * 8);
    let rx = Arc::new(Mutex::new(rx));
    // A refused connection keeps its descriptor budget share until the overflow pool closes it.
    let (ov_tx, ov_rx) =
        mpsc::sync_channel::<(OverflowTransport, bool, Option<super::ConnPermit>)>(64);
    let ov_rx = Arc::new(Mutex::new(ov_rx));
    let mut worker_joins = Vec::with_capacity(num_workers + 2);

    let grpc_tls = cfg.tls.as_ref().map(|t| t.with_h2_alpn());
    let idle_timeout = cfg.idle_timeout.max(Duration::from_millis(50));
    let pre_auth_timeout = cfg.pre_auth_timeout.max(Duration::from_millis(50));
    let active_pre_auth_workers = Arc::new(AtomicUsize::new(0));
    let max_pre_auth_workers = (num_workers / 2).max(1);

    for wi in 0..num_workers {
        let rx_w = rx.clone();
        let db_w = db.clone();
        let sd_w = shutdown.clone();
        let dr_w = draining.clone();
        let reqs_w = requests_total.clone();
        let state_w = flight_state.clone();
        let j = thread::Builder::new()
            .name(format!("trajectdb-grpc-w{wi}"))
            .spawn(move || {
                // Flight SQL queries wait on this shared worker, so the governor keeps at least
                // half of this pool free of query waits.
                super::set_thread_wait_class(super::WaitClass::BoundedPool {
                    pool: super::WorkerPool::Grpc,
                    size: num_workers,
                });
                loop {
                    let item = {
                        let Ok(lock) = rx_w.lock() else {
                            break;
                        };
                        match lock.recv() {
                            Ok(item) => item,
                            Err(_) => break,
                        }
                    };
                    let db_c = db_w.clone();
                    let sd_c = sd_w.clone();
                    let dr_c = dr_w.clone();
                    let reqs_c = reqs_w.clone();
                    let state_c = state_w.clone();
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                        let GrpcWorkItem::Prefetched(handoff) = item;
                        let transport = handoff.transport;
                        // Held until the connection below has ended and its socket is closed.
                        let _fd_permit = handoff.fd_permit;
                        let _ = transport.set_read_timeout(Some(Duration::from_secs(30)));
                        let _ = transport.set_write_timeout(Some(Duration::from_secs(30)));
                        handle_h2_connection(
                            transport,
                            &db_c,
                            &sd_c,
                            &dr_c,
                            &reqs_c,
                            &state_c,
                            idle_timeout,
                            pre_auth_timeout,
                            Some(handoff.meta),
                            handoff.pa_guard,
                        );
                    }));
                }
            })?;
        worker_joins.push(j);
    }

    // Dedicated bounded (64-slot) overflow reject pool off the worker pool: sends best-effort
    // `GOAWAY(ENHANCE_YOUR_CALM)` when queues saturate, closing immediately if overflow is full.
    for oi in 0..2 {
        let orx = ov_rx.clone();
        let tls_o = grpc_tls.clone();
        let dr_o = draining.clone();
        let sd_o = shutdown.clone();
        let j = thread::Builder::new()
            .name(format!("trajectdb-grpc-ov{oi}"))
            .spawn(move || loop {
                let item = {
                    let Ok(lock) = orx.lock() else {
                        break;
                    };
                    match lock.recv() {
                        Ok(item) => item,
                        Err(_) => break,
                    }
                };
                // `reject_grpc_overflow_stream` closes the socket; the permit drops after it.
                let (transport, preface_already_done, _fd_permit) = item;
                reject_grpc_overflow_stream(
                    transport,
                    tls_o.as_ref(),
                    preface_already_done,
                    dr_o.load(Ordering::SeqCst),
                    &sd_o,
                );
            })?;
        worker_joins.push(j);
    }

    let sd_a = shutdown.clone();
    let dr_a = draining.clone();
    let db_a = db.clone();
    let tls_a = grpc_tls.clone();
    let pa_a = active_pre_auth_workers.clone();
    let max_pre_auth_conns = num_workers.saturating_mul(16).max(256);
    let max_per_peer_remote = (max_pre_auth_conns / 4).max(64);
    let accept_join = thread::Builder::new()
        .name("trajectdb-grpc-accept".into())
        .spawn(move || {
            const MAX_ACCEPTS_PER_PASS: usize = 32;
            const MAX_TLS_HANDSHAKES_PER_PASS: usize = 16;
            let mut pre_auth: Vec<PreAuthH2Conn> = Vec::new();
            let mut peer_counts: HashMap<std::net::IpAddr, usize> = HashMap::new();
            let mut hs_cursor: usize = 0;
            let dec_peer = |counts: &mut HashMap<std::net::IpAddr, usize>, ip: std::net::IpAddr| {
                if let Some(c) = counts.get_mut(&ip) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        counts.remove(&ip);
                    }
                }
            };
            // Whether the last accept attempt found the descriptor budget used up.
            let mut fd_paused = false;
            while !sd_a.load(Ordering::SeqCst) {
                let mut made_progress = false;
                let mut accepted_this_pass = 0usize;
                while accepted_this_pass < MAX_ACCEPTS_PER_PASS {
                    // Take the next connection's share of the process descriptor budget before
                    // accepting it. With the budget used up, leave new clients in the kernel
                    // backlog and keep driving the connections already accepted.
                    let Some(fd_admission) = super::fd_admission_now() else {
                        if !fd_paused {
                            fd_paused = true;
                            super::global_fd_budget().note_accept_paused();
                        }
                        break;
                    };
                    fd_paused = false;
                    match listener.accept() {
                        Ok((stream, peer_addr)) => {
                            made_progress = true;
                            accepted_this_pass += 1;
                            let (fd_permit, over_fd_budget) = match fd_admission {
                                super::FdAdmission::Serve(permit) => (permit, false),
                                super::FdAdmission::Refuse(permit) => (permit, true),
                            };
                            let peer_ip = peer_addr.ip();
                            let peer_conns = peer_counts.get(&peer_ip).copied().unwrap_or(0);
                            // Refuse (GOAWAY via the overflow pool) a connection over the serving
                            // share of the descriptor budget, and a non-loopback peer that already
                            // holds 25% of the pre-auth gate. Loopback is exempt because sidecar
                            // proxies and local clients all share 127.0.0.1. A flood from loopback
                            // or from a proxy address shared by many clients still cannot crowd out
                            // other peers: a full gate sheds the heaviest peer's oldest connection
                            // first (see `pick_pre_auth_eviction`).
                            if over_fd_budget
                                || dr_a.load(Ordering::SeqCst)
                                || (!peer_ip.is_loopback() && peer_conns >= max_per_peer_remote)
                            {
                                if let Err(mpsc::TrySendError::Full((t, _, _))) = ov_tx.try_send((
                                    OverflowTransport::RawTcp(stream),
                                    false,
                                    Some(fd_permit),
                                )) {
                                    t.close_now();
                                }
                                continue;
                            }
                            if pre_auth.len() >= max_pre_auth_conns {
                                // Make room by evicting one unauthenticated connection, chosen by
                                // `pick_pre_auth_eviction` (heaviest peer first, then oldest), so a
                                // flood cannot lock out new clients and a newcomer that has not been
                                // polled yet goes only after the older connections of its own peer
                                // and of every heavier peer.
                                if let Some(evict_idx) = pick_pre_auth_eviction(
                                    pre_auth.iter().map(|c| {
                                        (c.peer_ip, c.created_at, c.peeked_auth == Some(true))
                                    }),
                                    &peer_counts,
                                ) {
                                    let evicted = pre_auth.swap_remove(evict_idx);
                                    dec_peer(&mut peer_counts, evicted.peer_ip);
                                    drop(evicted);
                                } else {
                                    if let Err(mpsc::TrySendError::Full((t, _, _))) = ov_tx
                                        .try_send((
                                            OverflowTransport::RawTcp(stream),
                                            false,
                                            Some(fd_permit),
                                        ))
                                    {
                                        t.close_now();
                                    }
                                    continue;
                                }
                            }
                            if stream.set_nonblocking(true).is_err() {
                                let _ = stream.shutdown(std::net::Shutdown::Both);
                                continue;
                            }
                            let transport = match tls_a.as_ref() {
                                Some(tcfg) => match tcfg.new_server_connection() {
                                    Ok(conn) => PreAuthTransport::Tls {
                                        stream,
                                        conn: Box::new(conn),
                                    },
                                    Err(_) => continue,
                                },
                                None => PreAuthTransport::Plain(stream),
                            };
                            let requires_auth = db_a.requires_auth();
                            *peer_counts.entry(peer_ip).or_insert(0) += 1;
                            let mut conn = PreAuthH2Conn::new(
                                transport,
                                peer_ip,
                                idle_timeout,
                                pre_auth_timeout,
                                requires_auth,
                            );
                            conn.fd_permit = Some(fd_permit);
                            pre_auth.push(conn);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }

                if !pre_auth.is_empty() {
                    let now = Instant::now();
                    // Pass 1: poll non-handshaking and expired connections first so ready H2
                    // clients never wait behind a burst of TLS ClientHello handshakes.
                    let mut idx = 0usize;
                    while idx < pre_auth.len() {
                        if sd_a.load(Ordering::SeqCst) {
                            break;
                        }
                        if pre_auth[idx].transport.is_handshaking() && now < pre_auth[idx].deadline
                        {
                            idx += 1;
                            continue;
                        }
                        match pre_auth[idx].poll_step(now, &db_a, &pa_a, max_pre_auth_workers) {
                            PreAuthPoll::Pending(prog) => {
                                made_progress |= prog;
                                idx += 1;
                            }
                            PreAuthPoll::Drop => {
                                made_progress = true;
                                let conn = pre_auth.swap_remove(idx);
                                dec_peer(&mut peer_counts, conn.peer_ip);
                            }
                            PreAuthPoll::Handoff {
                                pre_authenticated,
                                pa_guard,
                            } => {
                                made_progress = true;
                                let conn = pre_auth.swap_remove(idx);
                                dec_peer(&mut peer_counts, conn.peer_ip);
                                if let Some(handoff) =
                                    conn.into_handoff(pre_authenticated, pa_guard)
                                    && let Err(mpsc::TrySendError::Full(
                                        GrpcWorkItem::Prefetched(h),
                                    )) = tx.try_send(GrpcWorkItem::Prefetched(handoff))
                                {
                                    if let Some(g) = h.pa_guard {
                                        g.fetch_sub(1, Ordering::AcqRel);
                                    }
                                    if let Err(mpsc::TrySendError::Full((t, _, _))) =
                                        ov_tx.try_send((
                                            OverflowTransport::Established(h.transport),
                                            true,
                                            h.fd_permit,
                                        ))
                                    {
                                        t.close_now();
                                    }
                                }
                            }
                        }
                    }

                    // Pass 2: drive a bounded round-robin batch of TLS handshakes per pass so an
                    // RSA-2048 ClientHello flood cannot stall `accept()` or ready H2 connections.
                    let mut hs_checked = 0usize;
                    let mut hs_polled = 0usize;
                    while !pre_auth.is_empty()
                        && hs_polled < MAX_TLS_HANDSHAKES_PER_PASS
                        && hs_checked < pre_auth.len()
                    {
                        if sd_a.load(Ordering::SeqCst) {
                            break;
                        }
                        let pos = hs_cursor % pre_auth.len();
                        hs_checked += 1;
                        if !pre_auth[pos].transport.is_handshaking() {
                            hs_cursor = pos.wrapping_add(1);
                            continue;
                        }
                        hs_polled += 1;
                        match pre_auth[pos].poll_step(now, &db_a, &pa_a, max_pre_auth_workers) {
                            PreAuthPoll::Pending(prog) => {
                                made_progress |= prog;
                                hs_cursor = pos.wrapping_add(1);
                            }
                            PreAuthPoll::Drop => {
                                made_progress = true;
                                let conn = pre_auth.swap_remove(pos);
                                dec_peer(&mut peer_counts, conn.peer_ip);
                            }
                            PreAuthPoll::Handoff {
                                pre_authenticated,
                                pa_guard,
                            } => {
                                made_progress = true;
                                let conn = pre_auth.swap_remove(pos);
                                dec_peer(&mut peer_counts, conn.peer_ip);
                                if let Some(handoff) =
                                    conn.into_handoff(pre_authenticated, pa_guard)
                                    && let Err(mpsc::TrySendError::Full(
                                        GrpcWorkItem::Prefetched(h),
                                    )) = tx.try_send(GrpcWorkItem::Prefetched(handoff))
                                {
                                    if let Some(g) = h.pa_guard {
                                        g.fetch_sub(1, Ordering::AcqRel);
                                    }
                                    if let Err(mpsc::TrySendError::Full((t, _, _))) =
                                        ov_tx.try_send((
                                            OverflowTransport::Established(h.transport),
                                            true,
                                            h.fd_permit,
                                        ))
                                    {
                                        t.close_now();
                                    }
                                }
                            }
                        }
                    }
                }

                if !made_progress {
                    thread::sleep(Duration::from_millis(2));
                }
            }
            for conn in pre_auth {
                conn.close_on_shutdown();
            }
            drop(tx);
            drop(ov_tx);
        })?;

    Ok(GrpcServerHandle {
        addr,
        requests_total,
        draining,
        shutdown,
        accept_join: Some(accept_join),
        worker_joins,
    })
}

// ── RFC 7540 HTTP/2 Connection Loop ──────────────────────────────────────────────────────────────

struct StreamState {
    headers: HashMap<String, String>,
    header_block: Vec<u8>,
    headers_complete: bool,
    end_stream: bool,
    principal: Option<crate::engine::AuthenticatedPrincipal>,
    auth_token: Option<String>,
    is_health_check: bool,
    is_handshake: bool,
    send_window: i64,
    data: Vec<u8>,
}

type H2Frame = (u8, u8, u32, Vec<u8>);

enum H2ReadOutcome {
    Frame(H2Frame),
    PollTimeout,
    Eof,
}

struct PreAuthHandoffMeta {
    rx_leftover: Vec<u8>,
    peer_max_frame_size: usize,
    peer_initial_window_size: i64,
    conn_send_window: i64,
    pings_without_rpc: usize,
    zero_progress_control_frames: usize,
    pre_authenticated: bool,
}

struct PreAuthHandoff {
    transport: MaybeTlsStream,
    meta: PreAuthHandoffMeta,
    pa_guard: Option<Arc<AtomicUsize>>,
    /// The connection's share of the process descriptor budget, held until its socket closes.
    fd_permit: Option<super::ConnPermit>,
}

enum GrpcWorkItem {
    Prefetched(PreAuthHandoff),
}

enum OverflowTransport {
    RawTcp(TcpStream),
    Established(MaybeTlsStream),
}

impl OverflowTransport {
    fn close_now(self) {
        match self {
            OverflowTransport::RawTcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            OverflowTransport::Established(mut t) => {
                if let Some(s) = t.take_plain() {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
            }
        }
    }
}

enum PreAuthPoll {
    Pending(bool),
    Handoff {
        pre_authenticated: bool,
        pa_guard: Option<Arc<AtomicUsize>>,
    },
    Drop,
}

enum PreAuthTransport {
    Plain(TcpStream),
    Tls {
        stream: TcpStream,
        conn: Box<rustls::ServerConnection>,
    },
}

impl PreAuthTransport {
    fn is_handshaking(&self) -> bool {
        matches!(self, PreAuthTransport::Tls { conn, .. } if conn.is_handshaking())
    }

    fn shutdown_write(&self) {
        match self {
            PreAuthTransport::Plain(s) | PreAuthTransport::Tls { stream: s, .. } => {
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        }
    }

    /// Progress a non-blocking TLS 1.3 handshake step. Returns `Ok(made_progress)` or `Err(())`
    /// on EOF / TLS alert / transport error.
    fn drive_tls_handshake_nb(&mut self) -> std::result::Result<bool, ()> {
        let PreAuthTransport::Tls { stream, conn } = self else {
            return Ok(false);
        };
        const MAX_TLS_HANDSHAKE_STEPS: usize = 8;
        let mut prog = false;
        for _ in 0..MAX_TLS_HANDSHAKE_STEPS {
            while conn.wants_write() {
                match conn.write_tls(stream) {
                    Ok(0) => return Err(()),
                    Ok(_) => prog = true,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(prog),
                    Err(_) => return Err(()),
                }
            }
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                match conn.read_tls(stream) {
                    Ok(0) => return Err(()),
                    Ok(_) => {
                        prog = true;
                        if conn.process_new_packets().is_err() {
                            // Flush any generated TLS alert best-effort before dropping.
                            let _ = conn.write_tls(stream);
                            return Err(());
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => return Err(()),
                }
            } else {
                break;
            }
        }
        // Flush any trailing server Finished / session tickets after handshake completes.
        while conn.wants_write() {
            match conn.write_tls(stream) {
                Ok(0) => return Err(()),
                Ok(_) => prog = true,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(()),
            }
        }
        Ok(prog)
    }

    fn flush_tx_nb(&mut self, tx_buf: &mut Vec<u8>) -> std::result::Result<bool, ()> {
        let mut wrote_any = false;
        match self {
            PreAuthTransport::Plain(s) => {
                while !tx_buf.is_empty() {
                    match s.write(tx_buf) {
                        Ok(0) => return Err(()),
                        Ok(n) => {
                            tx_buf.drain(..n);
                            wrote_any = true;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => return Err(()),
                    }
                }
            }
            PreAuthTransport::Tls { stream, conn } => {
                if !conn.is_handshaking() && !tx_buf.is_empty() {
                    if conn.writer().write_all(tx_buf).is_err() {
                        return Err(());
                    }
                    tx_buf.clear();
                    wrote_any = true;
                }
                while conn.wants_write() {
                    match conn.write_tls(stream) {
                        Ok(0) => return Err(()),
                        Ok(_) => wrote_any = true,
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => return Err(()),
                    }
                }
            }
        }
        Ok(wrote_any)
    }

    fn has_pending_tx(&self, tx_buf: &[u8]) -> bool {
        if !tx_buf.is_empty() {
            return true;
        }
        matches!(self, PreAuthTransport::Tls { conn, .. } if conn.wants_write())
    }

    /// Non-blocking plaintext read. Returns `Ok(Some(n))` for `n > 0` bytes read,
    /// `Ok(None)` on `WouldBlock`, or `Err(())` on EOF / error.
    fn read_plaintext_nb(&mut self, dst: &mut [u8]) -> std::result::Result<Option<usize>, ()> {
        match self {
            PreAuthTransport::Plain(s) => loop {
                match s.read(dst) {
                    Ok(0) => return Err(()),
                    Ok(n) => return Ok(Some(n)),
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
                    Err(_) => return Err(()),
                }
            },
            PreAuthTransport::Tls { stream, conn } => {
                const MAX_TLS_READ_STEPS: usize = 32;
                for _ in 0..MAX_TLS_READ_STEPS {
                    match conn.reader().read(dst) {
                        Ok(0) => return Err(()),
                        Ok(n) => return Ok(Some(n)),
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            match conn.read_tls(stream) {
                                Ok(0) => return Err(()),
                                Ok(_) => {
                                    if conn.process_new_packets().is_err() {
                                        let _ = conn.write_tls(stream);
                                        return Err(());
                                    }
                                    while conn.wants_write() {
                                        match conn.write_tls(stream) {
                                            Ok(0) => return Err(()),
                                            Ok(_) => {}
                                            Err(ref e)
                                                if e.kind() == std::io::ErrorKind::WouldBlock =>
                                            {
                                                break;
                                            }
                                            Err(ref e)
                                                if e.kind() == std::io::ErrorKind::Interrupted =>
                                            {
                                                continue;
                                            }
                                            Err(_) => return Err(()),
                                        }
                                    }
                                    continue;
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                                    continue;
                                }
                                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    return Ok(None);
                                }
                                Err(_) => return Err(()),
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return Err(()),
                    }
                }
                Ok(None)
            }
        }
    }

    fn into_blocking(self, tx_buf: &[u8]) -> Option<MaybeTlsStream> {
        match self {
            PreAuthTransport::Plain(mut s) => {
                s.set_nonblocking(false).ok()?;
                tune_tcp_stream(&s);
                let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
                if !tx_buf.is_empty() {
                    s.write_all(tx_buf).ok()?;
                    let _ = s.flush();
                }
                Some(MaybeTlsStream::Plain(s))
            }
            PreAuthTransport::Tls { mut stream, mut conn } => {
                stream.set_nonblocking(false).ok()?;
                tune_tcp_stream(&stream);
                let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                if !tx_buf.is_empty() {
                    conn.writer().write_all(tx_buf).ok()?;
                }
                while conn.wants_write() {
                    conn.write_tls(&mut stream).ok()?;
                }
                let _ = stream.flush();
                Some(TlsServerConfig::wrap_established(*conn, stream))
            }
        }
    }
}

fn append_h2_frame(buf: &mut Vec<u8>, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    buf.push(((len >> 16) & 0xff) as u8);
    buf.push(((len >> 8) & 0xff) as u8);
    buf.push((len & 0xff) as u8);
    buf.push(ftype);
    buf.push(flags);
    buf.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
    buf.extend_from_slice(payload);
}

fn append_h2_goaway(buf: &mut Vec<u8>, last_sid: u32, error_code: u32, debug_data: &[u8]) {
    let mut payload = Vec::with_capacity(8 + debug_data.len());
    payload.extend_from_slice(&(last_sid & 0x7fff_ffff).to_be_bytes());
    payload.extend_from_slice(&error_code.to_be_bytes());
    payload.extend_from_slice(debug_data);
    append_h2_frame(buf, FRAME_GOAWAY, 0, 0, &payload);
}

fn read_exact_before(
    transport: &mut MaybeTlsStream,
    dst: &mut [u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> bool {
    let mut filled = 0usize;
    while filled < dst.len() {
        if shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let step = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(20))
            .max(Duration::from_millis(1));
        if transport.set_read_timeout(Some(step)).is_err() {
            return false;
        }
        match transport.read(&mut dst[filled..]) {
            Ok(0) => return false,
            Ok(n) => filled += n,
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return false,
        }
    }
    true
}

fn reject_grpc_draining_stream(
    transport: &mut MaybeTlsStream,
    preface_already_done: bool,
    shutdown: &AtomicBool,
) {
    let deadline = Instant::now() + Duration::from_millis(250);
    if !preface_already_done {
        // Send initial SETTINGS so standard gRPC clients finish their HTTP/2 handshake and send
        // stream 1 HEADERS; reply with explicit gRPC `UNAVAILABLE` (14) + `GOAWAY(NO_ERROR)`
        // rather than `GOAWAY(ENHANCE_YOUR_CALM)` / `server_overloaded`.
        if write_h2_frame(transport, FRAME_SETTINGS, 0, 0, &[]).is_err()
            || transport.flush().is_err()
        {
            return;
        }
        let mut preface = [0u8; 24];
        if !read_exact_before(transport, &mut preface, deadline, shutdown)
            || &preface != H2_PREFACE
        {
            let _ = send_h2_goaway(transport, 0, H2_ERR_NO_ERROR, b"server_draining");
            return;
        }
    }

    let mut hdr = [0u8; 9];
    for _ in 0..16 {
        if !read_exact_before(transport, &mut hdr, deadline, shutdown) {
            break;
        }
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let ftype = hdr[3];
        let flags = hdr[4];
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        if len > 64 * 1024 {
            break;
        }
        let mut payload = vec![0u8; len];
        if len > 0 && !read_exact_before(transport, &mut payload, deadline, shutdown) {
            break;
        }
        match ftype {
            FRAME_SETTINGS => {
                if (flags & FLAG_ACK) == 0 {
                    let _ = write_h2_frame(transport, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                    let _ = transport.flush();
                }
            }
            FRAME_PING => {
                if (flags & FLAG_ACK) == 0 && payload.len() == 8 {
                    let _ = write_h2_frame(transport, FRAME_PING, FLAG_ACK, 0, &payload);
                    let _ = transport.flush();
                }
            }
            FRAME_WINDOW_UPDATE | FRAME_PRIORITY => {}
            FRAME_HEADERS if sid > 0 && (sid & 1) == 1 => {
                let mut off = 0usize;
                let pad = if (flags & FLAG_PADDED) != 0 {
                    if payload.is_empty() {
                        break;
                    }
                    off += 1;
                    payload[0] as usize
                } else {
                    0
                };
                if (flags & FLAG_PRIORITY) != 0 {
                    off += 5;
                }
                let end = payload.len().saturating_sub(pad);
                let mut hdrs = HashMap::new();
                if off <= end {
                    let mut dyn_table = Vec::new();
                    decode_hpack_block(&payload[off..end], &mut dyn_table, &mut hdrs);
                }
                if hdrs.get(":path").map(String::as_str) == Some("/grpc.health.v1.Health/Check") {
                    let mut resp_hdrs = Vec::with_capacity(64);
                    hpack_encode_indexed_status_200(&mut resp_hdrs);
                    hpack_encode_literal(&mut resp_hdrs, "content-type", "application/grpc");
                    let _ =
                        write_h2_frame(transport, FRAME_HEADERS, FLAG_END_HEADERS, sid, &resp_hdrs);
                    let mut pw = ProtoWriter::new();
                    pw.write_varint(1, 2); // NOT_SERVING
                    let msg = pw.into_bytes();
                    let mut data = Vec::with_capacity(5 + msg.len());
                    data.push(0);
                    data.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                    data.extend_from_slice(&msg);
                    let _ = write_h2_frame(transport, FRAME_DATA, 0, sid, &data);
                    let mut trailers = Vec::with_capacity(32);
                    hpack_encode_literal(&mut trailers, "grpc-status", "0");
                    let _ = write_h2_frame(
                        transport,
                        FRAME_HEADERS,
                        FLAG_END_HEADERS | FLAG_END_STREAM,
                        sid,
                        &trailers,
                    );
                } else {
                    let mut trailers = Vec::with_capacity(128);
                    hpack_encode_indexed_status_200(&mut trailers);
                    hpack_encode_literal(&mut trailers, "content-type", "application/grpc");
                    hpack_encode_literal(&mut trailers, "grpc-accept-encoding", "gzip, identity");
                    hpack_encode_literal(
                        &mut trailers,
                        "grpc-status",
                        &GRPC_UNAVAILABLE.to_string(),
                    );
                    hpack_encode_literal(
                        &mut trailers,
                        "grpc-message",
                        &percent_encode_grpc_msg("server is draining"),
                    );
                    let _ = write_h2_frame(
                        transport,
                        FRAME_HEADERS,
                        FLAG_END_HEADERS | FLAG_END_STREAM,
                        sid,
                        &trailers,
                    );
                }
                let _ = send_h2_goaway(transport, sid, H2_ERR_NO_ERROR, b"server_draining");
                return;
            }
            _ => break,
        }
    }
    let _ = send_h2_goaway(transport, 0, H2_ERR_NO_ERROR, b"server_draining");
}

fn reject_grpc_overflow_stream(
    item: OverflowTransport,
    tls: Option<&TlsServerConfig>,
    preface_already_done: bool,
    draining: bool,
    shutdown: &AtomicBool,
) {
    let mut transport = match item {
        OverflowTransport::Established(ts) => {
            let _ = ts.set_read_timeout(Some(Duration::from_millis(250)));
            let _ = ts.set_write_timeout(Some(Duration::from_millis(500)));
            ts
        }
        OverflowTransport::RawTcp(s) => {
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
            let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
            match tls {
                Some(tcfg) => {
                    match tcfg.accept_with_deadline(s, Instant::now() + Duration::from_millis(500))
                    {
                        Ok(ts) => ts,
                        Err(_) => return,
                    }
                }
                None => MaybeTlsStream::Plain(s),
            }
        }
    };
    if draining {
        reject_grpc_draining_stream(&mut transport, preface_already_done, shutdown);
    } else if !preface_already_done {
        let mut buf = Vec::with_capacity(32);
        append_h2_frame(&mut buf, FRAME_SETTINGS, 0, 0, &[]);
        append_h2_goaway(&mut buf, 0, H2_ERR_ENHANCE_YOUR_CALM, b"server_overloaded");
        let _ = transport.write_all(&buf);
    } else {
        let _ = send_h2_goaway(
            &mut transport,
            0,
            H2_ERR_ENHANCE_YOUR_CALM,
            b"server_overloaded",
        );
    }
    let _ = transport.flush();
    if let Some(mut plain) = transport.take_plain() {
        let _ = plain.shutdown(std::net::Shutdown::Write);
        if plain.set_nonblocking(true).is_ok() {
            let mut drain_buf = [0u8; 4096];
            let mut drained = 0usize;
            while drained < 64 * 1024 {
                match plain.read(&mut drain_buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained += n,
                }
            }
        }
    }
}

/// Choose the pre-auth gate entry to evict when the gate is full (`TRA-50`). `candidates` yields
/// `(peer_ip, created_at, pre_authenticated)` for each gate entry in order; the result is the
/// index to evict, or `None` when every entry is pre-authenticated (the caller then refuses the
/// newcomer instead).
///
/// Among entries that are not pre-authenticated, the victim comes from the peer IP holding the
/// most gate slots and, within that peer, is its oldest entry. Preface progress is deliberately
/// not a criterion: the accept loop runs before the poll pass, so a client accepted earlier in
/// the same pass, or one whose preface is still in flight, looks "preface incomplete" and was
/// evicted ahead of flood sockets that had sent their preface long before. Oldest-first gives a
/// newcomer a full gate of newer arrivals from its own peer before it can be evicted. Ranking by
/// peer makes a flood from a few remote IPs, from loopback or from a shared proxy address shed
/// its own connections before any other peer's.
fn pick_pre_auth_eviction(
    candidates: impl Iterator<Item = (std::net::IpAddr, Instant, bool)>,
    peer_counts: &HashMap<std::net::IpAddr, usize>,
) -> Option<usize> {
    candidates
        .enumerate()
        .filter(|(_, (_, _, pre_authenticated))| !*pre_authenticated)
        .max_by_key(|(_, (peer_ip, created_at, _))| {
            (
                peer_counts.get(peer_ip).copied().unwrap_or(0),
                std::cmp::Reverse(*created_at),
            )
        })
        .map(|(idx, _)| idx)
}

/// Non-blocking unified `h2c` + TLS 1.3 `h2` pre-auth gate (`TRA-50`): holds newly accepted
/// connections off the blocking gRPC worker pool while completing the TLS handshake, HTTP/2
/// preface, zero-progress control frames (`SETTINGS`, `PING`, `WINDOW_UPDATE`, `PRIORITY`,
/// `RST_STREAM`), and complete first `HEADERS` (+ optional `CONTINUATION`) block — rejecting
/// `DATA`-before-`HEADERS` and evicting idle/slowloris connections cleanly at `pre_auth_timeout`
/// without touching a worker.
///
/// Pre-auth classification (`peek_hpack_pre_authenticated`) is cached once per connection and uses
/// strictly lock-free/in-memory API-key and cached-JWKS OIDC checks (zero audit fsync, zero WAL
/// writes, zero remote JWKS network I/O on the accept thread). Unauthenticated RPCs (such as
/// `/grpc.health.v1.Health/Check`, Flight `BasicAuth` `Handshake` whose credentials travel in
/// `DATA`, or cold-cache remote-JWKS JWTs awaiting an initial HTTP fetch) share the bounded
/// `max_pre_auth_workers` half-pool lane while verified API-key and cached-JWKS clients bypass it.
struct PreAuthH2Conn {
    transport: PreAuthTransport,
    peer_ip: std::net::IpAddr,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    preface_done: bool,
    peeked_auth: Option<bool>,
    created_at: Instant,
    idle_timeout: Duration,
    pre_auth_timeout: Duration,
    deadline: Instant,
    requires_auth: bool,
    peer_max_frame_size: usize,
    peer_initial_window_size: i64,
    conn_send_window: i64,
    pings_without_rpc: usize,
    zero_progress_control_frames: usize,
    closing_deadline: Option<Instant>,
    /// The connection's share of the process descriptor budget. Declared after `transport`, so
    /// the socket closes before the share is given back.
    fd_permit: Option<super::ConnPermit>,
}

impl PreAuthH2Conn {
    const MAX_PRE_AUTH_RX_BYTES: usize = 64 * 1024 + 1024;
    const MAX_PRE_AUTH_HEADERS_WIRE_BYTES: usize = 64 * 1024 + 512;

    fn new(
        transport: PreAuthTransport,
        peer_ip: std::net::IpAddr,
        idle_timeout: Duration,
        pre_auth_timeout: Duration,
        requires_auth: bool,
    ) -> Self {
        let now = Instant::now();
        let initial_budget = if requires_auth {
            pre_auth_timeout.min(idle_timeout)
        } else {
            idle_timeout
        };
        Self {
            transport,
            peer_ip,
            rx_buf: Vec::with_capacity(256),
            tx_buf: Vec::with_capacity(64),
            preface_done: false,
            peeked_auth: None,
            created_at: now,
            idle_timeout,
            pre_auth_timeout,
            deadline: now + initial_budget,
            requires_auth,
            peer_max_frame_size: H2_DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window_size: H2_DEFAULT_INITIAL_WINDOW_SIZE,
            conn_send_window: H2_DEFAULT_INITIAL_WINDOW_SIZE,
            pings_without_rpc: 0,
            zero_progress_control_frames: 0,
            closing_deadline: None,
            fd_permit: None,
        }
    }

    fn flush_tx_nb(&mut self) -> std::result::Result<bool, ()> {
        self.transport.flush_tx_nb(&mut self.tx_buf)
    }

    fn start_close_with_goaway(&mut self, now: Instant, code: u32, reason: &[u8]) {
        if self.closing_deadline.is_none() {
            if self.preface_done && !self.transport.is_handshaking() {
                append_h2_goaway(&mut self.tx_buf, 0, code, reason);
            }
            self.closing_deadline = Some(now + Duration::from_millis(200));
        }
    }

    /// Extract the HPACK fragment from a `HEADERS` frame payload (stripping optional `PADDED`
    /// and `PRIORITY` fields).
    fn headers_frame_fragment(flags: u8, payload: &[u8]) -> Option<&[u8]> {
        let mut slice = payload;
        let mut pad_len = 0usize;
        if (flags & FLAG_PADDED) != 0 {
            if slice.is_empty() {
                return None;
            }
            pad_len = slice[0] as usize;
            slice = &slice[1..];
        }
        if (flags & FLAG_PRIORITY) != 0 {
            if slice.len() < 5 {
                return None;
            }
            slice = &slice[5..];
        }
        if pad_len > slice.len() {
            return None;
        }
        Some(&slice[..slice.len() - pad_len])
    }

    /// Peek at an assembled first header block (`HEADERS` + any `CONTINUATION` fragments) without
    /// mutating `self.rx_buf` to classify whether the connection already presents valid credentials
    /// that can bypass the pre-auth worker cap (`TRA-50`). Never performs audit fsync, WAL writes,
    /// or remote network I/O.
    fn peek_hpack_pre_authenticated(&self, hpack_block: &[u8], db: &TrajectDb) -> bool {
        if !self.requires_auth {
            return true;
        }
        let mut peek_dyn: Vec<(String, String)> = Vec::new();
        let mut hdrs: HashMap<String, String> = HashMap::new();
        decode_hpack_block(hpack_block, &mut peek_dyn, &mut hdrs);
        let Some(key) = extract_grpc_api_key(&hdrs) else {
            return false;
        };
        db.is_http_bearer_valid_no_audit(Some(&key))
    }

    fn poll_step(
        &mut self,
        now: Instant,
        db: &TrajectDb,
        pre_auth_workers: &Arc<AtomicUsize>,
        max_pre_auth_workers: usize,
    ) -> PreAuthPoll {
        let mut prog = false;
        if let Ok(w) = self.flush_tx_nb() {
            prog |= w;
        } else {
            return PreAuthPoll::Drop;
        }

        if let Some(cdl) = self.closing_deadline {
            if !self.transport.has_pending_tx(&self.tx_buf) || now >= cdl {
                self.transport.shutdown_write();
                return PreAuthPoll::Drop;
            }
            return PreAuthPoll::Pending(prog);
        }

        if now >= self.deadline {
            let reason: &[u8] = if self.requires_auth {
                b"pre_auth_timeout"
            } else {
                b"idle_timeout"
            };
            self.start_close_with_goaway(now, H2_ERR_NO_ERROR, reason);
            if self.flush_tx_nb().is_err() || !self.transport.has_pending_tx(&self.tx_buf) {
                self.transport.shutdown_write();
                return PreAuthPoll::Drop;
            }
            return PreAuthPoll::Pending(true);
        }

        if self.transport.is_handshaking() {
            match self.transport.drive_tls_handshake_nb() {
                Ok(p) => prog |= p,
                Err(()) => return PreAuthPoll::Drop,
            }
            if self.transport.is_handshaking() {
                return PreAuthPoll::Pending(prog);
            }
        }

        // Read available plaintext bytes non-blockingly up to MAX_PRE_AUTH_RX_BYTES.
        let mut tmp = [0u8; 4096];
        while self.rx_buf.len() < Self::MAX_PRE_AUTH_RX_BYTES {
            let cap = (Self::MAX_PRE_AUTH_RX_BYTES - self.rx_buf.len()).min(tmp.len());
            match self.transport.read_plaintext_nb(&mut tmp[..cap]) {
                Ok(Some(n)) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    prog = true;
                }
                Ok(None) => break,
                Err(()) => return PreAuthPoll::Drop,
            }
        }

        if !self.preface_done {
            let check_len = self.rx_buf.len().min(H2_PREFACE.len());
            if self.rx_buf[..check_len] != H2_PREFACE[..check_len] {
                return PreAuthPoll::Drop;
            }
            if self.rx_buf.len() < H2_PREFACE.len() {
                return PreAuthPoll::Pending(prog);
            }
            self.rx_buf.drain(..H2_PREFACE.len());
            self.preface_done = true;
            prog = true;
            // Enqueue server SETTINGS (INITIAL_WINDOW_SIZE=16MiB, MAX_FRAME_SIZE=1MiB) + WINDOW_UPDATE
            let mut settings = Vec::with_capacity(12);
            settings.extend_from_slice(&4u16.to_be_bytes());
            settings.extend_from_slice(&(16u32 * 1024 * 1024).to_be_bytes());
            settings.extend_from_slice(&5u16.to_be_bytes());
            settings.extend_from_slice(&(1024u32 * 1024).to_be_bytes());
            append_h2_frame(&mut self.tx_buf, FRAME_SETTINGS, 0, 0, &settings);
            append_h2_frame(
                &mut self.tx_buf,
                FRAME_WINDOW_UPDATE,
                0,
                0,
                &(16u32 * 1024 * 1024).to_be_bytes(),
            );
            if self.flush_tx_nb().is_err() {
                return PreAuthPoll::Drop;
            }
        }

        loop {
            if self.rx_buf.len() < 9 {
                break;
            }
            let len = ((self.rx_buf[0] as usize) << 16)
                | ((self.rx_buf[1] as usize) << 8)
                | (self.rx_buf[2] as usize);
            let ftype = self.rx_buf[3];
            let flags = self.rx_buf[4];
            let sid = u32::from_be_bytes([
                self.rx_buf[5] & 0x7f,
                self.rx_buf[6],
                self.rx_buf[7],
                self.rx_buf[8],
            ]);
            match ftype {
                FRAME_SETTINGS => {
                    if sid != 0 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_PROTOCOL_ERROR,
                            b"settings_nonzero_stream",
                        );
                        break;
                    }
                    if ((flags & FLAG_ACK) != 0 && len != 0)
                        || !len.is_multiple_of(6)
                        || len > MAX_CONTROL_FRAME_WIRE_BYTES
                    {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_FRAME_SIZE_ERROR,
                            b"settings_invalid_length",
                        );
                        break;
                    }
                    if self.rx_buf.len() < 9 + len {
                        break;
                    }
                    if (flags & FLAG_ACK) == 0 {
                        let mut bad: Option<(u32, &'static [u8])> = None;
                        for chunk in self.rx_buf[9..9 + len].as_chunks::<6>().0 {
                            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                            match id {
                                0x04 => {
                                    if (val as i64) > H2_MAX_WINDOW_SIZE {
                                        bad = Some((
                                            H2_ERR_FLOW_CONTROL_ERROR,
                                            b"initial_window_size_overflow",
                                        ));
                                        break;
                                    }
                                    self.peer_initial_window_size = val as i64;
                                }
                                0x05 => {
                                    let sz = val as usize;
                                    if !(H2_MIN_MAX_FRAME_SIZE..=H2_MAX_ALLOWED_FRAME_SIZE)
                                        .contains(&sz)
                                    {
                                        bad = Some((
                                            H2_ERR_PROTOCOL_ERROR,
                                            b"invalid_max_frame_size",
                                        ));
                                        break;
                                    }
                                    self.peer_max_frame_size = sz;
                                }
                                _ => {}
                            }
                        }
                        if let Some((code, msg)) = bad {
                            self.start_close_with_goaway(now, code, msg);
                            break;
                        }
                        append_h2_frame(&mut self.tx_buf, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                    }
                    self.rx_buf.drain(..9 + len);
                    prog = true;
                    self.zero_progress_control_frames =
                        self.zero_progress_control_frames.saturating_add(1);
                    if self.zero_progress_control_frames > MAX_CONTROL_FRAMES_WITHOUT_RPC {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_ENHANCE_YOUR_CALM,
                            b"control_frame_flood",
                        );
                        break;
                    }
                }
                FRAME_PING => {
                    if sid != 0 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_PROTOCOL_ERROR,
                            b"ping_nonzero_stream",
                        );
                        break;
                    }
                    if len != 8 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_FRAME_SIZE_ERROR,
                            b"ping_invalid_length",
                        );
                        break;
                    }
                    if self.rx_buf.len() < 17 {
                        break;
                    }
                    let ping_data = self.rx_buf[9..17].to_vec();
                    self.rx_buf.drain(..17);
                    prog = true;
                    if (flags & FLAG_ACK) == 0 {
                        self.pings_without_rpc = self.pings_without_rpc.saturating_add(1);
                        if self.pings_without_rpc > MAX_PINGS_WITHOUT_RPC {
                            self.start_close_with_goaway(
                                now,
                                H2_ERR_ENHANCE_YOUR_CALM,
                                b"ping_flood",
                            );
                            break;
                        }
                        if self.pings_without_rpc <= MAX_KEEPALIVE_PINGS_WITHOUT_RPC {
                            let next_dl = now + self.idle_timeout;
                            self.deadline = if self.requires_auth {
                                next_dl.min(self.created_at + self.pre_auth_timeout)
                            } else {
                                next_dl
                            };
                        }
                        append_h2_frame(&mut self.tx_buf, FRAME_PING, FLAG_ACK, 0, &ping_data);
                    }
                }
                FRAME_WINDOW_UPDATE => {
                    if len != 4 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_FRAME_SIZE_ERROR,
                            b"window_update_invalid_length",
                        );
                        break;
                    }
                    if self.rx_buf.len() < 13 {
                        break;
                    }
                    let inc = (u32::from_be_bytes([
                        self.rx_buf[9],
                        self.rx_buf[10],
                        self.rx_buf[11],
                        self.rx_buf[12],
                    ]) & 0x7fff_ffff) as i64;
                    self.rx_buf.drain(..13);
                    prog = true;
                    if inc == 0 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_PROTOCOL_ERROR,
                            b"window_update_zero",
                        );
                        break;
                    }
                    if sid == 0 {
                        self.conn_send_window += inc;
                        if self.conn_send_window > H2_MAX_WINDOW_SIZE {
                            self.start_close_with_goaway(
                                now,
                                H2_ERR_FLOW_CONTROL_ERROR,
                                b"conn_window_overflow",
                            );
                            break;
                        }
                    }
                    self.zero_progress_control_frames =
                        self.zero_progress_control_frames.saturating_add(1);
                    if self.zero_progress_control_frames > MAX_CONTROL_FRAMES_WITHOUT_RPC {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_ENHANCE_YOUR_CALM,
                            b"control_frame_flood",
                        );
                        break;
                    }
                }
                FRAME_PRIORITY => {
                    if len != 5 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_FRAME_SIZE_ERROR,
                            b"priority_invalid_length",
                        );
                        break;
                    }
                    if self.rx_buf.len() < 14 {
                        break;
                    }
                    self.rx_buf.drain(..14);
                    prog = true;
                    self.zero_progress_control_frames =
                        self.zero_progress_control_frames.saturating_add(1);
                    if self.zero_progress_control_frames > MAX_CONTROL_FRAMES_WITHOUT_RPC {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_ENHANCE_YOUR_CALM,
                            b"control_frame_flood",
                        );
                        break;
                    }
                }
                FRAME_RST_STREAM => {
                    if len != 4 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_FRAME_SIZE_ERROR,
                            b"rst_stream_invalid_length",
                        );
                        break;
                    }
                    if self.rx_buf.len() < 13 {
                        break;
                    }
                    self.rx_buf.drain(..13);
                    prog = true;
                    self.zero_progress_control_frames =
                        self.zero_progress_control_frames.saturating_add(1);
                    if self.zero_progress_control_frames > MAX_CONTROL_FRAMES_WITHOUT_RPC {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_ENHANCE_YOUR_CALM,
                            b"control_frame_flood",
                        );
                        break;
                    }
                }
                FRAME_GOAWAY => return PreAuthPoll::Drop,
                FRAME_DATA => {
                    // Reject DATA frames before any HEADERS frame directly inside the non-blocking
                    // pre-auth gate so withheld 4 MiB DATA headers NEVER wake a worker (`TRA-50`).
                    self.start_close_with_goaway(
                        now,
                        H2_ERR_PROTOCOL_ERROR,
                        b"data_before_headers",
                    );
                    break;
                }
                FRAME_HEADERS => {
                    if sid == 0 {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_PROTOCOL_ERROR,
                            b"headers_stream_zero",
                        );
                        break;
                    }
                    if len > Self::MAX_PRE_AUTH_HEADERS_WIRE_BYTES {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_FRAME_SIZE_ERROR,
                            b"headers_frame_too_large",
                        );
                        break;
                    }
                    // Wait in the non-blocking gate until the full first HEADERS (+ any
                    // CONTINUATION frames ending in END_HEADERS) arrives, bounded strictly by
                    // `self.deadline`, so withheld headers never pin a worker.
                    if self.rx_buf.len() < 9 + len {
                        break;
                    }
                    let pre_authenticated = match self.peeked_auth {
                        Some(cached) => cached,
                        None => {
                            let res = if (flags & FLAG_END_HEADERS) != 0 {
                                match Self::headers_frame_fragment(flags, &self.rx_buf[9..9 + len])
                                {
                                    Some(frag) => self.peek_hpack_pre_authenticated(frag, db),
                                    None => false,
                                }
                            } else {
                                let mut combined = Vec::with_capacity(len);
                                if let Some(first_frag) =
                                    Self::headers_frame_fragment(flags, &self.rx_buf[9..9 + len])
                                {
                                    combined.extend_from_slice(first_frag);
                                }
                                let mut pos = 9 + len;
                                let mut complete = false;
                                let mut proto_err: Option<(u32, &'static [u8])> = None;
                                loop {
                                    if self.rx_buf.len() < pos + 9 {
                                        break;
                                    }
                                    let clen = ((self.rx_buf[pos] as usize) << 16)
                                        | ((self.rx_buf[pos + 1] as usize) << 8)
                                        | (self.rx_buf[pos + 2] as usize);
                                    let ctype = self.rx_buf[pos + 3];
                                    let cflags = self.rx_buf[pos + 4];
                                    let csid = u32::from_be_bytes([
                                        self.rx_buf[pos + 5] & 0x7f,
                                        self.rx_buf[pos + 6],
                                        self.rx_buf[pos + 7],
                                        self.rx_buf[pos + 8],
                                    ]);
                                    if ctype != FRAME_CONTINUATION || csid != sid {
                                        proto_err = Some((
                                            H2_ERR_PROTOCOL_ERROR,
                                            b"expected_continuation",
                                        ));
                                        break;
                                    }
                                    if pos.saturating_add(9).saturating_add(clen)
                                        > Self::MAX_PRE_AUTH_HEADERS_WIRE_BYTES
                                    {
                                        proto_err = Some((
                                            H2_ERR_FRAME_SIZE_ERROR,
                                            b"headers_frame_too_large",
                                        ));
                                        break;
                                    }
                                    if self.rx_buf.len() < pos + 9 + clen {
                                        break;
                                    }
                                    combined
                                        .extend_from_slice(&self.rx_buf[pos + 9..pos + 9 + clen]);
                                    pos += 9 + clen;
                                    if (cflags & FLAG_END_HEADERS) != 0 {
                                        complete = true;
                                        break;
                                    }
                                }
                                if let Some((code, msg)) = proto_err {
                                    self.start_close_with_goaway(now, code, msg);
                                    break;
                                }
                                if !complete {
                                    // Keep waiting in the non-blocking gate until END_HEADERS arrives.
                                    break;
                                }
                                self.peek_hpack_pre_authenticated(&combined, db)
                            };
                            self.peeked_auth = Some(res);
                            res
                        }
                    };
                    if pre_authenticated {
                        return PreAuthPoll::Handoff {
                            pre_authenticated: true,
                            pa_guard: None,
                        };
                    }
                    // Unauthenticated RPCs (e.g. Health/Check, BasicAuth Handshake, or cold-cache
                    // remote-JWKS OIDC) share at most half the worker pool so authenticated clients
                    // always have dedicated free workers.
                    let prev = pre_auth_workers.fetch_add(1, Ordering::AcqRel);
                    if prev < max_pre_auth_workers {
                        return PreAuthPoll::Handoff {
                            pre_authenticated: false,
                            pa_guard: Some(pre_auth_workers.clone()),
                        };
                    }
                    pre_auth_workers.fetch_sub(1, Ordering::AcqRel);
                    // Wait in the non-blocking gate until a pre-auth worker frees up or `deadline` fires.
                    break;
                }
                _ => {
                    // RFC 7540 §4.1: ignore unknown frame types without waking a worker.
                    if len > MAX_CONTROL_FRAME_WIRE_BYTES {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_FRAME_SIZE_ERROR,
                            b"unknown_frame_too_large",
                        );
                        break;
                    }
                    if self.rx_buf.len() < 9 + len {
                        break;
                    }
                    self.rx_buf.drain(..9 + len);
                    prog = true;
                    self.zero_progress_control_frames =
                        self.zero_progress_control_frames.saturating_add(1);
                    if self.zero_progress_control_frames > MAX_CONTROL_FRAMES_WITHOUT_RPC {
                        self.start_close_with_goaway(
                            now,
                            H2_ERR_ENHANCE_YOUR_CALM,
                            b"control_frame_flood",
                        );
                        break;
                    }
                }
            }
        }

        if self.flush_tx_nb().is_err() {
            return PreAuthPoll::Drop;
        }
        if self.closing_deadline.is_some() && !self.transport.has_pending_tx(&self.tx_buf) {
            self.transport.shutdown_write();
            return PreAuthPoll::Drop;
        }
        PreAuthPoll::Pending(prog)
    }

    fn into_handoff(
        self,
        pre_authenticated: bool,
        pa_guard: Option<Arc<AtomicUsize>>,
    ) -> Option<PreAuthHandoff> {
        let transport = match self.transport.into_blocking(&self.tx_buf) {
            Some(t) => t,
            None => {
                if let Some(g) = pa_guard {
                    g.fetch_sub(1, Ordering::AcqRel);
                }
                return None;
            }
        };
        Some(PreAuthHandoff {
            transport,
            meta: PreAuthHandoffMeta {
                rx_leftover: self.rx_buf,
                peer_max_frame_size: self.peer_max_frame_size,
                peer_initial_window_size: self.peer_initial_window_size,
                conn_send_window: self.conn_send_window,
                pings_without_rpc: self.pings_without_rpc,
                zero_progress_control_frames: self.zero_progress_control_frames,
                pre_authenticated,
            },
            pa_guard,
            fd_permit: self.fd_permit,
        })
    }

    fn close_on_shutdown(mut self) {
        if self.preface_done && !self.transport.is_handshaking() {
            append_h2_goaway(&mut self.tx_buf, 0, H2_ERR_NO_ERROR, b"server_shutdown");
            let _ = self.flush_tx_nb();
            self.transport.shutdown_write();
        }
    }
}

struct H2ConnState<'a> {
    stream: MaybeTlsStream,
    prefetched_rx: VecDeque<u8>,
    shutdown: &'a AtomicBool,
    draining: &'a AtomicBool,
    peer_max_frame_size: usize,
    peer_initial_window_size: i64,
    conn_send_window: i64,
    active_stream_send_window: i64,
    last_stream_id: u32,
    idle_timeout: Duration,
    last_activity: Instant,
    authenticated: bool,
    pre_auth_deadline: Instant,
    pre_auth_counter: Option<Arc<AtomicUsize>>,
    streams: HashMap<u32, StreamState>,
    total_conn_buffered_bytes: usize,
    pending_frames: VecDeque<H2Frame>,
    pending_frames_bytes: usize,
    pings_without_rpc: usize,
    zero_progress_control_frames: usize,
    active_rpc_send_deadline: Option<Instant>,
    active_rpc_stall_cycles: usize,
    peer_goaway: bool,
    goaway_sent: bool,
}

impl Drop for H2ConnState<'_> {
    fn drop(&mut self) {
        if let Some(counter) = self.pre_auth_counter.take() {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl<'a> H2ConnState<'a> {
    fn new(
        stream: MaybeTlsStream,
        shutdown: &'a AtomicBool,
        draining: &'a AtomicBool,
        idle_timeout: Duration,
        pre_auth_timeout: Duration,
        requires_auth: bool,
        pre_auth_counter: Option<Arc<AtomicUsize>>,
    ) -> Self {
        let now = Instant::now();
        Self {
            stream,
            prefetched_rx: VecDeque::new(),
            shutdown,
            draining,
            peer_max_frame_size: H2_DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window_size: H2_DEFAULT_INITIAL_WINDOW_SIZE,
            conn_send_window: H2_DEFAULT_INITIAL_WINDOW_SIZE,
            active_stream_send_window: H2_DEFAULT_INITIAL_WINDOW_SIZE,
            last_stream_id: 0,
            idle_timeout,
            last_activity: now,
            authenticated: !requires_auth,
            pre_auth_deadline: now + pre_auth_timeout.min(idle_timeout),
            pre_auth_counter,
            streams: HashMap::new(),
            total_conn_buffered_bytes: 0,
            pending_frames: VecDeque::new(),
            pending_frames_bytes: 0,
            pings_without_rpc: 0,
            zero_progress_control_frames: 0,
            active_rpc_send_deadline: None,
            active_rpc_stall_cycles: 0,
            peer_goaway: false,
            goaway_sent: false,
        }
    }

    fn mark_authenticated(&mut self) {
        self.authenticated = true;
        if let Some(counter) = self.pre_auth_counter.take() {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn read_from_transport(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
        if !self.prefetched_rx.is_empty() {
            let take = dst.len().min(self.prefetched_rx.len());
            for slot in &mut dst[..take] {
                *slot = self.prefetched_rx.pop_front().unwrap();
            }
            return Ok(take);
        }
        self.stream.read(dst)
    }

    fn note_productive_activity(&mut self) {
        if self.authenticated {
            self.last_activity = Instant::now();
        }
    }

    fn note_rpc_completed(&mut self) {
        if self.authenticated {
            self.last_activity = Instant::now();
            self.pings_without_rpc = 0;
            self.zero_progress_control_frames = 0;
        }
    }

    fn note_zero_progress_control_frame(&mut self) -> bool {
        self.zero_progress_control_frames = self.zero_progress_control_frames.saturating_add(1);
        if self.zero_progress_control_frames > MAX_CONTROL_FRAMES_WITHOUT_RPC {
            self.send_goaway(H2_ERR_ENHANCE_YOUR_CALM, b"control_frame_flood");
            return false;
        }
        true
    }

    fn send_goaway(&mut self, error_code: u32, debug_data: &[u8]) {
        if self.goaway_sent {
            return;
        }
        self.goaway_sent = true;
        let _ = send_h2_goaway(&mut self.stream, self.last_stream_id, error_code, debug_data);
    }

    fn remove_stream(&mut self, sid: u32) -> Option<StreamState> {
        let removed = self.streams.remove(&sid)?;
        self.total_conn_buffered_bytes =
            self.total_conn_buffered_bytes.saturating_sub(removed.data.len());
        Some(removed)
    }

    fn apply_peer_settings(
        &mut self,
        flags: u8,
        sid: u32,
        payload: &[u8],
        active_stream_id: Option<u32>,
    ) -> std::io::Result<bool> {
        if sid != 0 {
            self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"settings_nonzero_stream");
            return Ok(false);
        }
        if (flags & FLAG_ACK) != 0 {
            if !payload.is_empty() {
                self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"settings_ack_nonempty");
                return Ok(false);
            }
            return Ok(true);
        }
        if !payload.len().is_multiple_of(6) {
            self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"settings_invalid_length");
            return Ok(false);
        }
        for chunk in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                0x04 => {
                    // SETTINGS_INITIAL_WINDOW_SIZE (RFC 7540 §6.5.2 / §6.9.2)
                    if (val as i64) > H2_MAX_WINDOW_SIZE {
                        self.send_goaway(
                            H2_ERR_FLOW_CONTROL_ERROR,
                            b"initial_window_size_overflow",
                        );
                        return Ok(false);
                    }
                    let delta = (val as i64) - self.peer_initial_window_size;
                    self.peer_initial_window_size = val as i64;
                    for entry in self.streams.values_mut() {
                        entry.send_window += delta;
                        if entry.send_window > H2_MAX_WINDOW_SIZE {
                            self.send_goaway(
                                H2_ERR_FLOW_CONTROL_ERROR,
                                b"stream_window_overflow",
                            );
                            return Ok(false);
                        }
                    }
                    if active_stream_id.is_some() {
                        self.active_stream_send_window += delta;
                        if self.active_stream_send_window > H2_MAX_WINDOW_SIZE {
                            self.send_goaway(
                                H2_ERR_FLOW_CONTROL_ERROR,
                                b"active_stream_window_overflow",
                            );
                            return Ok(false);
                        }
                    }
                }
                0x05 => {
                    // SETTINGS_MAX_FRAME_SIZE (RFC 7540 §6.5.2: 16_384..=16_777_215)
                    let sz = val as usize;
                    if !(H2_MIN_MAX_FRAME_SIZE..=H2_MAX_ALLOWED_FRAME_SIZE).contains(&sz) {
                        self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"invalid_max_frame_size");
                        return Ok(false);
                    }
                    self.peer_max_frame_size = sz;
                }
                _ => {}
            }
        }
        write_h2_frame(&mut self.stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
        self.stream.flush()?;
        Ok(true)
    }

    fn apply_window_update(
        &mut self,
        sid: u32,
        payload: &[u8],
        active_stream_id: Option<u32>,
    ) -> std::io::Result<bool> {
        if payload.len() != 4 {
            self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"window_update_invalid_length");
            return Ok(false);
        }
        let inc = (u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            & 0x7fff_ffff) as i64;
        if inc == 0 {
            if sid == 0 {
                self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"conn_window_update_zero");
                return Ok(false);
            }
            let _ = write_h2_frame(
                &mut self.stream,
                FRAME_RST_STREAM,
                0,
                sid,
                &H2_ERR_PROTOCOL_ERROR.to_be_bytes(),
            );
            let _ = self.stream.flush();
            self.remove_stream(sid);
            if active_stream_id == Some(sid) {
                return Ok(false);
            }
            return Ok(true);
        }
        if sid == 0 {
            self.conn_send_window += inc;
            if self.conn_send_window > H2_MAX_WINDOW_SIZE {
                self.send_goaway(H2_ERR_FLOW_CONTROL_ERROR, b"conn_window_overflow");
                return Ok(false);
            }
        } else if active_stream_id == Some(sid) {
            self.active_stream_send_window += inc;
            if self.active_stream_send_window > H2_MAX_WINDOW_SIZE {
                let _ = write_h2_frame(
                    &mut self.stream,
                    FRAME_RST_STREAM,
                    0,
                    sid,
                    &H2_ERR_FLOW_CONTROL_ERROR.to_be_bytes(),
                );
                let _ = self.stream.flush();
                return Ok(false);
            }
        } else if let Some(entry) = self.streams.get_mut(&sid) {
            entry.send_window += inc;
            if entry.send_window > H2_MAX_WINDOW_SIZE {
                let _ = write_h2_frame(
                    &mut self.stream,
                    FRAME_RST_STREAM,
                    0,
                    sid,
                    &H2_ERR_FLOW_CONTROL_ERROR.to_be_bytes(),
                );
                let _ = self.stream.flush();
                self.remove_stream(sid);
            }
        }
        Ok(true)
    }

    fn read_frame_poll(&mut self, poll_timeout: Duration) -> std::io::Result<H2ReadOutcome> {
        if let Some(frame) = self.pending_frames.pop_front() {
            self.pending_frames_bytes = self.pending_frames_bytes.saturating_sub(frame.3.len());
            return Ok(H2ReadOutcome::Frame(frame));
        }
        let deadline_cap = if !self.authenticated {
            Some(self.pre_auth_deadline)
        } else {
            None
        };
        self.read_frame_from_socket_poll(poll_timeout, None, deadline_cap)
    }

    fn read_frame_from_socket_poll(
        &mut self,
        poll_timeout: Duration,
        max_queued_frame_bytes: Option<usize>,
        deadline_cap: Option<Instant>,
    ) -> std::io::Result<H2ReadOutcome> {
        const MAX_HEADER_FRAME_WIRE_BYTES: usize = 64 * 1024 + 512;
        const MAX_CONTROL_FRAME_WIRE_BYTES: usize = 16 * 1024;
        const MAX_UNKNOWN_FRAME_WIRE_BYTES: usize = 16 * 1024;

        let mut hdr = [0u8; 9];
        let mut filled = 0usize;
        self.stream
            .set_read_timeout(Some(poll_timeout.max(Duration::from_millis(1))))?;
        loop {
            match self.read_from_transport(&mut hdr[filled..]) {
                Ok(0) => return Ok(H2ReadOutcome::Eof),
                Ok(n) => {
                    filled += n;
                    break;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(H2ReadOutcome::PollTimeout);
                }
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return Ok(H2ReadOutcome::Eof);
                }
                Err(e) => return Err(e),
            }
        }

        // First byte(s) of a frame arrived: finish the 9-byte header incrementally with a hard
        // wall-clock deadline and frequent shutdown/drain checks (no blocking `read_exact`!).
        let base_dur = H2_FRAME_BASE_DEADLINE.min(self.idle_timeout);
        let mut hdr_deadline = Instant::now() + base_dur;
        if let Some(cap) = deadline_cap {
            hdr_deadline = hdr_deadline.min(cap);
        }
        while filled < 9 {
            if self.shutdown.load(Ordering::SeqCst) {
                self.send_goaway(H2_ERR_NO_ERROR, b"server_shutdown");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "server shutdown while reading HTTP/2 frame header",
                ));
            }
            if max_queued_frame_bytes.is_none()
                && self.draining.load(Ordering::SeqCst)
                && self.streams.is_empty()
                && self.prefetched_rx.is_empty()
            {
                self.send_goaway(H2_ERR_NO_ERROR, b"server_draining");
                return Ok(H2ReadOutcome::Eof);
            }
            let now = Instant::now();
            if now >= hdr_deadline {
                self.send_goaway(H2_ERR_NO_ERROR, b"frame_header_timeout");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTP/2 frame header deadline exceeded",
                ));
            }
            let step = hdr_deadline
                .saturating_duration_since(now)
                .min(H2_READ_POLL_QUANTUM)
                .max(Duration::from_millis(1));
            self.stream.set_read_timeout(Some(step))?;
            match self.read_from_transport(&mut hdr[filled..]) {
                Ok(0) => return Ok(H2ReadOutcome::Eof),
                Ok(n) => filled += n,
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return Ok(H2ReadOutcome::Eof);
                }
                Err(e) => return Err(e),
            }
        }

        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let ftype = hdr[3];
        let flags = hdr[4];
        let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        if len > MAX_H2_FRAME_SIZE {
            self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"frame_exceeds_max_size");
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP/2 frame exceeds maximum frame size",
            ));
        }

        // Validate frame type, stream ID, and frame-size / queue-cap bounds BEFORE allocating
        // ANY payload memory or reading payload bytes off the socket!
        match ftype {
            FRAME_PING => {
                if stream_id != 0 {
                    self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"ping_nonzero_stream");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 PING on non-zero stream",
                    ));
                }
                if len != 8 {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"ping_invalid_length");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 PING invalid payload length",
                    ));
                }
            }
            FRAME_WINDOW_UPDATE => {
                if len != 4 {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"window_update_invalid_length");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 WINDOW_UPDATE invalid payload length",
                    ));
                }
            }
            FRAME_RST_STREAM => {
                if stream_id == 0 {
                    self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"rst_stream_zero");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 RST_STREAM on stream 0",
                    ));
                }
                if len != 4 {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"rst_stream_invalid_length");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 RST_STREAM invalid payload length",
                    ));
                }
            }
            FRAME_SETTINGS => {
                if stream_id != 0 {
                    self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"settings_nonzero_stream");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 SETTINGS on non-zero stream",
                    ));
                }
                if ((flags & FLAG_ACK) != 0 && len != 0)
                    || !len.is_multiple_of(6)
                    || len > MAX_CONTROL_FRAME_WIRE_BYTES
                {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"settings_invalid_length");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 SETTINGS invalid payload length",
                    ));
                }
            }
            FRAME_PRIORITY => {
                if stream_id == 0 {
                    self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"priority_stream_zero");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 PRIORITY on stream 0",
                    ));
                }
                if len != 5 {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"priority_invalid_length");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 PRIORITY invalid payload length",
                    ));
                }
            }
            FRAME_GOAWAY => {
                if stream_id != 0 {
                    self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"goaway_nonzero_stream");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 GOAWAY on non-zero stream",
                    ));
                }
                if !(8..=MAX_CONTROL_FRAME_WIRE_BYTES).contains(&len) {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"goaway_invalid_length");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 GOAWAY invalid payload length",
                    ));
                }
            }
            FRAME_PUSH_PROMISE => {
                self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"client_push_promise_forbidden");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP/2 client sent forbidden PUSH_PROMISE frame",
                ));
            }
            FRAME_HEADERS | FRAME_CONTINUATION => {
                if len > MAX_HEADER_FRAME_WIRE_BYTES {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"header_frame_too_large");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 header frame exceeds maximum size",
                    ));
                }
                if let Some(rem_budget) = max_queued_frame_bytes
                    && (self.pending_frames.len() >= MAX_QUEUED_H2_FRAMES || len > rem_budget)
                {
                    self.send_goaway(H2_ERR_ENHANCE_YOUR_CALM, b"pending_frame_bytes_exceeded");
                    return Err(std::io::Error::other(
                        "HTTP/2 pending frame queue byte cap exceeded",
                    ));
                }
            }
            FRAME_DATA => {
                if let Some(rem_budget) = max_queued_frame_bytes
                    && (self.pending_frames.len() >= MAX_QUEUED_H2_FRAMES || len > rem_budget)
                {
                    self.send_goaway(H2_ERR_ENHANCE_YOUR_CALM, b"pending_frame_bytes_exceeded");
                    return Err(std::io::Error::other(
                        "HTTP/2 pending frame queue byte cap exceeded",
                    ));
                }
            }
            _ => {
                // Unknown HTTP/2 extension frames: NEVER queue during flow-control backpressure
                // and NEVER allocate oversized payloads!
                if let Some(rem_budget) = max_queued_frame_bytes {
                    if len > rem_budget {
                        self.send_goaway(
                            H2_ERR_ENHANCE_YOUR_CALM,
                            b"unknown_frame_exceeds_queue_cap",
                        );
                    } else {
                        self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"unknown_frame_rejected");
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 unknown frame rejected during backpressure",
                    ));
                }
                if len > MAX_UNKNOWN_FRAME_WIRE_BYTES {
                    self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"unknown_frame_too_large");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP/2 unknown frame exceeds size cap",
                    ));
                }
            }
        }

        // Incremental buffer growth + hard per-frame wall-clock deadline (scaled by frame size for
        // legitimate large DATA frames, bounded by `H2_FRAME_MAX_DEADLINE` & `deadline_cap`).
        let mut payload = Vec::with_capacity(len.min(H2_FRAME_CHUNK_BYTES));
        if len > 0 {
            let throughput_bonus = if ftype == FRAME_DATA {
                Duration::from_secs((len / (256 * 1024)) as u64)
            } else {
                Duration::ZERO
            };
            let frame_dur = base_dur
                .saturating_add(throughput_bonus)
                .min(H2_FRAME_MAX_DEADLINE)
                .min(self.idle_timeout.max(base_dur));
            let mut body_deadline = Instant::now() + frame_dur;
            if let Some(cap) = deadline_cap {
                body_deadline = body_deadline.min(cap);
            }
            let mut tmp = [0u8; H2_FRAME_CHUNK_BYTES];
            let mut last_step = Duration::ZERO;
            while payload.len() < len {
                if self.shutdown.load(Ordering::SeqCst) {
                    self.send_goaway(H2_ERR_NO_ERROR, b"server_shutdown");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "server shutdown while reading HTTP/2 frame payload",
                    ));
                }
                if max_queued_frame_bytes.is_none()
                    && self.draining.load(Ordering::SeqCst)
                    && self.streams.is_empty()
                    && self.prefetched_rx.is_empty()
                {
                    self.send_goaway(H2_ERR_NO_ERROR, b"server_draining");
                    return Ok(H2ReadOutcome::Eof);
                }
                let now = Instant::now();
                if now >= body_deadline {
                    self.send_goaway(H2_ERR_NO_ERROR, b"frame_body_timeout");
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "HTTP/2 frame payload deadline exceeded",
                    ));
                }
                let step = body_deadline
                    .saturating_duration_since(now)
                    .min(H2_READ_POLL_QUANTUM)
                    .max(Duration::from_millis(1));
                if step != last_step {
                    self.stream.set_read_timeout(Some(step))?;
                    last_step = step;
                }
                let want = (len - payload.len()).min(tmp.len());
                match self.read_from_transport(&mut tmp[..want]) {
                    Ok(0) => return Ok(H2ReadOutcome::Eof),
                    Ok(n) => payload.extend_from_slice(&tmp[..n]),
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(ref e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        return Ok(H2ReadOutcome::Eof);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(H2ReadOutcome::Frame((ftype, flags, stream_id, payload)))
    }

    fn write_headers_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        hdr_block: &[u8],
    ) -> std::io::Result<()> {
        let max_frame = self.peer_max_frame_size.max(H2_MIN_MAX_FRAME_SIZE);
        if hdr_block.len() <= max_frame {
            let flags = FLAG_END_HEADERS | if end_stream { FLAG_END_STREAM } else { 0 };
            return write_h2_frame(&mut self.stream, FRAME_HEADERS, flags, stream_id, hdr_block);
        }
        let chunks: Vec<&[u8]> = hdr_block.chunks(max_frame).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_first = idx == 0;
            let is_last = idx + 1 == chunks.len();
            if is_first {
                let flags = if end_stream { FLAG_END_STREAM } else { 0 };
                write_h2_frame(&mut self.stream, FRAME_HEADERS, flags, stream_id, chunk)?;
            } else {
                let flags = if is_last { FLAG_END_HEADERS } else { 0 };
                write_h2_frame(&mut self.stream, FRAME_CONTINUATION, flags, stream_id, chunk)?;
            }
        }
        Ok(())
    }

    /// Block cleanly for peer `WINDOW_UPDATE` / `SETTINGS_INITIAL_WINDOW_SIZE` credit while
    /// servicing control frames (`PING`, `SETTINGS`, `RST_STREAM`, `GOAWAY`) and buffering any
    /// interleaved valid stream frames up to `MAX_QUEUED_H2_BYTES` (512 KiB).
    /// Enforces a NON-RESETTABLE `stall_deadline` so trickling 1-byte `WINDOW_UPDATE`s or `PING`s
    /// can never pin a worker thread indefinitely! Returns `Ok(true)` once send window > 0, or
    /// `Ok(false)` if this stream was reset (`RST_STREAM` / `WINDOW_UPDATE(0)`).
    fn wait_for_send_window(
        &mut self,
        stream_id: u32,
        stall_deadline: Instant,
    ) -> std::io::Result<bool> {
        self.stream.flush()?;
        self.active_rpc_stall_cycles = self.active_rpc_stall_cycles.saturating_add(1);
        if self.active_rpc_stall_cycles > MAX_WINDOW_STALL_CYCLES_PER_RPC {
            self.send_goaway(H2_ERR_ENHANCE_YOUR_CALM, b"send_window_trickle");
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTP/2 excessive WINDOW_UPDATE trickle stalls",
            ));
        }
        while self.conn_send_window <= 0 || self.active_stream_send_window <= 0 {
            if self.shutdown.load(Ordering::SeqCst) {
                self.send_goaway(H2_ERR_NO_ERROR, b"server_shutdown");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "server shutdown while waiting for HTTP/2 WINDOW_UPDATE",
                ));
            }
            let now = Instant::now();
            if now >= stall_deadline {
                self.send_goaway(H2_ERR_ENHANCE_YOUR_CALM, b"send_window_stall_timeout");
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTP/2 non-resettable send window stall deadline exceeded",
                ));
            }
            let rem = stall_deadline
                .saturating_duration_since(now)
                .min(H2_READ_POLL_QUANTUM);
            let rem_queue_bytes = MAX_QUEUED_H2_BYTES.saturating_sub(self.pending_frames_bytes);
            match self.read_frame_from_socket_poll(
                rem,
                Some(rem_queue_bytes),
                Some(stall_deadline),
            )? {
                H2ReadOutcome::PollTimeout => continue,
                H2ReadOutcome::Eof => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "peer closed while waiting for HTTP/2 WINDOW_UPDATE",
                    ));
                }
                H2ReadOutcome::Frame((ftype, flags, sid, payload)) => match ftype {
                    FRAME_WINDOW_UPDATE => {
                        if !self.apply_window_update(sid, &payload, Some(stream_id))? {
                            if self.goaway_sent {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "HTTP/2 connection flow control violation",
                                ));
                            }
                            return Ok(false);
                        }
                        if sid != 0 && sid != stream_id && !self.note_zero_progress_control_frame()
                        {
                            return Err(std::io::Error::other("HTTP/2 control frame flood"));
                        }
                    }
                    FRAME_SETTINGS => {
                        if !self.apply_peer_settings(flags, sid, &payload, Some(stream_id))? {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "HTTP/2 invalid peer SETTINGS",
                            ));
                        }
                        if !self.note_zero_progress_control_frame() {
                            return Err(std::io::Error::other("HTTP/2 control frame flood"));
                        }
                    }
                    FRAME_PING => {
                        if sid != 0 {
                            self.send_goaway(H2_ERR_PROTOCOL_ERROR, b"ping_nonzero_stream");
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "HTTP/2 PING on non-zero stream",
                            ));
                        }
                        if payload.len() != 8 {
                            self.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"ping_invalid_length");
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "HTTP/2 PING invalid payload length",
                            ));
                        }
                        if !self.note_zero_progress_control_frame() {
                            return Err(std::io::Error::other("HTTP/2 control frame flood"));
                        }
                        if (flags & FLAG_ACK) == 0 {
                            write_h2_frame(&mut self.stream, FRAME_PING, FLAG_ACK, 0, &payload)?;
                            self.stream.flush()?;
                        }
                    }
                    FRAME_PRIORITY => {
                        if !self.note_zero_progress_control_frame() {
                            return Err(std::io::Error::other("HTTP/2 control frame flood"));
                        }
                    }
                    FRAME_RST_STREAM => {
                        if sid == stream_id {
                            return Ok(false);
                        }
                        self.remove_stream(sid);
                        if !self.note_zero_progress_control_frame() {
                            return Err(std::io::Error::other("HTTP/2 control frame flood"));
                        }
                    }
                    FRAME_GOAWAY => {
                        self.peer_goaway = true;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "peer sent GOAWAY while streaming response",
                        ));
                    }
                    FRAME_DATA | FRAME_HEADERS | FRAME_CONTINUATION => {
                        if self.pending_frames.len() >= MAX_QUEUED_H2_FRAMES
                            || self.pending_frames_bytes.saturating_add(payload.len())
                                > MAX_QUEUED_H2_BYTES
                        {
                            self.send_goaway(
                                H2_ERR_ENHANCE_YOUR_CALM,
                                b"pending_frame_bytes_exceeded",
                            );
                            return Err(std::io::Error::other(
                                "HTTP/2 pending frame queue exceeded",
                            ));
                        }
                        self.pending_frames_bytes =
                            self.pending_frames_bytes.saturating_add(payload.len());
                        self.pending_frames.push_back((ftype, flags, sid, payload));
                    }
                    _ => {
                        self.send_goaway(H2_ERR_ENHANCE_YOUR_CALM, b"unknown_frame_rejected");
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "HTTP/2 unknown frame rejected during backpressure",
                        ));
                    }
                },
            }
        }
        Ok(true)
    }

    fn compute_send_deadline(&self, total_bytes: usize) -> Instant {
        let base = H2_SEND_WINDOW_BASE_STALL.min(self.idle_timeout);
        let scaled = Duration::from_secs((total_bytes / (256 * 1024)) as u64)
            .min(H2_SEND_WINDOW_MAX_STALL)
            .min(self.idle_timeout);
        let dl = Instant::now() + base.saturating_add(scaled).min(H2_SEND_WINDOW_MAX_STALL);
        if !self.authenticated {
            // While unauthenticated (e.g. Health/Check with peer INITIAL_WINDOW_SIZE=0), strictly
            // cap send-window waits at `pre_auth_deadline` and at most 500ms (`TRA-50`).
            dl.min(self.pre_auth_deadline)
                .min(Instant::now() + Duration::from_millis(500))
        } else {
            dl
        }
    }

    fn send_data_flow_controlled(
        &mut self,
        stream_id: u32,
        mut bytes: &[u8],
    ) -> std::io::Result<bool> {
        let mut stall_deadline = self
            .active_rpc_send_deadline
            .unwrap_or_else(|| self.compute_send_deadline(bytes.len()));
        if !self.authenticated {
            stall_deadline = stall_deadline
                .min(self.pre_auth_deadline)
                .min(Instant::now() + Duration::from_millis(500));
        }
        while !bytes.is_empty() {
            if (self.conn_send_window <= 0 || self.active_stream_send_window <= 0)
                && !self.wait_for_send_window(stream_id, stall_deadline)?
            {
                return Ok(false);
            }
            let avail = self
                .conn_send_window
                .min(self.active_stream_send_window)
                .max(0) as usize;
            let max_chunk = self
                .peer_max_frame_size
                .max(H2_MIN_MAX_FRAME_SIZE)
                .min(avail);
            let n = bytes.len().min(max_chunk);
            if n == 0 {
                continue;
            }
            write_h2_frame(&mut self.stream, FRAME_DATA, 0, stream_id, &bytes[..n])?;
            self.conn_send_window -= n as i64;
            self.active_stream_send_window -= n as i64;
            bytes = &bytes[n..];
        }
        Ok(true)
    }
}

/// Immediately authenticate an HTTP/2 gRPC stream as soon as `FLAG_END_HEADERS` completes
/// (BEFORE buffering any `DATA` frames) to eliminate pre-auth memory DoS (P1-5).
fn authorize_h2_stream_on_end_headers(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    entry: &mut StreamState,
    db: &TrajectDb,
    draining: &AtomicBool,
) -> std::io::Result<bool> {
    entry.headers_complete = true;
    let path = entry.headers.get(":path").map(|s| s.as_str()).unwrap_or("");
    if path == "/grpc.health.v1.Health/Check" {
        entry.is_health_check = true;
        return Ok(true);
    }
    if draining.load(Ordering::SeqCst) {
        send_grpc_error(conn, stream_id, GRPC_UNAVAILABLE, "server is draining")?;
        return Ok(false);
    }
    let is_handshake = path == "/arrow.flight.protocol.FlightService/Handshake";
    entry.is_handshake = is_handshake;
    let api_key = extract_grpc_api_key(&entry.headers);
    if is_handshake && api_key.is_none() && !entry.headers.contains_key("authorization") {
        // Allow PyArrow/Flight clients that supply `BasicAuth` inside `HandshakeRequest.payload`
        // (strictly bounded by `MAX_HANDSHAKE_DATA_BYTES = 16 KiB` and fail-closed in dispatch!).
        return Ok(true);
    }
    match db.authenticate_http_bearer(api_key.as_deref()) {
        Ok(p) => {
            // Immediately promote the connection to authenticated once credentials validate at
            // `END_HEADERS` so legitimate slow first uploads (e.g. DATA arriving >2s later or
            // multi-MiB DoPut streams) are never killed by `pre_auth_deadline` (`TRA-50`).
            conn.mark_authenticated();
            entry.principal = Some(p);
            entry.auth_token = api_key;
            Ok(true)
        }
        Err(crate::engine::HttpAuthFailure::Unauthorized(msg)) => {
            send_grpc_error(conn, stream_id, GRPC_UNAUTHENTICATED, &msg)?;
            Ok(false)
        }
        Err(crate::engine::HttpAuthFailure::Forbidden(msg)) => {
            send_grpc_error(conn, stream_id, GRPC_PERMISSION_DENIED, &msg)?;
            Ok(false)
        }
        Err(crate::engine::HttpAuthFailure::Unavailable(msg)) => {
            send_grpc_error(conn, stream_id, GRPC_UNAVAILABLE, &msg)?;
            Ok(false)
        }
    }
}

#[cfg(test)]
fn read_h2_frame<R: Read>(r: &mut R) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    if len > MAX_H2_FRAME_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP/2 frame exceeds maximum frame size",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok(Some((ftype, flags, stream_id, payload)))
}

fn write_h2_frame<W: Write>(
    w: &mut W,
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

fn send_h2_goaway<W: Write>(
    w: &mut W,
    last_stream_id: u32,
    error_code: u32,
    debug_data: &[u8],
) -> std::io::Result<()> {
    let mut payload = Vec::with_capacity(8 + debug_data.len());
    payload.extend_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
    payload.extend_from_slice(&error_code.to_be_bytes());
    payload.extend_from_slice(debug_data);
    write_h2_frame(w, FRAME_GOAWAY, 0, 0, &payload)?;
    w.flush()
}

#[allow(clippy::too_many_arguments)]
fn handle_h2_connection(
    mut stream: MaybeTlsStream,
    db: &TrajectDb,
    shutdown: &AtomicBool,
    draining: &AtomicBool,
    requests_total: &AtomicU64,
    flight_state: &FlightSqlSessionState,
    idle_timeout: Duration,
    pre_auth_timeout: Duration,
    prefetched: Option<PreAuthHandoffMeta>,
    pre_auth_counter: Option<Arc<AtomicUsize>>,
) {
    const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
    const MAX_DECODED_HEADERS_PER_STREAM: usize = 64;
    const MAX_DECODED_HEADER_BYTES_PER_STREAM: usize = 64 * 1024;
    const MAX_OPEN_STREAMS: usize = 64;
    const MAX_CONN_BUFFERED_BYTES: usize = 32 * 1024 * 1024;
    const MAX_HEALTH_CHECK_DATA_BYTES: usize = 64 * 1024;

    let requires_auth = db.requires_auth();
    let mut conn = if let Some(meta) = prefetched {
        let mut c = H2ConnState::new(
            stream,
            shutdown,
            draining,
            idle_timeout,
            pre_auth_timeout,
            requires_auth,
            pre_auth_counter,
        );
        let now = Instant::now();
        c.prefetched_rx = VecDeque::from(meta.rx_leftover);
        c.peer_max_frame_size = meta.peer_max_frame_size;
        c.peer_initial_window_size = meta.peer_initial_window_size;
        c.conn_send_window = meta.conn_send_window;
        c.active_stream_send_window = meta.peer_initial_window_size;
        // Start the worker-phase budget fresh on pickup so channel queue wait never burns the
        // connection's pre-auth budget (`TRA-50`).
        c.last_activity = now;
        c.pre_auth_deadline = now + pre_auth_timeout.min(idle_timeout);
        if meta.pre_authenticated {
            c.mark_authenticated();
        }
        c.pings_without_rpc = meta.pings_without_rpc;
        c.zero_progress_control_frames = meta.zero_progress_control_frames;
        c
    } else {
        // Enforce bounded preface deadline with short poll iterations so slow/half-open connections
        // never wedge worker threads or delay graceful shutdown/drain!
        let preface_dur = if requires_auth {
            Duration::from_secs(10).min(pre_auth_timeout).min(idle_timeout)
        } else {
            Duration::from_secs(10).min(idle_timeout)
        };
        let preface_deadline = Instant::now() + preface_dur;
        let mut preface = [0u8; 24];
        let mut preface_filled = 0usize;
        while preface_filled < preface.len() {
            if shutdown.load(Ordering::SeqCst) || draining.load(Ordering::SeqCst) {
                if let Some(c) = pre_auth_counter {
                    c.fetch_sub(1, Ordering::AcqRel);
                }
                return;
            }
            let now = Instant::now();
            if now >= preface_deadline {
                if let Some(c) = pre_auth_counter {
                    c.fetch_sub(1, Ordering::AcqRel);
                }
                return;
            }
            let step = preface_deadline
                .saturating_duration_since(now)
                .min(H2_READ_POLL_QUANTUM)
                .max(Duration::from_millis(1));
            if stream.set_read_timeout(Some(step)).is_err() {
                if let Some(c) = pre_auth_counter {
                    c.fetch_sub(1, Ordering::AcqRel);
                }
                return;
            }
            match stream.read(&mut preface[preface_filled..]) {
                Ok(0) => {
                    if let Some(c) = pre_auth_counter {
                        c.fetch_sub(1, Ordering::AcqRel);
                    }
                    return;
                }
                Ok(n) => {
                    preface_filled += n;
                    if preface[..preface_filled] != H2_PREFACE[..preface_filled] {
                        if let Some(c) = pre_auth_counter {
                            c.fetch_sub(1, Ordering::AcqRel);
                        }
                        return;
                    }
                }
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => {
                    if let Some(c) = pre_auth_counter {
                        c.fetch_sub(1, Ordering::AcqRel);
                    }
                    return;
                }
            }
        }
        // Send server SETTINGS: MAX_FRAME_SIZE = 1 MiB, INITIAL_WINDOW_SIZE = 16 MiB
        let mut settings = Vec::with_capacity(12);
        settings.extend_from_slice(&4u16.to_be_bytes()); // SETTINGS_INITIAL_WINDOW_SIZE
        settings.extend_from_slice(&(16u32 * 1024 * 1024).to_be_bytes());
        settings.extend_from_slice(&5u16.to_be_bytes()); // SETTINGS_MAX_FRAME_SIZE
        settings.extend_from_slice(&(1024u32 * 1024).to_be_bytes());
        if write_h2_frame(&mut stream, FRAME_SETTINGS, 0, 0, &settings).is_err() {
            if let Some(c) = pre_auth_counter {
                c.fetch_sub(1, Ordering::AcqRel);
            }
            return;
        }
        // Connection-level flow-control window boost (+16 MiB)
        let _ = write_h2_frame(
            &mut stream,
            FRAME_WINDOW_UPDATE,
            0,
            0,
            &(16u32 * 1024 * 1024).to_be_bytes(),
        );
        let _ = stream.flush();
        H2ConnState::new(
            stream,
            shutdown,
            draining,
            idle_timeout,
            pre_auth_timeout,
            requires_auth,
            pre_auth_counter,
        )
    };

    let mut dyn_table: Vec<(String, String)> = Vec::new();

    loop {
        if shutdown.load(Ordering::SeqCst) {
            conn.send_goaway(H2_ERR_NO_ERROR, b"server_shutdown");
            break;
        }
        if draining.load(Ordering::SeqCst) && conn.prefetched_rx.is_empty() {
            conn.send_goaway(H2_ERR_NO_ERROR, b"server_draining");
            if conn.streams.is_empty() && conn.pending_frames.is_empty() {
                break;
            }
        }
        if conn.peer_goaway {
            break;
        }
        let now = Instant::now();
        if !conn.authenticated && now >= conn.pre_auth_deadline {
            conn.send_goaway(H2_ERR_NO_ERROR, b"pre_auth_timeout");
            break;
        }
        let elapsed = conn.last_activity.elapsed();
        if elapsed >= conn.idle_timeout {
            conn.send_goaway(H2_ERR_NO_ERROR, b"idle_timeout");
            break;
        }
        let mut rem = conn.idle_timeout.saturating_sub(elapsed);
        if !conn.authenticated {
            rem = rem.min(conn.pre_auth_deadline.saturating_duration_since(now));
        }
        let poll_dur = rem.min(H2_READ_POLL_QUANTUM);
        let frame = match conn.read_frame_poll(poll_dur) {
            Ok(H2ReadOutcome::Frame(f)) => f,
            Ok(H2ReadOutcome::PollTimeout) => continue,
            Ok(H2ReadOutcome::Eof) | Err(_) => break,
        };
        let (ftype, flags, sid, payload) = frame;
        match ftype {
            FRAME_SETTINGS => match conn.apply_peer_settings(flags, sid, &payload, None) {
                Ok(true) => {
                    if !conn.note_zero_progress_control_frame() {
                        break;
                    }
                }
                Ok(false) | Err(_) => break,
            },
            FRAME_PING => {
                if sid != 0 {
                    conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"ping_nonzero_stream");
                    break;
                }
                if payload.len() != 8 {
                    conn.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"ping_invalid_length");
                    break;
                }
                conn.pings_without_rpc = conn.pings_without_rpc.saturating_add(1);
                if conn.pings_without_rpc > MAX_PINGS_WITHOUT_RPC
                    || !conn.note_zero_progress_control_frame()
                {
                    conn.send_goaway(H2_ERR_ENHANCE_YOUR_CALM, b"ping_flood");
                    break;
                }
                if (flags & FLAG_ACK) == 0 {
                    // Allow bounded HTTP/2 keepalive PINGs before RPC progress, but NEVER let
                    // unbounded PING floods pin a worker past idle_timeout!
                    if conn.pings_without_rpc <= MAX_KEEPALIVE_PINGS_WITHOUT_RPC {
                        conn.note_productive_activity();
                    }
                    if write_h2_frame(&mut conn.stream, FRAME_PING, FLAG_ACK, 0, &payload).is_err()
                        || conn.stream.flush().is_err()
                    {
                        break;
                    }
                }
            }
            FRAME_WINDOW_UPDATE => match conn.apply_window_update(sid, &payload, None) {
                Ok(true) => {
                    if conn.streams.is_empty() && !conn.note_zero_progress_control_frame() {
                        break;
                    }
                }
                Ok(false) | Err(_) => break,
            },
            FRAME_PRIORITY => {
                if !conn.note_zero_progress_control_frame() {
                    break;
                }
            }
            FRAME_RST_STREAM => {
                conn.remove_stream(sid);
                if !conn.note_zero_progress_control_frame() {
                    break;
                }
            }
            FRAME_GOAWAY => {
                conn.peer_goaway = true;
                break;
            }
            FRAME_HEADERS => {
                if sid == 0 {
                    conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"headers_stream_zero");
                    break;
                }
                if sid > conn.last_stream_id {
                    conn.last_stream_id = sid;
                }
                if !conn.streams.contains_key(&sid) && conn.streams.len() >= MAX_OPEN_STREAMS {
                    conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"max_open_streams");
                    break;
                }
                let mut slice = payload.as_slice();
                let mut pad_len = 0usize;
                if (flags & FLAG_PADDED) != 0 {
                    if slice.is_empty() {
                        conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"headers_empty_pad");
                        break;
                    }
                    pad_len = slice[0] as usize;
                    slice = &slice[1..];
                }
                if (flags & FLAG_PRIORITY) != 0 {
                    if slice.len() < 5 {
                        conn.send_goaway(H2_ERR_FRAME_SIZE_ERROR, b"headers_short_priority");
                        break;
                    }
                    slice = &slice[5..];
                }
                if pad_len > slice.len() {
                    conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"headers_pad_overflow");
                    break;
                }
                let frag = &slice[..slice.len() - pad_len];
                let init_win = conn.peer_initial_window_size;
                let mut entry = conn.streams.remove(&sid).unwrap_or_else(|| StreamState {
                    headers: HashMap::new(),
                    header_block: Vec::new(),
                    headers_complete: false,
                    end_stream: false,
                    principal: None,
                    auth_token: None,
                    is_health_check: false,
                    is_handshake: false,
                    send_window: init_win,
                    data: Vec::new(),
                });
                if entry.header_block.len().saturating_add(frag.len()) > MAX_HEADER_BLOCK_BYTES {
                    conn.total_conn_buffered_bytes =
                        conn.total_conn_buffered_bytes.saturating_sub(entry.data.len());
                    conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"header_block_too_large");
                    break;
                }
                entry.header_block.extend_from_slice(frag);
                if (flags & FLAG_END_STREAM) != 0 {
                    entry.end_stream = true;
                }
                let mut dispatch_now = false;
                let mut keep_stream = true;
                if (flags & FLAG_END_HEADERS) != 0 {
                    let hb = std::mem::take(&mut entry.header_block);
                    decode_hpack_block(&hb, &mut dyn_table, &mut entry.headers);
                    let hdr_bytes: usize = entry
                        .headers
                        .iter()
                        .map(|(k, v)| k.len().saturating_add(v.len()))
                        .sum();
                    if entry.headers.len() > MAX_DECODED_HEADERS_PER_STREAM
                        || hdr_bytes > MAX_DECODED_HEADER_BYTES_PER_STREAM
                    {
                        conn.total_conn_buffered_bytes =
                            conn.total_conn_buffered_bytes.saturating_sub(entry.data.len());
                        conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"headers_too_large");
                        break;
                    }
                    match authorize_h2_stream_on_end_headers(
                        &mut conn,
                        sid,
                        &mut entry,
                        db,
                        draining,
                    ) {
                        Ok(true) => {
                            dispatch_now = entry.end_stream;
                        }
                        Ok(false) => {
                            conn.total_conn_buffered_bytes = conn
                                .total_conn_buffered_bytes
                                .saturating_sub(entry.data.len());
                            keep_stream = false;
                        }
                        Err(_) => break,
                    }
                }
                if dispatch_now {
                    let was_health_check = entry.is_health_check;
                    conn.total_conn_buffered_bytes =
                        conn.total_conn_buffered_bytes.saturating_sub(entry.data.len());
                    conn.active_stream_send_window = entry.send_window;
                    conn.note_productive_activity();
                    requests_total.fetch_add(1, Ordering::Relaxed);
                    if dispatch_grpc_stream(&mut conn, sid, entry, db, draining, flight_state)
                        .is_err()
                    {
                        break;
                    }
                    if conn.authenticated {
                        conn.note_rpc_completed();
                    } else if was_health_check && requires_auth {
                        // Unauthenticated health probes never extend pre-auth lifetime or pin workers (`TRA-50`).
                        conn.send_goaway(H2_ERR_NO_ERROR, b"health_check_complete");
                        break;
                    }
                } else if keep_stream {
                    conn.note_productive_activity();
                    conn.streams.insert(sid, entry);
                }
            }
            FRAME_CONTINUATION => {
                let Some(mut entry) = conn.streams.remove(&sid) else {
                    continue;
                };
                if entry.header_block.len().saturating_add(payload.len()) > MAX_HEADER_BLOCK_BYTES {
                    conn.total_conn_buffered_bytes =
                        conn.total_conn_buffered_bytes.saturating_sub(entry.data.len());
                    conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"continuation_too_large");
                    break;
                }
                entry.header_block.extend_from_slice(&payload);
                let mut dispatch_now = false;
                let mut keep_stream = true;
                if (flags & FLAG_END_HEADERS) != 0 {
                    let hb = std::mem::take(&mut entry.header_block);
                    decode_hpack_block(&hb, &mut dyn_table, &mut entry.headers);
                    let hdr_bytes: usize = entry
                        .headers
                        .iter()
                        .map(|(k, v)| k.len().saturating_add(v.len()))
                        .sum();
                    if entry.headers.len() > MAX_DECODED_HEADERS_PER_STREAM
                        || hdr_bytes > MAX_DECODED_HEADER_BYTES_PER_STREAM
                    {
                        conn.total_conn_buffered_bytes =
                            conn.total_conn_buffered_bytes.saturating_sub(entry.data.len());
                        conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"headers_too_large");
                        break;
                    }
                    match authorize_h2_stream_on_end_headers(
                        &mut conn,
                        sid,
                        &mut entry,
                        db,
                        draining,
                    ) {
                        Ok(true) => {
                            dispatch_now = entry.end_stream;
                        }
                        Ok(false) => {
                            conn.total_conn_buffered_bytes = conn
                                .total_conn_buffered_bytes
                                .saturating_sub(entry.data.len());
                            keep_stream = false;
                        }
                        Err(_) => break,
                    }
                }
                if dispatch_now {
                    let was_health_check = entry.is_health_check;
                    conn.total_conn_buffered_bytes =
                        conn.total_conn_buffered_bytes.saturating_sub(entry.data.len());
                    conn.active_stream_send_window = entry.send_window;
                    conn.note_productive_activity();
                    requests_total.fetch_add(1, Ordering::Relaxed);
                    if dispatch_grpc_stream(&mut conn, sid, entry, db, draining, flight_state)
                        .is_err()
                    {
                        break;
                    }
                    if conn.authenticated {
                        conn.note_rpc_completed();
                    } else if was_health_check && requires_auth {
                        // Unauthenticated health probes never extend pre-auth lifetime or pin workers (`TRA-50`).
                        conn.send_goaway(H2_ERR_NO_ERROR, b"health_check_complete");
                        break;
                    }
                } else if keep_stream {
                    conn.note_productive_activity();
                    conn.streams.insert(sid, entry);
                }
            }
            FRAME_DATA => {
                if sid == 0 {
                    conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"data_stream_zero");
                    break;
                }
                let raw_flow_len = payload.len();
                let mut slice = payload.as_slice();
                if (flags & FLAG_PADDED) != 0 {
                    if slice.is_empty() {
                        conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"data_empty_pad");
                        break;
                    }
                    let pad = slice[0] as usize;
                    slice = &slice[1..];
                    if pad > slice.len() {
                        conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"data_pad_overflow");
                        break;
                    }
                    slice = &slice[..slice.len() - pad];
                }
                enum DataCheck {
                    IgnoreClosed,
                    ProtocolViolation,
                    StreamTooBig,
                    ConnTooBig,
                    Accepted,
                }
                let check = if let Some(entry) = conn.streams.get_mut(&sid) {
                    let max_stream_bytes = if entry.is_health_check {
                        MAX_HEALTH_CHECK_DATA_BYTES
                    } else if entry.is_handshake {
                        MAX_HANDSHAKE_DATA_BYTES
                    } else {
                        MAX_GRPC_MSG_BYTES
                    };
                    if !entry.headers_complete {
                        DataCheck::ProtocolViolation
                    } else if entry.data.len().saturating_add(slice.len()) > max_stream_bytes {
                        DataCheck::StreamTooBig
                    } else if conn.total_conn_buffered_bytes.saturating_add(slice.len())
                        > MAX_CONN_BUFFERED_BYTES
                    {
                        DataCheck::ConnTooBig
                    } else {
                        entry.data.extend_from_slice(slice);
                        conn.total_conn_buffered_bytes =
                            conn.total_conn_buffered_bytes.saturating_add(slice.len());
                        DataCheck::Accepted
                    }
                } else {
                    DataCheck::IgnoreClosed
                };
                match check {
                    DataCheck::IgnoreClosed => {
                        // Still replenish connection flow-control window for closed/reset stream DATA!
                        if raw_flow_len > 0 {
                            let inc = (raw_flow_len as u32).to_be_bytes();
                            let _ = write_h2_frame(
                                &mut conn.stream,
                                FRAME_WINDOW_UPDATE,
                                0,
                                0,
                                &inc,
                            );
                            let _ = conn.stream.flush();
                        }
                        continue;
                    }
                    DataCheck::ProtocolViolation => {
                        conn.send_goaway(H2_ERR_PROTOCOL_ERROR, b"data_before_headers");
                        break;
                    }
                    DataCheck::StreamTooBig => {
                        conn.remove_stream(sid);
                        let _ = send_grpc_error(
                            &mut conn,
                            sid,
                            GRPC_INVALID_ARGUMENT,
                            "gRPC request exceeds limit",
                        );
                        continue;
                    }
                    DataCheck::ConnTooBig => {
                        conn.remove_stream(sid);
                        let _ = send_grpc_error(
                            &mut conn,
                            sid,
                            GRPC_RESOURCE_EXHAUSTED,
                            "gRPC connection buffer exceeds 32 MiB limit",
                        );
                        continue;
                    }
                    DataCheck::Accepted => {
                        conn.note_productive_activity();
                        if raw_flow_len > 0 {
                            let inc = (raw_flow_len as u32).to_be_bytes();
                            let _ = write_h2_frame(
                                &mut conn.stream,
                                FRAME_WINDOW_UPDATE,
                                0,
                                0,
                                &inc,
                            );
                            if (flags & FLAG_END_STREAM) == 0 {
                                let _ = write_h2_frame(
                                    &mut conn.stream,
                                    FRAME_WINDOW_UPDATE,
                                    0,
                                    sid,
                                    &inc,
                                );
                                // Flush promptly so multi-MB inbound DoPut/OTLP streams never stall!
                                let _ = conn.stream.flush();
                            }
                        }
                    }
                }
                if (flags & FLAG_END_STREAM) != 0
                    && let Some(st) = conn.remove_stream(sid)
                {
                    let was_health_check = st.is_health_check;
                    conn.active_stream_send_window = st.send_window;
                    requests_total.fetch_add(1, Ordering::Relaxed);
                    if dispatch_grpc_stream(&mut conn, sid, st, db, draining, flight_state)
                        .is_err()
                    {
                        break;
                    }
                    if conn.authenticated {
                        conn.note_rpc_completed();
                    } else if was_health_check && requires_auth {
                        conn.send_goaway(H2_ERR_NO_ERROR, b"health_check_complete");
                        break;
                    }
                }
            }
            _ => {
                if !conn.note_zero_progress_control_frame() {
                    break;
                }
            }
        }
    }
    if conn.goaway_sent {
        // Half-close write side (`FIN` after `GOAWAY`) and perform a bounded non-blocking drain
        // of already-buffered client bytes so Linux `close(fd)` does not emit a TCP `RST`
        // (RFC 1122 §4.2.2.13) that discards the unread `GOAWAY` frame in the peer's recv buffer.
        let _ = conn.stream.flush();
        if let Some(mut plain) = conn.stream.take_plain() {
            let _ = plain.shutdown(std::net::Shutdown::Write);
            if plain.set_nonblocking(true).is_ok() {
                let mut drain_buf = [0u8; 4096];
                let mut drained = 0usize;
                while drained < 64 * 1024 {
                    match plain.read(&mut drain_buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => drained += n,
                    }
                }
            }
        }
    }
}

// ── gRPC Framing, Gzip Compression & Service Dispatch ────────────────────────────────────────────

fn decompress_grpc_gzip(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut decoder = GzDecoder::new(compressed);
    let mut out = Vec::with_capacity(compressed.len().min(max_bytes).min(64 * 1024));
    let mut buf = [0u8; 64 * 1024];
    let chunk_cap = max_bytes.saturating_add(1).min(buf.len());
    loop {
        match decoder.read(&mut buf[..chunk_cap]) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    return Err(DbError::ResourceExhausted(format!(
                        "decompressed gRPC gzip payload exceeds {max_bytes} byte limit"
                    )));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                return Err(DbError::InvalidArgument(format!(
                    "corrupt gRPC gzip payload: {e}"
                )));
            }
        }
    }
    Ok(out)
}

fn decode_grpc_frame_payload<'a>(
    compressed: u8,
    raw: &'a [u8],
    grpc_encoding: Option<&str>,
    remaining_decompressed_budget: &mut usize,
) -> Result<std::borrow::Cow<'a, [u8]>> {
    match compressed {
        0 => Ok(std::borrow::Cow::Borrowed(raw)),
        1 => {
            let enc = grpc_encoding.map(str::trim).unwrap_or("");
            if enc.eq_ignore_ascii_case("gzip") {
                let decompressed = decompress_grpc_gzip(raw, *remaining_decompressed_budget)?;
                *remaining_decompressed_budget =
                    remaining_decompressed_budget.saturating_sub(decompressed.len());
                Ok(std::borrow::Cow::Owned(decompressed))
            } else if enc.is_empty() || enc.eq_ignore_ascii_case("identity") {
                Err(DbError::InvalidArgument(
                    "compressed gRPC frame sent without grpc-encoding: gzip".into(),
                ))
            } else {
                Err(DbError::InvalidArgument(format!(
                    "unsupported grpc-encoding '{enc}'; supported encodings: gzip, identity"
                )))
            }
        }
        other => Err(DbError::InvalidArgument(format!(
            "invalid gRPC compressed flag {other} (expected 0 or 1)"
        ))),
    }
}

fn unpack_grpc_message_with_limit<'a>(
    data: &'a [u8],
    grpc_encoding: Option<&str>,
    max_decompressed_bytes: usize,
) -> Result<std::borrow::Cow<'a, [u8]>> {
    if data.len() < 5 {
        return Err(DbError::InvalidArgument(
            "truncated gRPC 5-byte length-prefixed frame".into(),
        ));
    }
    let compressed = data[0];
    let msg_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    let end = 5usize
        .checked_add(msg_len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "gRPC message length {msg_len} exceeds payload {}",
                data.len() - 5
            ))
        })?;
    let mut budget = max_decompressed_bytes;
    decode_grpc_frame_payload(compressed, &data[5..end], grpc_encoding, &mut budget)
}

fn unpack_grpc_message_with_encoding<'a>(
    data: &'a [u8],
    grpc_encoding: Option<&str>,
) -> Result<std::borrow::Cow<'a, [u8]>> {
    unpack_grpc_message_with_limit(data, grpc_encoding, MAX_GRPC_DECOMPRESSED_BYTES)
}

/// Unpack a sequence of 5-byte length-prefixed gRPC messages from a client-streaming RPC
/// (such as Arrow Flight `DoPut`), supporting `grpc-encoding: gzip` and enforcing strict framing,
/// message-count, and zip-bomb decompression caps.
fn unpack_grpc_messages_with_encoding<'a>(
    data: &'a [u8],
    grpc_encoding: Option<&str>,
) -> Result<Vec<std::borrow::Cow<'a, [u8]>>> {
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    let mut decompressed_budget = MAX_GRPC_DECOMPRESSED_BYTES;
    while pos < data.len() {
        if msgs.len() >= MAX_GRPC_STREAM_MESSAGES {
            return Err(DbError::ResourceExhausted(format!(
                "gRPC stream exceeds {MAX_GRPC_STREAM_MESSAGES} message limit"
            )));
        }
        if data.len() - pos < 5 {
            return Err(DbError::InvalidArgument(
                "truncated gRPC 5-byte length-prefixed frame in stream".into(),
            ));
        }
        let compressed = data[pos];
        let msg_len = u32::from_be_bytes([
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
        ]) as usize;
        let payload_start = pos + 5;
        let payload_end = payload_start
            .checked_add(msg_len)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "gRPC stream message length {msg_len} exceeds remaining payload {}",
                    data.len() - payload_start
                ))
            })?;
        let decoded = decode_grpc_frame_payload(
            compressed,
            &data[payload_start..payload_end],
            grpc_encoding,
            &mut decompressed_budget,
        )?;
        msgs.push(decoded);
        pos = payload_end;
    }
    Ok(msgs)
}

fn pack_grpc_message(proto: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + proto.len());
    out.push(0); // uncompressed
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(proto);
    out
}

fn extract_grpc_api_key(headers: &HashMap<String, String>) -> Option<String> {
    if let Some(auth) = headers.get("authorization") {
        let trimmed = auth.trim();
        if trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
        {
            let tok = trimmed[7..].trim();
            return (!tok.is_empty()).then(|| tok.to_string());
        }
        if trimmed
            .as_bytes()
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"basic "))
        {
            let b64 = trimmed[6..].trim();
            let raw = base64_decode_bounded(b64, 8192).ok()?;
            let decoded = String::from_utf8(raw).ok()?;
            if let Some((user, pass)) = decoded.split_once(':') {
                if !pass.is_empty() {
                    return Some(pass.to_string());
                }
                if !user.is_empty() {
                    return Some(user.to_string());
                }
                return None;
            }
            return (!decoded.is_empty()).then_some(decoded);
        }
        return (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    headers
        .get("x-api-key")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_flight_handshake_basic_auth(
    data: &[u8],
    grpc_encoding: Option<&str>,
) -> Result<Option<String>> {
    if data.len() < 5 {
        return Ok(None);
    }
    // Strictly cap pre-auth Flight Handshake decompression at `MAX_HANDSHAKE_DATA_BYTES` (16 KiB)
    // to eliminate pre-auth gzip decompression bombs!
    let msg = match unpack_grpc_message_with_limit(data, grpc_encoding, MAX_HANDSHAKE_DATA_BYTES) {
        Ok(m) => m,
        Err(e @ (DbError::ResourceExhausted(_) | DbError::PayloadTooLarge(_))) => return Err(e),
        Err(_) => return Ok(None),
    };
    if msg.len() > MAX_HANDSHAKE_DATA_BYTES {
        return Err(DbError::ResourceExhausted(format!(
            "Flight Handshake payload exceeds {MAX_HANDSHAKE_DATA_BYTES} byte limit"
        )));
    }
    // HandshakeRequest { uint64 protocol_version = 1; bytes payload = 2; }
    let Ok(payload) = pb_find_bytes_field(&msg, 2) else {
        return Ok(None);
    };
    if payload.is_empty() {
        return Ok(None);
    }
    // BasicAuth { string username = 2; string password = 3; }
    let mut r = ProtoReader::new(&payload);
    let mut user = String::new();
    let mut pass = String::new();
    while let Ok(Some((field, wire))) = r.read_tag() {
        match (field, wire) {
            (2, WireType::LengthDelimited) => {
                let Ok(u) = r.read_string() else {
                    return Ok(None);
                };
                user = u;
            }
            (3, WireType::LengthDelimited) => {
                let Ok(p) = r.read_string() else {
                    return Ok(None);
                };
                pass = p;
            }
            _ => {
                if r.skip(wire).is_err() {
                    return Ok(None);
                }
            }
        }
    }
    if !pass.is_empty() {
        Ok(Some(pass))
    } else if !user.is_empty() {
        Ok(Some(user))
    } else {
        Ok(None)
    }
}

fn send_grpc_response_with_headers(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    extra_headers: &[(&str, &str)],
    messages: &[Vec<u8>],
    status_code: u32,
    status_msg: Option<&str>,
) -> std::io::Result<()> {
    write_grpc_headers(conn, stream_id, extra_headers)?;

    // 2. DATA frames respecting BOTH peer `SETTINGS_MAX_FRAME_SIZE` and HTTP/2 flow control windows,
    //    under ONE non-resettable send deadline across the entire response!
    let total_payload_bytes: usize = messages.iter().map(|m| m.len().saturating_add(5)).sum();
    conn.active_rpc_send_deadline = Some(conn.compute_send_deadline(total_payload_bytes));
    conn.active_rpc_stall_cycles = 0;
    let send_res = (|| -> std::io::Result<bool> {
        for msg in messages {
            let framed = pack_grpc_message(msg);
            if !conn.send_data_flow_controlled(stream_id, &framed)? {
                // Peer reset this stream cleanly (`RST_STREAM` / `WINDOW_UPDATE(0)`); skip trailers.
                return Ok(false);
            }
        }
        Ok(true)
    })();
    conn.active_rpc_send_deadline = None;
    conn.active_rpc_stall_cycles = 0;
    if !send_res? {
        return Ok(());
    }

    write_grpc_trailers(conn, stream_id, status_code, status_msg)
}

fn write_grpc_headers(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    // 1. Initial response HEADERS (`:status: 200`, `content-type: application/grpc`, `grpc-accept-encoding`)
    let mut hdrs = Vec::with_capacity(96 + extra_headers.len() * 32);
    hpack_encode_indexed_status_200(&mut hdrs);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    hpack_encode_literal(&mut hdrs, "grpc-accept-encoding", "gzip, identity");
    for &(k, v) in extra_headers {
        hpack_encode_literal(&mut hdrs, k, v);
    }
    conn.write_headers_block(stream_id, false, &hdrs)
}

fn write_grpc_trailers(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    status_code: u32,
    status_msg: Option<&str>,
) -> std::io::Result<()> {
    // 3. Trailing HEADERS (`grpc-status`, optional `grpc-message`) with END_STREAM | END_HEADERS
    let mut trailers = Vec::with_capacity(64);
    hpack_encode_literal(&mut trailers, "grpc-status", &status_code.to_string());
    if let Some(m) = status_msg {
        hpack_encode_literal(&mut trailers, "grpc-message", &percent_encode_grpc_msg(m));
    }
    conn.write_headers_block(stream_id, true, &trailers)?;
    conn.stream.flush()
}

fn send_grpc_response_messages(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    messages: &[Vec<u8>],
    status_code: u32,
    status_msg: Option<&str>,
) -> std::io::Result<()> {
    send_grpc_response_with_headers(conn, stream_id, &[], messages, status_code, status_msg)
}

fn send_grpc_error(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    code: u32,
    msg: &str,
) -> std::io::Result<()> {
    let mut trailers = Vec::with_capacity(128);
    hpack_encode_indexed_status_200(&mut trailers);
    hpack_encode_literal(&mut trailers, "content-type", "application/grpc");
    hpack_encode_literal(&mut trailers, "grpc-accept-encoding", "gzip, identity");
    hpack_encode_literal(&mut trailers, "grpc-status", &code.to_string());
    hpack_encode_literal(&mut trailers, "grpc-message", &percent_encode_grpc_msg(msg));
    conn.write_headers_block(stream_id, true, &trailers)?;
    conn.stream.flush()
}

const GRPC_RETRY_INFO_TYPE_URL: &str = "type.googleapis.com/google.rpc.RetryInfo";

/// Serialized `google.rpc.Status` with one `google.rpc.RetryInfo` detail, for the
/// `grpc-status-details-bin` trailer. `code` must equal the `grpc-status` trailer.
fn encode_grpc_status_with_retry_info(code: u32, msg: &str, delay: Duration) -> Vec<u8> {
    let mut duration = ProtoWriter::new();
    if delay.as_secs() > 0 {
        duration.write_varint(1, delay.as_secs());
    }
    if delay.subsec_nanos() > 0 {
        duration.write_varint(2, u64::from(delay.subsec_nanos()));
    }
    let mut retry_info = ProtoWriter::new();
    retry_info.write_message(1, &duration.into_bytes());
    let mut any = ProtoWriter::new();
    any.write_string(1, GRPC_RETRY_INFO_TYPE_URL);
    any.write_bytes(2, &retry_info.into_bytes());
    let mut status = ProtoWriter::new();
    status.write_varint(1, u64::from(code));
    status.write_string(2, msg);
    status.write_message(3, &any.into_bytes());
    status.into_bytes()
}

/// Like [`send_grpc_error`], plus a `grpc-status-details-bin` trailer carrying
/// `google.rpc.RetryInfo` when `retry_delay` is set. gRPC binary metadata is base64 without
/// padding.
fn send_grpc_error_with_retry_info(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    code: u32,
    msg: &str,
    retry_delay: Option<Duration>,
) -> std::io::Result<()> {
    let Some(delay) = retry_delay else {
        return send_grpc_error(conn, stream_id, code, msg);
    };
    let details = encode_grpc_status_with_retry_info(code, msg, delay);
    let details_b64 = base64_encode(&details);
    let mut trailers = Vec::with_capacity(192 + details_b64.len());
    hpack_encode_indexed_status_200(&mut trailers);
    hpack_encode_literal(&mut trailers, "content-type", "application/grpc");
    hpack_encode_literal(&mut trailers, "grpc-accept-encoding", "gzip, identity");
    hpack_encode_literal(&mut trailers, "grpc-status", &code.to_string());
    hpack_encode_literal(&mut trailers, "grpc-message", &percent_encode_grpc_msg(msg));
    hpack_encode_literal(
        &mut trailers,
        "grpc-status-details-bin",
        details_b64.trim_end_matches('='),
    );
    conn.write_headers_block(stream_id, true, &trailers)?;
    conn.stream.flush()
}

/// Answer a failed OTLP `Export` with the OTLP status code for `e` and, for `UNAVAILABLE`,
/// the server's retry delay.
fn send_otlp_ingest_error(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    e: &DbError,
) -> std::io::Result<()> {
    send_grpc_error_with_retry_info(
        conn,
        stream_id,
        otlp_ingest_error_code(e),
        &e.to_string(),
        otlp_ingest_retry_delay(e),
    )
}

fn pb_find_bytes_field(msg: &[u8], target_field: u32) -> Result<Vec<u8>> {
    let mut r = ProtoReader::new(msg);
    while let Some((field, wire)) = r.read_tag()? {
        if field == target_field && wire == WireType::LengthDelimited {
            return Ok(r.read_bytes()?.to_vec());
        }
        r.skip(wire)?;
    }
    Ok(Vec::new())
}

// ── Apache Arrow Flight SQL Protocol Support (`arrow.flight.protocol.sql.*`) ─────────────────────

const TYPE_URL_PREFIX: &str = "type.googleapis.com/";
pub const FLIGHT_SQL_CMD_STATEMENT_QUERY: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementQuery";
pub const FLIGHT_SQL_CMD_STATEMENT_UPDATE: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementUpdate";
pub const FLIGHT_SQL_CMD_STATEMENT_INGEST: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementIngest";
pub const FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandPreparedStatementQuery";
pub const FLIGHT_SQL_CMD_PREPARED_STATEMENT_UPDATE: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandPreparedStatementUpdate";
pub const FLIGHT_SQL_TICKET_STATEMENT_QUERY: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.TicketStatementQuery";
pub const FLIGHT_SQL_CMD_GET_CATALOGS: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetCatalogs";
pub const FLIGHT_SQL_CMD_GET_DB_SCHEMAS: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetDbSchemas";
pub const FLIGHT_SQL_CMD_GET_TABLES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetTables";
pub const FLIGHT_SQL_CMD_GET_TABLE_TYPES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetTableTypes";
pub const FLIGHT_SQL_CMD_GET_SQL_INFO: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetSqlInfo";
pub const FLIGHT_SQL_CMD_GET_XDBC_TYPE_INFO: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetXdbcTypeInfo";
pub const FLIGHT_SQL_CMD_GET_PRIMARY_KEYS: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetPrimaryKeys";
pub const FLIGHT_SQL_CMD_GET_EXPORTED_KEYS: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetExportedKeys";
pub const FLIGHT_SQL_CMD_GET_IMPORTED_KEYS: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetImportedKeys";
pub const FLIGHT_SQL_CMD_GET_CROSS_REFERENCE: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetCrossReference";
pub const FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCreatePreparedStatementRequest";
pub const FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCreatePreparedStatementResult";
pub const FLIGHT_SQL_ACTION_CLOSE_PREPARED_STATEMENT_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionClosePreparedStatementRequest";
pub const FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionBeginTransactionRequest";
pub const FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_RES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionBeginTransactionResult";
pub const FLIGHT_SQL_ACTION_END_TRANSACTION_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionEndTransactionRequest";
pub const FLIGHT_SQL_ACTION_CANCEL_QUERY_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCancelQueryRequest";
pub const FLIGHT_SQL_ACTION_CANCEL_QUERY_RES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCancelQueryResult";
pub const FLIGHT_SQL_TICKET_RLVR_STREAM: &str =
    "type.googleapis.com/trajectdb.flight.v1.TicketRlvrStream";
pub const FLIGHT_SQL_TICKET_VLA_STREAM: &str =
    "type.googleapis.com/trajectdb.flight.v1.TicketVlaStream";
pub const FLIGHT_CMD_RL_ROLLOUT_FOREST_PREFIX: &str = "rl_rollout_forest:";
pub const FLIGHT_CMD_RLVR_STREAM_PREFIX: &str = "rlvr_stream:";
pub const FLIGHT_CMD_VLA_STREAM_PREFIX: &str = "vla_stream:";
pub const FLIGHT_HEADER_PARTITIONS: &str = "x-trajectdb-partitions";

const TICKET_MAGIC: &[u8; 4] = b"TFS1";
const HANDLE_MAGIC: &[u8; 4] = b"TFH1";
const HANDLE_KIND_PREPARED: u8 = 1;
const HANDLE_KIND_TRANSACTION: u8 = 2;

const TICKET_KIND_QUERY: u8 = 1;
const TICKET_KIND_CATALOGS: u8 = 2;
const TICKET_KIND_DB_SCHEMAS: u8 = 3;
const TICKET_KIND_TABLES: u8 = 4;
const TICKET_KIND_SQL_INFO: u8 = 5;
const TICKET_KIND_TABLE_TYPES: u8 = 6;
const TICKET_KIND_RL_ROLLOUT_FOREST: u8 = 7;
const TICKET_KIND_RLVR_STREAM: u8 = 8;
const TICKET_KIND_VLA_STREAM: u8 = 9;
const TICKET_KIND_PARTITIONED_QUERY: u8 = 10;
const TICKET_KIND_PREPARED_QUERY: u8 = 11;
const TICKET_KIND_XDBC_TYPE_INFO: u8 = 12;
const TICKET_KIND_PRIMARY_KEYS: u8 = 13;
const TICKET_KIND_EXPORTED_KEYS: u8 = 14;
const TICKET_KIND_IMPORTED_KEYS: u8 = 15;
const TICKET_KIND_CROSS_REFERENCE: u8 = 16;

const FLIGHT_BATCH_ROWS: usize = 4096;

#[derive(Debug, Clone)]
struct PreparedStmtEntry {
    sql_template: String,
    is_read_only: bool,
    param_count: usize,
    owner_role: String,
    owner_tenant: String,
    tx_session: Option<String>,
    dataset_schema_ipc: Vec<u8>,
    bound_param_rows: Vec<Vec<JsonValue>>,
    approx_bytes: usize,
    created_at: Instant,
    last_used_at: Instant,
}

fn approx_json_value_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) => 8,
        JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Float(_) => 16,
        JsonValue::String(s) => 24usize.saturating_add(s.len()),
        JsonValue::Array(arr) => arr
            .iter()
            .fold(24usize, |acc, item| acc.saturating_add(approx_json_value_bytes(item))),
        JsonValue::Object(map) => map.iter().fold(24usize, |acc, (k, val)| {
            acc.saturating_add(24)
                .saturating_add(k.len())
                .saturating_add(approx_json_value_bytes(val))
        }),
    }
}

fn estimate_param_rows_bytes(rows: &[Vec<JsonValue>]) -> usize {
    rows.iter().fold(0usize, |acc, row| {
        let row_sz = row.iter().fold(24usize, |racc, cell| {
            racc.saturating_add(approx_json_value_bytes(cell))
        });
        acc.saturating_add(row_sz)
    })
}

fn cancelled_ticket_key(owner_role: &str, owner_tenant: &str, raw_ticket: &[u8]) -> [u8; 32] {
    let mut h = blake3::Blake3Hasher::new();
    h.update(owner_role.as_bytes());
    h.update(b"\0");
    h.update(owner_tenant.as_bytes());
    h.update(b"\0");
    h.update(raw_ticket);
    h.finalize()
}

#[derive(Debug, Clone)]
struct FlightTxEntry {
    session_id: String,
    owner_role: String,
    owner_tenant: String,
    created_at: Instant,
}

#[derive(Debug, Clone)]
struct PartitionedResultSnapshot {
    schema: Arc<Schema>,
    partitions: Vec<Vec<RecordBatch>>,
    approx_bytes: usize,
    owner_role: String,
    owner_tenant: String,
    data_gen: u64,
    allowed_tables_hash: [u8; 32],
    ticket_nonce: [u8; 16],
    created_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedSingleFlightResult {
    schema: Arc<Schema>,
    batches: Vec<RecordBatch>,
    approx_bytes: usize,
    owner_role: String,
    owner_tenant: String,
    data_gen: u64,
    allowed_tables_hash: [u8; 32],
    ticket_nonce: [u8; 16],
    created_at: Instant,
}

fn generate_ticket_nonce() -> [u8; 16] {
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut nonce = [0u8; 16];
    if getrandom::getrandom(&mut nonce).is_err() {
        let mut seed = [0u8; 16];
        seed[..8].copy_from_slice(&crate::model::ids::now_unix_nanos().to_le_bytes());
        seed[8..].copy_from_slice(&FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        let mac = hmac_sha256(b"trajectdb-flight-nonce-fallback", &seed);
        nonce.copy_from_slice(&mac[..16]);
    }
    nonce
}

fn compute_live_rbac_hash(
    db: &TrajectDb,
    principal: &crate::engine::AuthenticatedPrincipal,
) -> [u8; 32] {
    let mut h = blake3::Blake3Hasher::new();
    h.update(b"trajectdb-flight-rbac-v1\0");
    h.update(&[
        u8::from(principal.is_superuser),
        u8::from(principal.is_admin),
        u8::from(principal.can_write),
    ]);
    if let Some(role_name) = principal.resolved_role.as_deref() {
        h.update(b"role:");
        h.update(role_name.to_ascii_lowercase().as_bytes());
        h.update(b"\0");
        match db.role_table_scope(role_name) {
            Ok(Some((is_priv, allowed))) => {
                h.update(&[1u8, u8::from(is_priv)]);
                let mut tables: Vec<String> = allowed
                    .into_iter()
                    .map(|t| t.to_ascii_lowercase())
                    .collect();
                tables.sort();
                tables.dedup();
                h.update(&(tables.len() as u64).to_be_bytes());
                for t in &tables {
                    h.update(&(t.len() as u32).to_be_bytes());
                    h.update(t.as_bytes());
                }
            }
            Ok(None) => {
                h.update(&[0u8]);
            }
            Err(_) => {
                h.update(&[2u8]);
            }
        }
    } else {
        h.update(b"static_key\0");
    }
    let mut scopes: Vec<String> = principal
        .tenant_scopes
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    scopes.sort();
    scopes.dedup();
    h.update(&(scopes.len() as u64).to_be_bytes());
    for s in &scopes {
        h.update(&(s.len() as u32).to_be_bytes());
        h.update(s.as_bytes());
    }
    h.finalize()
}

/// Server-wide bounded Arrow Flight SQL session state: prepared statements, transactions,
/// snapshot-pinned multi-partition fanout buffers, single-execution ticket cache, and
/// cancelled ticket tracking.
struct FlightSqlSessionState {
    ticket_secret: [u8; 32],
    next_id: AtomicU64,
    prepared: Mutex<HashMap<u64, PreparedStmtEntry>>,
    transactions: Mutex<HashMap<u64, FlightTxEntry>>,
    partition_snapshots: Mutex<HashMap<u64, PartitionedResultSnapshot>>,
    single_ticket_cache: Mutex<HashMap<[u8; 32], CachedSingleFlightResult>>,
    cancelled_tickets: Mutex<HashMap<[u8; 32], Instant>>,
}

impl FlightSqlSessionState {
    fn new(ticket_secret: [u8; 32]) -> Self {
        Self {
            ticket_secret,
            next_id: AtomicU64::new(1),
            prepared: Mutex::new(HashMap::new()),
            transactions: Mutex::new(HashMap::new()),
            partition_snapshots: Mutex::new(HashMap::new()),
            single_ticket_cache: Mutex::new(HashMap::new()),
            cancelled_tickets: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn retain_prepared_locked(guard: &mut HashMap<u64, PreparedStmtEntry>, now: Instant) {
        guard.retain(|_, e| {
            now.saturating_duration_since(e.last_used_at) <= PREPARED_STATEMENT_TTL
                && now.saturating_duration_since(e.created_at) <= PREPARED_STATEMENT_TTL * 4
        });
    }

    fn is_ticket_cancelled(&self, key: &[u8; 32]) -> bool {
        self.cancelled_tickets.lock().is_ok_and(|tickets| {
            tickets.get(key).is_some_and(|ts| ts.elapsed() <= CANCELLED_TICKET_TTL)
        })
    }

    fn mark_ticket_cancelled(&self, owner_role: &str, owner_tenant: &str, raw_ticket: &[u8]) {
        let key = cancelled_ticket_key(owner_role, owner_tenant, raw_ticket);
        if let Ok(mut guard) = self.cancelled_tickets.lock() {
            let now = Instant::now();
            guard.retain(|_, ts| now.saturating_duration_since(*ts) <= CANCELLED_TICKET_TTL);
            if guard.len() >= MAX_CANCELLED_TICKETS
                && let Some(oldest_k) = guard
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| *k)
            {
                guard.remove(&oldest_k);
            }
            guard.insert(key, now);
        }
    }

    fn store_partition_snapshot(
        &self,
        snapshot_id: u64,
        snap: PartitionedResultSnapshot,
    ) -> bool {
        if let Ok(mut guard) = self.partition_snapshots.lock() {
            let now = Instant::now();
            guard.retain(|_, s| now.saturating_duration_since(s.created_at) <= PARTITION_SNAPSHOT_TTL);
            if snap.approx_bytes > MAX_PARTITION_SNAPSHOT_BYTES_PER_OWNER
                || snap.approx_bytes > MAX_PARTITION_SNAPSHOT_TOTAL_BYTES
            {
                return false;
            }
            // 1. Enforce per-(owner_role, owner_tenant) snapshot & byte quotas first so one tenant
            //    can never evict another tenant's partition snapshots.
            loop {
                let (owner_count, owner_bytes) = guard
                    .values()
                    .filter(|s| {
                        s.owner_role == snap.owner_role && s.owner_tenant == snap.owner_tenant
                    })
                    .fold((0usize, 0usize), |(c, b), s| {
                        (c + 1, b.saturating_add(s.approx_bytes))
                    });
                if owner_count < MAX_PARTITION_SNAPSHOTS_PER_OWNER
                    && owner_bytes.saturating_add(snap.approx_bytes)
                        <= MAX_PARTITION_SNAPSHOT_BYTES_PER_OWNER
                {
                    break;
                }
                let Some(oldest_owner_id) = guard
                    .iter()
                    .filter(|(_, s)| {
                        s.owner_role == snap.owner_role && s.owner_tenant == snap.owner_tenant
                    })
                    .min_by_key(|(_, s)| s.created_at)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                guard.remove(&oldest_owner_id);
            }
            // 2. Enforce global server-wide snapshot & byte quotas.
            let mut total_bytes: usize = guard.values().map(|s| s.approx_bytes).sum();
            while (guard.len() >= MAX_PARTITION_SNAPSHOTS
                || total_bytes.saturating_add(snap.approx_bytes) > MAX_PARTITION_SNAPSHOT_TOTAL_BYTES)
                && !guard.is_empty()
            {
                if let Some(oldest_id) = guard
                    .iter()
                    .min_by_key(|(_, s)| s.created_at)
                    .map(|(k, _)| *k)
                    && let Some(removed) = guard.remove(&oldest_id)
                {
                    total_bytes = total_bytes.saturating_sub(removed.approx_bytes);
                } else {
                    break;
                }
            }
            guard.insert(snapshot_id, snap);
            return true;
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn get_partition_batches(
        &self,
        snapshot_id: u64,
        partition_idx: usize,
        owner_role: &str,
        owner_tenant: &str,
        current_data_gen: u64,
        current_rbac_hash: [u8; 32],
        expected_nonce: Option<[u8; 16]>,
    ) -> Result<Option<(Arc<Schema>, Vec<RecordBatch>)>> {
        let Ok(mut guard) = self.partition_snapshots.lock() else {
            return Ok(None);
        };
        let now = Instant::now();
        guard.retain(|_, s| now.saturating_duration_since(s.created_at) <= PARTITION_SNAPSHOT_TTL);
        let Some(snap) = guard.get(&snapshot_id) else {
            return Ok(None);
        };
        if snap.owner_role != owner_role || snap.owner_tenant != owner_tenant {
            return Err(DbError::PermissionDenied(
                "permission denied: Flight partition snapshot owner mismatch".into(),
            ));
        }
        // Invalidate & evict immediately on RBAC/policy revocation (PERMISSION_DENIED) or
        // ANY data mutation / ticket nonce mismatch (ABORTED).
        if snap.allowed_tables_hash != current_rbac_hash {
            guard.remove(&snapshot_id);
            return Err(DbError::PermissionDenied(
                "permission denied: Flight partition snapshot invalidated by RBAC policy change"
                    .into(),
            ));
        }
        if snap.data_gen != current_data_gen
            || expected_nonce.is_some_and(|n| snap.ticket_nonce != n)
        {
            guard.remove(&snapshot_id);
            return Ok(None);
        }
        let Some(part) = snap.partitions.get(partition_idx) else {
            return Err(DbError::InvalidArgument(format!(
                "partition_idx {partition_idx} out of bounds for snapshot {snapshot_id}"
            )));
        };
        Ok(Some((Arc::clone(&snap.schema), part.clone())))
    }

    fn remove_partition_snapshot(&self, snapshot_id: u64, owner_role: &str, owner_tenant: &str) {
        if let Ok(mut guard) = self.partition_snapshots.lock()
            && let Some(snap) = guard.get(&snapshot_id)
            && snap.owner_role == owner_role
            && snap.owner_tenant == owner_tenant
        {
            guard.remove(&snapshot_id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_single_ticket_result(
        &self,
        owner_role: &str,
        owner_tenant: &str,
        raw_ticket: &[u8],
        data_gen: u64,
        allowed_tables_hash: [u8; 32],
        ticket_nonce: [u8; 16],
        schema: Arc<Schema>,
        batches: Vec<RecordBatch>,
    ) {
        let approx_bytes = batches
            .iter()
            .map(|b| b.get_array_memory_size())
            .sum::<usize>()
            .max(64);
        if approx_bytes > MAX_SINGLE_TICKET_CACHE_BYTES_PER_OWNER
            || approx_bytes > MAX_SINGLE_TICKET_CACHE_TOTAL_BYTES
        {
            return;
        }
        let key = cancelled_ticket_key(owner_role, owner_tenant, raw_ticket);
        if let Ok(mut guard) = self.single_ticket_cache.lock() {
            let now = Instant::now();
            guard.retain(|_, e| now.saturating_duration_since(e.created_at) <= SINGLE_TICKET_CACHE_TTL);
            guard.remove(&key);
            // 1. Per-(owner_role, owner_tenant) quota isolation
            loop {
                let (owner_count, owner_bytes) = guard
                    .values()
                    .filter(|e| e.owner_role == owner_role && e.owner_tenant == owner_tenant)
                    .fold((0usize, 0usize), |(c, b), e| {
                        (c + 1, b.saturating_add(e.approx_bytes))
                    });
                if owner_count < MAX_SINGLE_TICKET_CACHE_ENTRIES_PER_OWNER
                    && owner_bytes.saturating_add(approx_bytes)
                        <= MAX_SINGLE_TICKET_CACHE_BYTES_PER_OWNER
                {
                    break;
                }
                let Some(oldest_k) = guard
                    .iter()
                    .filter(|(_, e)| e.owner_role == owner_role && e.owner_tenant == owner_tenant)
                    .min_by_key(|(_, e)| e.created_at)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                guard.remove(&oldest_k);
            }
            // 2. Global memory & entry count quota
            let mut total_bytes: usize = guard.values().map(|e| e.approx_bytes).sum();
            while (guard.len() >= MAX_SINGLE_TICKET_CACHE_ENTRIES
                || total_bytes.saturating_add(approx_bytes) > MAX_SINGLE_TICKET_CACHE_TOTAL_BYTES)
                && !guard.is_empty()
            {
                if let Some(oldest_k) = guard
                    .iter()
                    .min_by_key(|(_, e)| e.created_at)
                    .map(|(k, _)| *k)
                    && let Some(removed) = guard.remove(&oldest_k)
                {
                    total_bytes = total_bytes.saturating_sub(removed.approx_bytes);
                } else {
                    break;
                }
            }
            guard.insert(
                key,
                CachedSingleFlightResult {
                    schema,
                    batches,
                    approx_bytes,
                    owner_role: owner_role.to_string(),
                    owner_tenant: owner_tenant.to_string(),
                    data_gen,
                    allowed_tables_hash,
                    ticket_nonce,
                    created_at: now,
                },
            );
        }
    }

    fn take_single_ticket_result(
        &self,
        owner_role: &str,
        owner_tenant: &str,
        raw_ticket: &[u8],
        current_data_gen: u64,
        current_rbac_hash: [u8; 32],
        expected_nonce: [u8; 16],
    ) -> Option<(Arc<Schema>, Vec<RecordBatch>)> {
        let key = cancelled_ticket_key(owner_role, owner_tenant, raw_ticket);
        let Ok(mut guard) = self.single_ticket_cache.lock() else {
            return None;
        };
        let now = Instant::now();
        guard.retain(|_, e| now.saturating_duration_since(e.created_at) <= SINGLE_TICKET_CACHE_TTL);
        let entry = guard.get(&key)?;
        if entry.owner_role != owner_role || entry.owner_tenant != owner_tenant {
            return None;
        }
        // Evict stale entry immediately if data generation (writes, deletes, GDPR erasure,
        // crypto-shredding) OR caller's live RBAC/allowed_tables OR ticket nonce changed!
        if entry.data_gen != current_data_gen
            || entry.allowed_tables_hash != current_rbac_hash
            || entry.ticket_nonce != expected_nonce
        {
            guard.remove(&key);
            return None;
        }
        guard.remove(&key).map(|e| (e.schema, e.batches))
    }

    fn remove_single_ticket_result(&self, owner_role: &str, owner_tenant: &str, raw_ticket: &[u8]) {
        let key = cancelled_ticket_key(owner_role, owner_tenant, raw_ticket);
        if let Ok(mut guard) = self.single_ticket_cache.lock()
            && guard
                .get(&key)
                .is_some_and(|e| e.owner_role == owner_role && e.owner_tenant == owner_tenant)
        {
            guard.remove(&key);
        }
    }

    fn resolve_tx_session(
        &self,
        db: &TrajectDb,
        raw_tx_id: &[u8],
        owner_role: &str,
        owner_tenant: &str,
    ) -> Result<String> {
        let tx_id = verify_flight_handle(
            &self.ticket_secret,
            HANDLE_KIND_TRANSACTION,
            raw_tx_id,
            owner_role,
            owner_tenant,
        )?;
        let (expired_sessions, resolved) = {
            let mut guard = self
                .transactions
                .lock()
                .map_err(|_| DbError::LockPoisoned("Flight transaction map poisoned".into()))?;
            let now = Instant::now();
            let mut expired = Vec::new();
            guard.retain(|_, e| {
                if now.saturating_duration_since(e.created_at) > FLIGHT_TRANSACTION_TTL {
                    expired.push(e.session_id.clone());
                    false
                } else {
                    true
                }
            });
            let resolved = match guard.get(&tx_id) {
                None => Err(DbError::InvalidArgument(
                    "Flight SQL transaction_id not found or expired".into(),
                )),
                Some(entry)
                    if entry.owner_role != owner_role || entry.owner_tenant != owner_tenant =>
                {
                    Err(DbError::PermissionDenied(
                        "permission denied: Flight SQL transaction owner mismatch".into(),
                    ))
                }
                Some(entry) => Ok(entry.session_id.clone()),
            };
            (expired, resolved)
        };
        for exp_sid in expired_sessions {
            db.expire_tx_in(&exp_sid);
        }
        resolved
    }
}

fn canonical_owner_binding(principal: &crate::engine::AuthenticatedPrincipal) -> (String, String) {
    let role = principal
        .resolved_role
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let tenant = if principal.is_admin || principal.is_superuser {
        "*".to_string()
    } else {
        let mut scopes: Vec<String> = principal
            .tenant_scopes
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        scopes.sort();
        scopes.dedup();
        scopes.join(",")
    };
    (role, tenant)
}

fn sign_flight_handle(
    secret: &[u8; 32],
    kind: u8,
    owner_role: &str,
    owner_tenant: &str,
    handle_id: u64,
) -> Vec<u8> {
    let rb = owner_role.as_bytes();
    let rlen = rb.len().min(u16::MAX as usize);
    let tb = owner_tenant.as_bytes();
    let tlen = tb.len().min(u16::MAX as usize);
    let mut buf = Vec::with_capacity(4 + 1 + 2 + rlen + 2 + tlen + 8 + 32);
    buf.extend_from_slice(HANDLE_MAGIC);
    buf.push(kind);
    buf.extend_from_slice(&(rlen as u16).to_be_bytes());
    buf.extend_from_slice(&rb[..rlen]);
    buf.extend_from_slice(&(tlen as u16).to_be_bytes());
    buf.extend_from_slice(&tb[..tlen]);
    buf.extend_from_slice(&handle_id.to_be_bytes());
    let mac = hmac_sha256(secret, &buf);
    buf.extend_from_slice(&mac);
    buf
}

fn verify_flight_handle(
    secret: &[u8; 32],
    expected_kind: u8,
    raw: &[u8],
    expected_role: &str,
    expected_tenant: &str,
) -> Result<u64> {
    if raw.len() < 49 || &raw[..4] != HANDLE_MAGIC {
        return Err(DbError::PermissionDenied(
            "permission denied: invalid Arrow Flight SQL handle envelope".into(),
        ));
    }
    let body_end = raw.len() - 32;
    let expected_mac = hmac_sha256(secret, &raw[..body_end]);
    if !ct_eq_32(&expected_mac, &raw[body_end..]) {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL handle signature verification failed".into(),
        ));
    }
    let kind = raw[4];
    if kind != expected_kind {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL handle kind mismatch".into(),
        ));
    }
    let rlen = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    let r_start = 7usize;
    let r_end = r_start
        .checked_add(rlen)
        .filter(|&e| e.checked_add(2).is_some_and(|x| x <= body_end))
        .ok_or_else(|| DbError::InvalidArgument("malformed Flight SQL handle role".into()))?;
    let h_role = std::str::from_utf8(&raw[r_start..r_end])
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 in Flight SQL handle role".into()))?;
    let tlen = u16::from_be_bytes([raw[r_end], raw[r_end + 1]]) as usize;
    let t_start = r_end + 2;
    let t_end = t_start
        .checked_add(tlen)
        .filter(|&e| e.checked_add(8) == Some(body_end))
        .ok_or_else(|| DbError::InvalidArgument("malformed Flight SQL handle tenant".into()))?;
    let h_tenant = std::str::from_utf8(&raw[t_start..t_end])
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 in Flight SQL handle tenant".into()))?;
    if h_role != expected_role || h_tenant != expected_tenant {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL handle cross-role or cross-tenant theft rejected"
                .into(),
        ));
    }
    let id = u64::from_be_bytes(raw[t_end..t_end + 8].try_into().unwrap());
    Ok(id)
}

#[derive(Debug, Clone)]
struct ParsedFlightDescriptor {
    cmd: Vec<u8>,
    path: Vec<String>,
}

#[derive(Debug, Clone)]
struct ParsedFlightData {
    descriptor: Option<ParsedFlightDescriptor>,
    data_header: Vec<u8>,
    #[allow(dead_code)]
    app_metadata: Vec<u8>,
    data_body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct GrpoFlightStreamParams {
    rank: usize,
    world_size: usize,
    batch_size: usize,
    epoch: u64,
    seed: u64,
    min_group_size: usize,
    min_policy_version: u64,
    skip_zero_variance: bool,
    cursor_token: Option<String>,
    tenant_id: Option<String>,
}

#[derive(Debug, Clone)]
enum FlightCommand {
    StatementQuery {
        sql: String,
        is_flight_sql: bool,
        transaction_id: Option<Vec<u8>>,
    },
    PreparedStatementQuery {
        handle: Vec<u8>,
    },
    PartitionedQuery {
        snapshot_id: u64,
        partition_idx: usize,
        total_partitions: usize,
        sql: String,
        is_flight_sql: bool,
        tx_session: Option<String>,
    },
    GetCatalogs,
    GetDbSchemas {
        catalog: Option<String>,
        schema_filter: Option<String>,
        raw_proto: Vec<u8>,
    },
    GetTables {
        catalog: Option<String>,
        schema_filter: Option<String>,
        table_filter: Option<String>,
        table_types: Vec<String>,
        include_schema: bool,
        raw_proto: Vec<u8>,
    },
    GetSqlInfo {
        requested_ids: Vec<u32>,
        raw_proto: Vec<u8>,
    },
    GetTableTypes,
    GetXdbcTypeInfo {
        data_type: Option<i32>,
        raw_proto: Vec<u8>,
    },
    GetPrimaryKeys {
        catalog: Option<String>,
        db_schema: Option<String>,
        table: String,
        raw_proto: Vec<u8>,
    },
    GetExportedKeys {
        #[allow(dead_code)]
        catalog: Option<String>,
        #[allow(dead_code)]
        db_schema: Option<String>,
        #[allow(dead_code)]
        table: String,
        raw_proto: Vec<u8>,
    },
    GetImportedKeys {
        #[allow(dead_code)]
        catalog: Option<String>,
        #[allow(dead_code)]
        db_schema: Option<String>,
        #[allow(dead_code)]
        table: String,
        raw_proto: Vec<u8>,
    },
    GetCrossReference {
        #[allow(dead_code)]
        pk_catalog: Option<String>,
        #[allow(dead_code)]
        pk_db_schema: Option<String>,
        #[allow(dead_code)]
        pk_table: String,
        #[allow(dead_code)]
        fk_catalog: Option<String>,
        #[allow(dead_code)]
        fk_db_schema: Option<String>,
        #[allow(dead_code)]
        fk_table: String,
        raw_proto: Vec<u8>,
    },
    RlRolloutForest {
        spec: String,
        query: crate::rl::forest_io::RolloutForestQuery,
    },
    RlvrStream {
        spec: String,
        prompt_group: Option<String>,
        method: Option<String>,
        partition_idx: usize,
        total_partitions: usize,
        limit: Option<usize>,
        grpo: Option<GrpoFlightStreamParams>,
    },
    VlaStream {
        spec: String,
        embodiment_id: Option<String>,
        partition_idx: usize,
        total_partitions: usize,
        limit: Option<usize>,
    },
}

fn ct_eq_32(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 32 || b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn sign_flight_ticket(
    secret: &[u8; 32],
    kind: u8,
    owner_role: &str,
    owner_tenant: &str,
    nonce: [u8; 16],
    payload: &[u8],
) -> Vec<u8> {
    let role_bytes = owner_role.as_bytes();
    let role_len = role_bytes.len().min(u16::MAX as usize);
    let tenant_bytes = owner_tenant.as_bytes();
    let tenant_len = tenant_bytes.len().min(u16::MAX as usize);
    let mut buf =
        Vec::with_capacity(4 + 1 + 2 + role_len + 2 + tenant_len + 16 + 4 + payload.len() + 32);
    buf.extend_from_slice(TICKET_MAGIC);
    buf.push(kind);
    buf.extend_from_slice(&(role_len as u16).to_be_bytes());
    buf.extend_from_slice(&role_bytes[..role_len]);
    buf.extend_from_slice(&(tenant_len as u16).to_be_bytes());
    buf.extend_from_slice(&tenant_bytes[..tenant_len]);
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    let mac = hmac_sha256(secret, &buf);
    buf.extend_from_slice(&mac);
    buf
}

fn verify_flight_ticket(
    secret: &[u8; 32],
    raw: &[u8],
    expected_role: &str,
    expected_tenant: &str,
) -> Result<(u8, [u8; 16], Vec<u8>)> {
    if raw.len() < 61 || &raw[..4] != TICKET_MAGIC {
        return Err(DbError::InvalidArgument(
            "invalid Arrow Flight SQL ticket envelope".into(),
        ));
    }
    let body_end = raw.len() - 32;
    let expected_mac = hmac_sha256(secret, &raw[..body_end]);
    if !ct_eq_32(&expected_mac, &raw[body_end..]) {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL ticket signature verification failed".into(),
        ));
    }
    let kind = raw[4];
    let role_len = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    let role_start = 7usize;
    let role_end = role_start
        .checked_add(role_len)
        .filter(|&re| re.checked_add(2).is_some_and(|e| e <= body_end))
        .ok_or_else(|| {
            DbError::InvalidArgument("malformed Arrow Flight SQL ticket role field".into())
        })?;
    let ticket_role = std::str::from_utf8(&raw[role_start..role_end]).map_err(|_| {
        DbError::InvalidArgument("invalid UTF-8 in Arrow Flight SQL ticket role field".into())
    })?;
    let tenant_len = u16::from_be_bytes([raw[role_end], raw[role_end + 1]]) as usize;
    let tenant_start = role_end + 2;
    let tenant_end = tenant_start
        .checked_add(tenant_len)
        .filter(|&te| te.checked_add(20).is_some_and(|e| e <= body_end))
        .ok_or_else(|| {
            DbError::InvalidArgument("malformed Arrow Flight SQL ticket tenant field".into())
        })?;
    let ticket_tenant = std::str::from_utf8(&raw[tenant_start..tenant_end]).map_err(|_| {
        DbError::InvalidArgument("invalid UTF-8 in Arrow Flight SQL ticket tenant field".into())
    })?;
    if ticket_role != expected_role || ticket_tenant != expected_tenant {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL ticket role or tenant mismatch".into(),
        ));
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&raw[tenant_end..tenant_end + 16]);
    let payload_len_off = tenant_end + 16;
    let payload_len =
        u32::from_be_bytes(raw[payload_len_off..payload_len_off + 4].try_into().unwrap()) as usize;
    let payload_start = payload_len_off + 4;
    if payload_start.checked_add(payload_len) != Some(body_end) {
        return Err(DbError::InvalidArgument(
            "malformed Arrow Flight SQL ticket payload length".into(),
        ));
    }
    Ok((kind, nonce, raw[payload_start..body_end].to_vec()))
}

fn encode_pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, type_url);
    if !value.is_empty() {
        pw.write_bytes(2, value);
    }
    pw.into_bytes()
}

fn parse_pb_any(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut r = ProtoReader::new(data);
    let mut type_url: Option<String> = None;
    let mut value: Vec<u8> = Vec::new();
    while let Ok(Some((field, wire))) = r.read_tag() {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                type_url = r.read_string().ok();
            }
            (2, WireType::LengthDelimited) => {
                value = r.read_bytes().ok()?.to_vec();
            }
            _ => {
                if r.skip(wire).is_err() {
                    return None;
                }
            }
        }
    }
    let tu = type_url?;
    if tu.starts_with("type.googleapis.com/arrow.flight.protocol.")
        || tu.starts_with("arrow.flight.protocol.")
        || tu.starts_with("type.googleapis.com/trajectdb.flight.")
        || tu.starts_with("trajectdb.flight.")
    {
        Some((tu, value))
    } else {
        None
    }
}

fn parse_flight_descriptor(msg: &[u8]) -> Result<ParsedFlightDescriptor> {
    let mut r = ProtoReader::new(msg);
    let mut cmd = Vec::new();
    let mut path = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (2, WireType::LengthDelimited) => {
                cmd = r.read_bytes()?.to_vec();
            }
            (3, WireType::LengthDelimited) => {
                path.push(r.read_string()?);
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(ParsedFlightDescriptor { cmd, path })
}

fn parse_flight_data(msg: &[u8]) -> Result<ParsedFlightData> {
    let mut r = ProtoReader::new(msg);
    let mut descriptor = None;
    let mut data_header = Vec::new();
    let mut app_metadata = Vec::new();
    let mut data_body = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let dbytes = r.read_bytes()?;
                if !dbytes.is_empty() {
                    descriptor = Some(parse_flight_descriptor(dbytes)?);
                }
            }
            (2, WireType::LengthDelimited) => {
                data_header = r.read_bytes()?.to_vec();
            }
            (3, WireType::LengthDelimited) => {
                app_metadata = r.read_bytes()?.to_vec();
            }
            // Flight.proto defines FlightData.data_body as field 1000.
            // Also accept legacy tag 4 on DoPut for backwards compatibility.
            (1000 | 4, WireType::LengthDelimited) => {
                data_body = r.read_bytes()?.to_vec();
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(ParsedFlightData {
        descriptor,
        data_header,
        app_metadata,
        data_body,
    })
}

fn parse_action(msg: &[u8]) -> Result<(String, Vec<u8>)> {
    let mut r = ProtoReader::new(msg);
    let mut action_type = String::new();
    let mut body = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => action_type = r.read_string()?,
            (2, WireType::LengthDelimited) => body = r.read_bytes()?.to_vec(),
            _ => r.skip(wire)?,
        }
    }
    Ok((action_type, body))
}

fn unwrap_any_or_raw<'a>(data: &'a [u8], expected_short: &str) -> Result<std::borrow::Cow<'a, [u8]>> {
    if let Some((tu, val)) = parse_pb_any(data) {
        let short = tu.strip_prefix(TYPE_URL_PREFIX).unwrap_or(&tu);
        if short != expected_short {
            return Err(DbError::InvalidArgument(format!(
                "expected Any type '{expected_short}', got '{short}'"
            )));
        }
        return Ok(std::borrow::Cow::Owned(val));
    }
    Ok(std::borrow::Cow::Borrowed(data))
}

fn parse_string_and_tx_id(data: &[u8]) -> Result<(String, Option<Vec<u8>>)> {
    let mut r = ProtoReader::new(data);
    let mut query = String::new();
    let mut tx_id = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => query = r.read_string()?,
            (2, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if !b.is_empty() {
                    tx_id = Some(b.to_vec());
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok((query, tx_id))
}

fn flight_table_name(catalog: &str, schema: &str, table: &str, ingest: bool) -> Result<String> {
    let database = if catalog.is_empty() || catalog.eq_ignore_ascii_case("trajectdb") {
        // A wire schema of public is not an instruction to search all databases
        // for a write. A literal dotted table name still names the actual DB.
        if ingest && schema.eq_ignore_ascii_case("public") { "default" } else { schema }
    } else if schema.is_empty() || schema.eq_ignore_ascii_case("public") {
        catalog
    } else {
        return Err(DbError::InvalidArgument("conflicting Flight catalog and schema".into()));
    };
    if database.is_empty() {
        return Ok(table.trim().to_string());
    }
    if database.contains('.') || table.contains('.') {
        return Err(DbError::InvalidArgument("ambiguous Flight table qualifier".into()));
    }
    Ok(format!("{database}.{table}"))
}

fn flight_table_path(path: &[String], ingest: bool) -> Result<String> {
    match path {
        [table] => flight_table_name("", "", table, ingest),
        [schema, table] => flight_table_name("", schema, table, ingest),
        [catalog, schema, table] => flight_table_name(catalog, schema, table, ingest),
        _ => Err(DbError::InvalidArgument("expected a Flight table path".into())),
    }
}

fn parse_cmd_statement_ingest(data: &[u8]) -> Result<(String, Option<Vec<u8>>)> {
    let mut r = ProtoReader::new(data);
    let mut table = String::new();
    let mut schema = String::new();
    let mut catalog = String::new();
    let mut tx_id = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (2, WireType::LengthDelimited) => table = r.read_string()?,
            (3, WireType::LengthDelimited) => schema = r.read_string()?,
            (4, WireType::LengthDelimited) => catalog = r.read_string()?,
            (6, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if !b.is_empty() {
                    tx_id = Some(b.to_vec());
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok((flight_table_name(&catalog, &schema, &table, true)?, tx_id))
}

fn parse_end_transaction_req(data: &[u8]) -> Result<(Vec<u8>, u64)> {
    let mut r = ProtoReader::new(data);
    let mut tx_id = Vec::new();
    let mut action = 0u64;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => tx_id = r.read_bytes()?.to_vec(),
            (2, WireType::Varint) => action = r.read_varint()?,
            _ => r.skip(wire)?,
        }
    }
    Ok((tx_id, action))
}

fn extract_tickets_from_flight_info(info_bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut r = ProtoReader::new(info_bytes);
    let mut tickets = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        if field == 3 && wire == WireType::LengthDelimited {
            let ep_bytes = r.read_bytes()?;
            let mut er = ProtoReader::new(ep_bytes);
            while let Some((ef, ew)) = er.read_tag()? {
                if ef == 1 && ew == WireType::LengthDelimited {
                    let t_bytes = er.read_bytes()?;
                    let tk = pb_find_bytes_field(t_bytes, 1)?;
                    if !tk.is_empty() {
                        tickets.push(tk);
                    }
                } else {
                    er.skip(ew)?;
                }
            }
        } else {
            r.skip(wire)?;
        }
    }
    Ok(tickets)
}

fn parse_rlvr_stream_proto(value: &[u8]) -> Result<FlightCommand> {
    let mut r = ProtoReader::new(value);
    let mut prompt_group: Option<String> = None;
    let mut method: Option<String> = None;
    let mut partition_idx: usize = 0;
    let mut total_partitions: usize = 1;
    let mut limit: Option<usize> = None;
    let mut mode: Option<String> = None;
    let mut rank_opt: Option<usize> = None;
    let mut world_size_opt: Option<usize> = None;
    let mut batch_size_opt: Option<usize> = None;
    let mut epoch_opt: Option<u64> = None;
    let mut seed_opt: Option<u64> = None;
    let mut min_group_size_opt: Option<usize> = None;
    let mut min_policy_version_opt: Option<u64> = None;
    let mut skip_zero_variance_opt: Option<bool> = None;
    let mut cursor_token: Option<String> = None;
    let mut tenant_id: Option<String> = None;

    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    prompt_group = Some(s);
                }
            }
            (2, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    method = Some(s);
                }
            }
            (3, WireType::Varint) => partition_idx = r.read_varint()? as usize,
            (4, WireType::Varint) => total_partitions = (r.read_varint()? as usize).max(1),
            (5, WireType::Varint) => {
                let l = r.read_varint()? as usize;
                if l > 0 {
                    limit = Some(l);
                }
            }
            (6, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.trim().is_empty() {
                    mode = Some(s.trim().to_ascii_lowercase());
                }
            }
            (7, WireType::Varint) => rank_opt = Some(r.read_varint()? as usize),
            (8, WireType::Varint) => world_size_opt = Some(r.read_varint()? as usize),
            (9, WireType::Varint) => batch_size_opt = Some(r.read_varint()? as usize),
            (10, WireType::Varint) => epoch_opt = Some(r.read_varint()?),
            (11, WireType::Varint) => seed_opt = Some(r.read_varint()?),
            (12, WireType::Varint) => min_group_size_opt = Some(r.read_varint()? as usize),
            (13, WireType::Varint) => min_policy_version_opt = Some(r.read_varint()?),
            (14, WireType::Varint) => skip_zero_variance_opt = Some(r.read_varint()? != 0),
            (15, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.trim().is_empty() {
                    cursor_token = Some(s.trim().to_string());
                }
            }
            (16, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.trim().is_empty() {
                    tenant_id = Some(s.trim().to_string());
                }
            }
            _ => r.skip(wire)?,
        }
    }
    let any_grpo = rank_opt.is_some()
        || world_size_opt.is_some()
        || batch_size_opt.is_some()
        || epoch_opt.is_some()
        || seed_opt.is_some()
        || min_group_size_opt.is_some()
        || min_policy_version_opt.is_some()
        || skip_zero_variance_opt.is_some()
        || cursor_token.is_some()
        || tenant_id.is_some();
    let use_grpo = match mode.as_deref() {
        Some("grpo" | "live_grpo" | "grpo_live") => true,
        Some("forest" | "rollout_forest") => false,
        Some(other) => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported TicketRlvrStream mode '{other}' (expected 'grpo' or 'forest')"
            )));
        }
        None => any_grpo,
    };

    if use_grpo {
        let world_size = world_size_opt.unwrap_or(1);
        let rank = rank_opt.unwrap_or(0);
        let batch_size = batch_size_opt.unwrap_or(4);
        let epoch = epoch_opt.unwrap_or(0);
        let seed = seed_opt.unwrap_or(42);
        let min_group_size = min_group_size_opt.unwrap_or(2);
        let min_policy_version = min_policy_version_opt.unwrap_or(0);
        let skip_zero_variance = skip_zero_variance_opt.unwrap_or(true);
        if world_size == 0 || world_size > 65_536 || rank >= world_size {
            return Err(DbError::InvalidArgument(format!(
                "invalid TicketRlvrStream GRPO rank {rank}/{world_size}"
            )));
        }
        if batch_size == 0 || batch_size > 65_536 {
            return Err(DbError::InvalidArgument(format!(
                "invalid TicketRlvrStream GRPO batch_size {batch_size} (must be 1..=65536)"
            )));
        }
        if min_group_size == 0 || min_group_size > 10_000 {
            return Err(DbError::InvalidArgument(format!(
                "invalid TicketRlvrStream GRPO min_group_size {min_group_size} (must be 1..=10000)"
            )));
        }
        let mut obj = BTreeMap::new();
        obj.insert("mode".into(), JsonValue::String("grpo".into()));
        obj.insert("rank".into(), JsonValue::Int(rank as i64));
        obj.insert("world_size".into(), JsonValue::Int(world_size as i64));
        obj.insert("batch_size".into(), JsonValue::Int(batch_size as i64));
        obj.insert("epoch".into(), JsonValue::Int(epoch as i64));
        obj.insert("seed".into(), JsonValue::Int(seed as i64));
        obj.insert(
            "min_group_size".into(),
            JsonValue::Int(min_group_size as i64),
        );
        obj.insert(
            "min_policy_version".into(),
            JsonValue::Int(min_policy_version as i64),
        );
        obj.insert(
            "skip_zero_variance".into(),
            JsonValue::Bool(skip_zero_variance),
        );
        if let Some(ref cur) = cursor_token {
            obj.insert("cursor_token".into(), JsonValue::String(cur.clone()));
        }
        if let Some(ref tid) = tenant_id {
            obj.insert("tenant_id".into(), JsonValue::String(tid.clone()));
        }
        let spec = JsonValue::Object(obj).to_canonical_string();
        return Ok(FlightCommand::RlvrStream {
            spec,
            prompt_group,
            method,
            partition_idx: 0,
            total_partitions: 1,
            limit,
            grpo: Some(GrpoFlightStreamParams {
                rank,
                world_size,
                batch_size,
                epoch,
                seed,
                min_group_size,
                min_policy_version,
                skip_zero_variance,
                cursor_token,
                tenant_id,
            }),
        });
    }

    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid TicketRlvrStream partition {partition_idx}/{total_partitions}"
        )));
    }
    let mut obj = BTreeMap::new();
    obj.insert("mode".into(), JsonValue::String("forest".into()));
    if let Some(ref pg) = prompt_group {
        obj.insert("prompt_group".into(), JsonValue::String(pg.clone()));
    }
    if let Some(ref m) = method {
        obj.insert("method".into(), JsonValue::String(m.clone()));
    }
    obj.insert("partition_idx".into(), JsonValue::Int(partition_idx as i64));
    obj.insert(
        "total_partitions".into(),
        JsonValue::Int(total_partitions as i64),
    );
    if let Some(l) = limit {
        obj.insert("limit".into(), JsonValue::Int(l as i64));
    }
    let spec = JsonValue::Object(obj).to_canonical_string();
    Ok(FlightCommand::RlvrStream {
        spec,
        prompt_group,
        method,
        partition_idx,
        total_partitions,
        limit,
        grpo: None,
    })
}

fn parse_vla_stream_proto(value: &[u8]) -> Result<FlightCommand> {
    let mut r = ProtoReader::new(value);
    let mut embodiment_id: Option<String> = None;
    let mut partition_idx: usize = 0;
    let mut total_partitions: usize = 1;
    let mut limit: Option<usize> = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    embodiment_id = Some(s);
                }
            }
            (2, WireType::Varint) => partition_idx = r.read_varint()? as usize,
            (3, WireType::Varint) => total_partitions = (r.read_varint()? as usize).max(1),
            (4, WireType::Varint) => {
                let l = r.read_varint()? as usize;
                if l > 0 {
                    limit = Some(l);
                }
            }
            _ => r.skip(wire)?,
        }
    }
    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid TicketVlaStream partition {partition_idx}/{total_partitions}"
        )));
    }
    let mut obj = BTreeMap::new();
    if let Some(ref emb) = embodiment_id {
        obj.insert("embodiment_id".into(), JsonValue::String(emb.clone()));
    }
    obj.insert("partition_idx".into(), JsonValue::Int(partition_idx as i64));
    obj.insert(
        "total_partitions".into(),
        JsonValue::Int(total_partitions as i64),
    );
    if let Some(l) = limit {
        obj.insert("limit".into(), JsonValue::Int(l as i64));
    }
    let spec = JsonValue::Object(obj).to_canonical_string();
    Ok(FlightCommand::VlaStream {
        spec,
        embodiment_id,
        partition_idx,
        total_partitions,
        limit,
    })
}

fn parse_kv_stream_params(spec: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let trimmed = spec.trim();
    if trimmed.starts_with('{')
        && let Ok(JsonValue::Object(map)) = crate::codec::json::parse(trimmed)
    {
        for (k, v) in map {
            let s = match v {
                JsonValue::String(st) => st,
                JsonValue::Int(i) => i.to_string(),
                JsonValue::Float(f) => f.to_string(),
                JsonValue::Bool(b) => b.to_string(),
                _ => continue,
            };
            out.insert(k.to_ascii_lowercase(), s);
        }
        return out;
    }
    for pair in trimmed.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            if !k.is_empty() && !v.is_empty() {
                out.insert(k, v);
            }
        }
    }
    out
}

fn parse_rlvr_stream_spec(spec: &str) -> Result<FlightCommand> {
    let map = parse_kv_stream_params(spec);
    let prompt_group = map.get("prompt_group").cloned().filter(|s| !s.is_empty());
    let method = map.get("method").cloned().filter(|s| !s.is_empty());
    let mode = map
        .get("mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let parse_opt_usize = |k: &str| -> Result<Option<usize>> {
        match map.get(k) {
            None => Ok(None),
            Some(s) => s
                .parse::<usize>()
                .map(Some)
                .map_err(|_| DbError::InvalidArgument(format!("invalid integer '{k}' = '{s}'"))),
        }
    };
    let parse_opt_u64 = |k: &str| -> Result<Option<u64>> {
        match map.get(k) {
            None => Ok(None),
            Some(s) => s
                .parse::<u64>()
                .map(Some)
                .map_err(|_| DbError::InvalidArgument(format!("invalid integer '{k}' = '{s}'"))),
        }
    };
    let rank_opt = parse_opt_usize("rank")?;
    let world_size_opt = parse_opt_usize("world_size")?;
    let batch_size_opt = parse_opt_usize("batch_size")?;
    let epoch_opt = parse_opt_u64("epoch")?;
    let seed_opt = parse_opt_u64("seed")?;
    let min_group_size_opt = parse_opt_usize("min_group_size")?;
    let min_policy_version_opt = parse_opt_u64("min_policy_version")?;
    let skip_zero_variance_opt = match map.get("skip_zero_variance") {
        None => None,
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "invalid boolean 'skip_zero_variance' = '{s}'"
                )));
            }
        },
    };
    let cursor_token = map
        .get("cursor_token")
        .or_else(|| map.get("cursor"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let tenant_id = map
        .get("tenant_id")
        .or_else(|| map.get("tenant"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let any_grpo = rank_opt.is_some()
        || world_size_opt.is_some()
        || batch_size_opt.is_some()
        || epoch_opt.is_some()
        || seed_opt.is_some()
        || min_group_size_opt.is_some()
        || min_policy_version_opt.is_some()
        || skip_zero_variance_opt.is_some()
        || cursor_token.is_some()
        || tenant_id.is_some();
    let use_grpo = match mode.as_deref() {
        Some("grpo" | "live_grpo" | "grpo_live") => true,
        Some("forest" | "rollout_forest") => false,
        Some(other) => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported rlvr_stream mode '{other}' (expected 'grpo' or 'forest')"
            )));
        }
        None => any_grpo,
    };

    if use_grpo {
        let world_size = world_size_opt.unwrap_or(1);
        let rank = rank_opt.unwrap_or(0);
        let batch_size = batch_size_opt.unwrap_or(4);
        let epoch = epoch_opt.unwrap_or(0);
        let seed = seed_opt.unwrap_or(42);
        let min_group_size = min_group_size_opt.unwrap_or(2);
        let min_policy_version = min_policy_version_opt.unwrap_or(0);
        let skip_zero_variance = skip_zero_variance_opt.unwrap_or(true);
        if world_size == 0 || world_size > 65_536 || rank >= world_size {
            return Err(DbError::InvalidArgument(format!(
                "invalid rlvr_stream GRPO rank {rank}/{world_size}"
            )));
        }
        if batch_size == 0 || batch_size > 65_536 {
            return Err(DbError::InvalidArgument(format!(
                "invalid rlvr_stream GRPO batch_size {batch_size} (must be 1..=65536)"
            )));
        }
        if min_group_size == 0 || min_group_size > 10_000 {
            return Err(DbError::InvalidArgument(format!(
                "invalid rlvr_stream GRPO min_group_size {min_group_size} (must be 1..=10000)"
            )));
        }
        return Ok(FlightCommand::RlvrStream {
            spec: spec.to_string(),
            prompt_group,
            method,
            partition_idx: 0,
            total_partitions: 1,
            limit: None,
            grpo: Some(GrpoFlightStreamParams {
                rank,
                world_size,
                batch_size,
                epoch,
                seed,
                min_group_size,
                min_policy_version,
                skip_zero_variance,
                cursor_token,
                tenant_id,
            }),
        });
    }

    let partition_idx = map
        .get("partition_idx")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let total_partitions = map
        .get("total_partitions")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let limit = map
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0);
    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid rlvr_stream partition {partition_idx}/{total_partitions}"
        )));
    }
    Ok(FlightCommand::RlvrStream {
        spec: spec.to_string(),
        prompt_group,
        method,
        partition_idx,
        total_partitions,
        limit,
        grpo: None,
    })
}

fn parse_vla_stream_spec(spec: &str) -> Result<FlightCommand> {
    let map = parse_kv_stream_params(spec);
    let embodiment_id = map.get("embodiment_id").cloned().filter(|s| !s.is_empty());
    let partition_idx = map
        .get("partition_idx")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let total_partitions = map
        .get("total_partitions")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let limit = map
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0);
    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid vla_stream partition {partition_idx}/{total_partitions}"
        )));
    }
    Ok(FlightCommand::VlaStream {
        spec: spec.to_string(),
        embodiment_id,
        partition_idx,
        total_partitions,
        limit,
    })
}

fn parse_cmd_get_db_schemas(data: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let mut r = ProtoReader::new(data);
    let mut catalog = None;
    let mut schema_filter = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => catalog = Some(r.read_string()?),
            (2, WireType::LengthDelimited) => schema_filter = Some(r.read_string()?),
            _ => r.skip(wire)?,
        }
    }
    Ok((catalog, schema_filter))
}

struct ParsedGetTables {
    catalog: Option<String>,
    schema_filter: Option<String>,
    table_filter: Option<String>,
    table_types: Vec<String>,
    include_schema: bool,
}

fn parse_cmd_get_tables(data: &[u8]) -> Result<ParsedGetTables> {
    let mut r = ProtoReader::new(data);
    let mut catalog = None;
    let mut schema_filter = None;
    let mut table_filter = None;
    let mut table_types = Vec::new();
    let mut include_schema = false;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => catalog = Some(r.read_string()?),
            (2, WireType::LengthDelimited) => schema_filter = Some(r.read_string()?),
            (3, WireType::LengthDelimited) => table_filter = Some(r.read_string()?),
            (4, WireType::LengthDelimited) => table_types.push(r.read_string()?),
            (5, WireType::Varint) => include_schema = r.read_varint()? != 0,
            _ => r.skip(wire)?,
        }
    }
    Ok(ParsedGetTables {
        catalog,
        schema_filter,
        table_filter,
        table_types,
        include_schema,
    })
}

fn parse_cmd_get_sql_info(data: &[u8]) -> Result<Vec<u32>> {
    let mut r = ProtoReader::new(data);
    let mut ids = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::Varint) => ids.push(r.read_varint()? as u32),
            (1, WireType::LengthDelimited) => {
                // Packed repeated uint32 varints
                let packed = r.read_bytes()?;
                let mut pr = ProtoReader::new(packed);
                while !pr.is_eof() {
                    ids.push(pr.read_varint()? as u32);
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(ids)
}

fn parse_cmd_get_xdbc_type_info(data: &[u8]) -> Result<Option<i32>> {
    let mut r = ProtoReader::new(data);
    let mut data_type = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::Varint) => data_type = Some(r.read_varint()? as i32),
            _ => r.skip(wire)?,
        }
    }
    Ok(data_type)
}

fn parse_cmd_table_keys(data: &[u8]) -> Result<(Option<String>, Option<String>, String)> {
    let mut r = ProtoReader::new(data);
    let mut catalog = None;
    let mut db_schema = None;
    let mut table = String::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => catalog = Some(r.read_string()?),
            (2, WireType::LengthDelimited) => db_schema = Some(r.read_string()?),
            (3, WireType::LengthDelimited) => table = r.read_string()?,
            _ => r.skip(wire)?,
        }
    }
    Ok((catalog, db_schema, table))
}

struct ParsedCrossReference {
    pk_catalog: Option<String>,
    pk_db_schema: Option<String>,
    pk_table: String,
    fk_catalog: Option<String>,
    fk_db_schema: Option<String>,
    fk_table: String,
}

fn parse_cmd_get_cross_reference(data: &[u8]) -> Result<ParsedCrossReference> {
    let mut r = ProtoReader::new(data);
    let mut pk_catalog = None;
    let mut pk_db_schema = None;
    let mut pk_table = String::new();
    let mut fk_catalog = None;
    let mut fk_db_schema = None;
    let mut fk_table = String::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => pk_catalog = Some(r.read_string()?),
            (2, WireType::LengthDelimited) => pk_db_schema = Some(r.read_string()?),
            (3, WireType::LengthDelimited) => pk_table = r.read_string()?,
            (4, WireType::LengthDelimited) => fk_catalog = Some(r.read_string()?),
            (5, WireType::LengthDelimited) => fk_db_schema = Some(r.read_string()?),
            (6, WireType::LengthDelimited) => fk_table = r.read_string()?,
            _ => r.skip(wire)?,
        }
    }
    Ok(ParsedCrossReference {
        pk_catalog,
        pk_db_schema,
        pk_table,
        fk_catalog,
        fk_db_schema,
        fk_table,
    })
}

fn parse_flight_sql_any(type_url: &str, value: &[u8]) -> Result<FlightCommand> {
    let short = type_url.strip_prefix(TYPE_URL_PREFIX).unwrap_or(type_url);
    match short {
        "arrow.flight.protocol.sql.CommandStatementQuery" => {
            let (raw_sql, transaction_id) = parse_string_and_tx_id(value)?;
            let sql = raw_sql.trim().to_string();
            if sql.is_empty() {
                return Err(DbError::InvalidArgument(
                    "CommandStatementQuery.query must not be empty".into(),
                ));
            }
            Ok(FlightCommand::StatementQuery {
                sql,
                is_flight_sql: true,
                transaction_id,
            })
        }
        "arrow.flight.protocol.sql.CommandPreparedStatementQuery" => {
            let handle = pb_find_bytes_field(value, 1)?;
            if handle.is_empty() {
                return Err(DbError::InvalidArgument(
                    "CommandPreparedStatementQuery.prepared_statement_handle must not be empty"
                        .into(),
                ));
            }
            Ok(FlightCommand::PreparedStatementQuery { handle })
        }
        "arrow.flight.protocol.sql.CommandGetCatalogs" => Ok(FlightCommand::GetCatalogs),
        "arrow.flight.protocol.sql.CommandGetDbSchemas" => {
            let (catalog, schema_filter) = parse_cmd_get_db_schemas(value)?;
            Ok(FlightCommand::GetDbSchemas {
                catalog,
                schema_filter,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetTables" => {
            let parsed = parse_cmd_get_tables(value)?;
            Ok(FlightCommand::GetTables {
                catalog: parsed.catalog,
                schema_filter: parsed.schema_filter,
                table_filter: parsed.table_filter,
                table_types: parsed.table_types,
                include_schema: parsed.include_schema,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetSqlInfo" => {
            let requested_ids = parse_cmd_get_sql_info(value)?;
            Ok(FlightCommand::GetSqlInfo {
                requested_ids,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetTableTypes" => Ok(FlightCommand::GetTableTypes),
        "arrow.flight.protocol.sql.CommandGetXdbcTypeInfo" => {
            let data_type = parse_cmd_get_xdbc_type_info(value)?;
            Ok(FlightCommand::GetXdbcTypeInfo {
                data_type,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetPrimaryKeys" => {
            let (catalog, db_schema, table) = parse_cmd_table_keys(value)?;
            Ok(FlightCommand::GetPrimaryKeys {
                catalog,
                db_schema,
                table,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetExportedKeys" => {
            let (catalog, db_schema, table) = parse_cmd_table_keys(value)?;
            Ok(FlightCommand::GetExportedKeys {
                catalog,
                db_schema,
                table,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetImportedKeys" => {
            let (catalog, db_schema, table) = parse_cmd_table_keys(value)?;
            Ok(FlightCommand::GetImportedKeys {
                catalog,
                db_schema,
                table,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetCrossReference" => {
            let parsed = parse_cmd_get_cross_reference(value)?;
            Ok(FlightCommand::GetCrossReference {
                pk_catalog: parsed.pk_catalog,
                pk_db_schema: parsed.pk_db_schema,
                pk_table: parsed.pk_table,
                fk_catalog: parsed.fk_catalog,
                fk_db_schema: parsed.fk_db_schema,
                fk_table: parsed.fk_table,
                raw_proto: value.to_vec(),
            })
        }
        "trajectdb.flight.v1.TicketRlvrStream" => parse_rlvr_stream_proto(value),
        "trajectdb.flight.v1.TicketVlaStream" => parse_vla_stream_proto(value),
        other => Err(DbError::InvalidArgument(format!(
            "unsupported Arrow Flight SQL command '{other}'"
        ))),
    }
}

fn decode_flight_descriptor_cmd(desc: &ParsedFlightDescriptor) -> Result<FlightCommand> {
    if !desc.cmd.is_empty() {
        if let Some((type_url, val)) = parse_pb_any(&desc.cmd) {
            return parse_flight_sql_any(&type_url, &val);
        }
        let sql = std::str::from_utf8(&desc.cmd)
            .map_err(|_| DbError::InvalidArgument("FlightDescriptor.cmd must be valid UTF-8 SQL or Flight SQL Any".into()))?
            .trim()
            .to_string();
        if sql.is_empty() {
            return Err(DbError::InvalidArgument(
                "FlightDescriptor.cmd must contain SQL query or Flight SQL command".into(),
            ));
        }
        if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RL_ROLLOUT_FOREST_PREFIX) {
            let query = crate::rl::forest_io::parse_rollout_forest_ticket_params(spec)?;
            return Ok(FlightCommand::RlRolloutForest {
                spec: spec.to_string(),
                query,
            });
        }
        if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RLVR_STREAM_PREFIX) {
            return parse_rlvr_stream_spec(spec);
        }
        if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_VLA_STREAM_PREFIX) {
            return parse_vla_stream_spec(spec);
        }
        return Ok(FlightCommand::StatementQuery {
            sql,
            is_flight_sql: false,
            transaction_id: None,
        });
    }
    let clean = flight_table_path(&desc.path, false)?;
    let (database, table) = crate::query::namespace::split_name(&clean, "default");
    if [database, table].iter().all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }) {
        return Ok(FlightCommand::StatementQuery {
            sql: format!("SELECT * FROM {clean}"),
            is_flight_sql: false,
            transaction_id: None,
        });
    }
    Err(DbError::InvalidArgument(
        "FlightDescriptor must specify cmd (SQL / Flight SQL Any) or valid table path".into(),
    ))
}

fn is_readonly_statement(stmt: &crate::query::ast::Statement) -> bool {
    matches!(
        stmt,
        crate::query::ast::Statement::Select(_)
            | crate::query::ast::Statement::SetOp { .. }
            | crate::query::ast::Statement::Explain(_)
            | crate::query::ast::Statement::Stats
            | crate::query::ast::Statement::ShowTables
    )
}

fn validate_flight_readonly_sql(sql: &str) -> Result<()> {
    match crate::query::parser::parse_query(sql) {
        Ok(ref stmt) if is_readonly_statement(stmt) => Ok(()),
        Ok(_) => Err(DbError::InvalidArgument(
            "Arrow Flight strictly allows read-only SELECT queries".into(),
        )),
        Err(e) => Err(e),
    }
}

/// Normalize a Flight SQL prepared template: converts unquoted JDBC/Flight `?` placeholders
/// into `$1, $2, ...` while respecting SQL comments, `E'...'`/`e'...'` escape string literals,
/// and standard quoted literals, returning `(normalized_template, max_param_index)`.
/// Mixing `?` and `$N` placeholders in the same statement is rejected.
fn normalize_flight_sql_placeholders(sql: &str) -> Result<(String, usize)> {
    if sql.len() > MAX_EXPANDED_FLIGHT_SQL_BYTES {
        return Err(DbError::InvalidArgument(
            "prepared SQL template exceeds maximum byte length".into(),
        ));
    }
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 16);
    let mut i = 0usize;
    let mut q_counter = 0usize;
    let mut saw_dollar_param = false;
    let mut max_param = 0usize;

    while i < bytes.len() {
        // Line comment `-- ... \n`
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&sql[start..i]);
            continue;
        }
        // PostgreSQL `E'...'` / `e'...'` escape string literals (matches `src/query/lexer.rs`)
        if (bytes[i] == b'E' || bytes[i] == b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    i += sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Single/double-quoted literals & backtick identifiers
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Positional `$N` placeholder
        if bytes[i] == b'$' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
            if q_counter > 0 {
                return Err(DbError::InvalidArgument(
                    "cannot mix '?' and '$N' placeholders in the same prepared statement".into(),
                ));
            }
            saw_dollar_param = true;
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let idx: usize = sql[start..end]
                .parse()
                .map_err(|_| DbError::InvalidArgument("invalid SQL parameter index".into()))?;
            if idx == 0 || idx > 4096 {
                return Err(DbError::InvalidArgument(format!(
                    "SQL parameter index ${idx} out of supported range 1..=4096"
                )));
            }
            max_param = max_param.max(idx);
            out.push_str(&sql[i..end]);
            i = end;
            continue;
        }
        // JDBC/Flight `?` positional placeholder
        if bytes[i] == b'?' {
            if saw_dollar_param {
                return Err(DbError::InvalidArgument(
                    "cannot mix '?' and '$N' placeholders in the same prepared statement".into(),
                ));
            }
            q_counter += 1;
            if q_counter > 4096 {
                return Err(DbError::InvalidArgument(
                    "SQL parameter count exceeds limit of 4096".into(),
                ));
            }
            max_param = max_param.max(q_counter);
            out.push('$');
            out.push_str(&q_counter.to_string());
            i += 1;
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok((out, max_param))
}

fn format_typed_sql_literal(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        JsonValue::Int(i) => {
            if *i < 0 {
                format!("({i})")
            } else {
                i.to_string()
            }
        }
        JsonValue::Float(f) => {
            if f.is_finite() {
                let s = f.to_string();
                if s.starts_with('-') {
                    format!("({s})")
                } else {
                    s
                }
            } else {
                "NULL".to_string()
            }
        }
        JsonValue::String(s) => {
            let escaped = s.replace('\0', "").replace('\'', "''");
            format!("'{escaped}'")
        }
        other => {
            let s = other.to_canonical_string().replace('\0', "").replace('\'', "''");
            format!("'{s}'")
        }
    }
}

/// Type-preserving, SQL-injection-proof lexical parameter binder for Arrow Flight SQL prepared
/// statements (`$1, $2, ...`), strictly skipping comments, `E'...'`/`e'...'` escape strings,
/// and quoted literals while enforcing `MAX_EXPANDED_FLIGHT_SQL_BYTES` and preventing token gluing.
fn bind_arrow_params_to_sql(template: &str, params: &[JsonValue]) -> Result<String> {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len().saturating_add(64));
    let push_bounded = |dst: &mut String, piece: &str| -> Result<()> {
        if dst.len().saturating_add(piece.len()) > MAX_EXPANDED_FLIGHT_SQL_BYTES {
            return Err(DbError::ResourceExhausted(format!(
                "bound SQL statement exceeds {MAX_EXPANDED_FLIGHT_SQL_BYTES} byte safety cap"
            )));
        }
        dst.push_str(piece);
        Ok(())
    };
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        // PostgreSQL `E'...'` / `e'...'` escape string literals (matches `src/query/lexer.rs`)
        if (bytes[i] == b'E' || bytes[i] == b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    i += template[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += template[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += template[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        if bytes[i] == b'$' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let idx: usize = template[start..end]
                .parse()
                .map_err(|_| DbError::InvalidArgument("invalid prepared parameter index".into()))?;
            if idx == 0 || idx > params.len() {
                return Err(DbError::InvalidArgument(format!(
                    "prepared parameter ${idx} out of range (have {} bound parameters)",
                    params.len()
                )));
            }
            // Prevent token gluing such as `E$1` -> `E'...'` or `SELECT$1` -> `SELECTNULL`.
            if out
                .as_bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                push_bounded(&mut out, " ")?;
            }
            let lit = format_typed_sql_literal(&params[idx - 1]);
            push_bounded(&mut out, &lit)?;
            if lit
                .as_bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                && bytes
                    .get(end)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                push_bounded(&mut out, " ")?;
            }
            i = end;
            continue;
        }
        let ch = template[i..].chars().next().unwrap();
        let clen = ch.len_utf8();
        push_bounded(&mut out, &template[i..i + clen])?;
        i += clen;
    }
    Ok(out)
}

fn parse_and_validate_prepared_sql(
    normalized_sql: &str,
    param_count: usize,
) -> Result<crate::query::ast::Statement> {
    if param_count == 0 {
        return crate::query::parser::parse_query(normalized_sql);
    }
    let null_params = vec![JsonValue::Null; param_count];
    let probe_null = bind_arrow_params_to_sql(normalized_sql, &null_params)?;
    match crate::query::parser::parse_query(&probe_null) {
        Ok(stmt) => Ok(stmt),
        Err(_) => {
            let int_params = vec![JsonValue::Int(1); param_count];
            let probe_int = bind_arrow_params_to_sql(normalized_sql, &int_params)?;
            crate::query::parser::parse_query(&probe_int)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn infer_prepared_schemas(
    db: &TrajectDb,
    stmt: &mut crate::query::ast::Statement,
    normalized_sql: &str,
    param_count: usize,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
    tx_session: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // 1. Parameter schema (inferred from INSERT column types if available, else Utf8)
    let param_schema = if param_count == 0 {
        Schema::empty()
    } else {
        let mut param_fields: Vec<Field> = (1..=param_count)
            .map(|i| Field::new(format!("param_{i}"), DataType::Utf8, true))
            .collect();
        if let crate::query::ast::Statement::InsertInto { database, table, columns, .. } = stmt {
            db.custom_tables().check_table_database(table, database.as_deref().unwrap_or("default"))?;
            let all_tables = flight_all_tables(db, resolved_role, is_admin, caller_tenant);
            if let Some(entry) = all_tables
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case(table) || t.sql_name.eq_ignore_ascii_case(table))
            {
                let tschema = &entry.schema;
                let target_cols: Vec<String> = if columns.is_empty() {
                    tschema.fields().iter().map(|f| f.name().clone()).collect()
                } else {
                    columns.clone()
                };
                for (idx, cname) in target_cols.iter().enumerate() {
                    if idx < param_fields.len() {
                        let dt = tschema
                            .fields()
                            .iter()
                            .find(|f| f.name().eq_ignore_ascii_case(cname))
                            .map(|f| f.data_type().clone())
                            .unwrap_or(DataType::Utf8);
                        param_fields[idx] = Field::new(cname.clone(), dt, true);
                    }
                }
            }
        }
        Schema::new(param_fields)
    };
    let parameter_schema_ipc = encode_arrow_ipc_schema(&param_schema)?;

    // 2. Dataset schema (empty for DML/DDL updates, real Arrow IPC Schema for queries!)
    if !is_readonly_statement(stmt) {
        return Ok((Vec::new(), parameter_schema_ipc));
    }

    // Resolve the disposable probe AST just as execution does, before matching
    // bare catalog names. The stored SQL template retains its qualifiers.
    crate::query::namespace::bind_statement(db, stmt, "default", true)?;
    if let crate::query::ast::Statement::Select(sel) = stmt {
        let all_tables = flight_all_tables(db, resolved_role, is_admin, caller_tenant);
        let table_name = sel.from_raw_name.as_deref().or(match &sel.from {
            crate::query::ast::TableRef::Spans => Some("spans"),
            crate::query::ast::TableRef::Traces => Some("traces"),
            crate::query::ast::TableRef::Users => Some("users"),
            crate::query::ast::TableRef::Conversations => Some("conversations"),
            crate::query::ast::TableRef::Scores => Some("scores"),
            crate::query::ast::TableRef::SensorFrames => Some("sensor_frames"),
            crate::query::ast::TableRef::Memories => Some("memories"),
            crate::query::ast::TableRef::Experiments => Some("experiments"),
            crate::query::ast::TableRef::VoiceSessions => Some("voice_sessions"),
            crate::query::ast::TableRef::VoiceTurns => Some("voice_turns"),
            crate::query::ast::TableRef::MediaTracks => Some("media_tracks"),
            crate::query::ast::TableRef::Datasets => Some("datasets"),
            crate::query::ast::TableRef::MaterializedView(name) => Some(name.as_str()),
            _ => None,
        });
        if let Some(tname) = table_name
            && let Some(entry) = all_tables
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case(tname) || t.sql_name.eq_ignore_ascii_case(tname))
            && sel.joins.is_empty()
        {
            let tschema = &entry.schema;
            let mut out_fields: Vec<Field> = Vec::new();
            let mut all_resolved = !sel.projections.is_empty();
            for item in &sel.projections {
                match item {
                    crate::query::ast::SelectItem::Wildcard => {
                        for f in tschema.fields() {
                            out_fields.push((**f).clone());
                        }
                    }
                    crate::query::ast::SelectItem::Expr { expr, alias } => {
                        if let crate::query::ast::Expr::Column(col) = expr {
                            let bare = col.rsplit('.').next().unwrap_or(col);
                            if let Some(f) = tschema
                                .fields()
                                .iter()
                                .find(|f| f.name().eq_ignore_ascii_case(bare))
                            {
                                let out_name = alias.clone().unwrap_or_else(|| f.name().clone());
                                out_fields.push(Field::new(out_name, f.data_type().clone(), true));
                            } else {
                                all_resolved = false;
                                break;
                            }
                        } else {
                            all_resolved = false;
                            break;
                        }
                    }
                }
            }
            if all_resolved && !out_fields.is_empty() {
                let ds = Schema::new(out_fields);
                return Ok((encode_arrow_ipc_schema(&ds)?, parameter_schema_ipc));
            }
        }
    }

    // General path: probe schema with LIMIT 0 wrapper so preparing a query never runs an
    // unbounded table scan, falling back to Int(1) when NULL fails syntax parsing (e.g. `LIMIT ?`).
    let base_probe_sql = if param_count == 0 {
        normalized_sql.to_string()
    } else {
        let probe_null =
            bind_arrow_params_to_sql(normalized_sql, &vec![JsonValue::Null; param_count])?;
        if crate::query::parser::parse_query(&probe_null).is_ok() {
            probe_null
        } else {
            bind_arrow_params_to_sql(normalized_sql, &vec![JsonValue::Int(1); param_count])?
        }
    };
    let probe_sql = if matches!(
        stmt,
        crate::query::ast::Statement::Select(_) | crate::query::ast::Statement::SetOp { .. }
    ) {
        let inner = base_probe_sql.trim().trim_end_matches(';').trim();
        let wrapped = format!("SELECT * FROM ({inner}) AS __probe LIMIT 0");
        if crate::query::parser::parse_query(&wrapped).is_ok() {
            wrapped
        } else {
            base_probe_sql
        }
    } else {
        base_probe_sql
    };
    let res = super::with_query_permit(&probe_sql, || {
        db.query_flight_read(&probe_sql, resolved_role, tx_session)
    })?;
    if res.columns.is_empty() {
        return Ok((encode_arrow_ipc_schema(&Schema::empty())?, parameter_schema_ipc));
    }
    let type_hints = res.declared_arrow_type_hints_with_db(db, Some(normalized_sql));
    let (schema, _) = build_query_arrow_batches_with_hints(
        &res.columns,
        &type_hints,
        &res.rows,
        FLIGHT_BATCH_ROWS,
    )?;
    Ok((encode_arrow_ipc_schema(&schema)?, parameter_schema_ipc))
}

const MAX_FLIGHT_CELL_DEPTH: usize = 32;
const MAX_FLIGHT_LIST_PREALLOC: usize = 4096;

fn flight_arrow_cell_to_json(
    array: &dyn Array,
    row_idx: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
    depth: usize,
) -> Result<JsonValue> {
    if depth >= MAX_FLIGHT_CELL_DEPTH {
        return Err(DbError::InvalidArgument(
            "nested Arrow cell exceeds maximum depth".into(),
        ));
    }
    let charge = |acc: &mut usize, delta: usize| -> Result<()> {
        *acc = acc.saturating_add(delta);
        if *acc > max_cell_bytes {
            return Err(DbError::ResourceExhausted(format!(
                "Arrow Flight DoPut payload exceeded {max_cell_bytes} byte safety limit"
            )));
        }
        Ok(())
    };
    if array.is_null(row_idx) {
        charge(cell_bytes_acc, 1)?;
        return Ok(JsonValue::Null);
    }
    match array.data_type() {
        DataType::Null => {
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Null)
        }
        DataType::Boolean => {
            let a = array
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or_else(|| DbError::Codec("Arrow BooleanArray downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Bool(a.value(row_idx)))
        }
        DataType::Int8 => {
            let a = array
                .as_any()
                .downcast_ref::<Int8Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int16 => {
            let a = array
                .as_any()
                .downcast_ref::<Int16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int32 => {
            let a = array
                .as_any()
                .downcast_ref::<Int32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int64 => {
            let a = array
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::UInt8 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt8Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt16 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt16Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt32 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt64 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt64Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt64Array downcast failed".into()))?;
            let v = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            if v <= i64::MAX as u64 {
                Ok(JsonValue::Int(v as i64))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        DataType::Float16 => {
            let a = array
                .as_any()
                .downcast_ref::<Float16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float16Array downcast failed".into()))?;
            let f = a.value(row_idx).to_f64();
            charge(cell_bytes_acc, 2)?;
            Ok(if f.is_finite() { JsonValue::Float(f) } else { JsonValue::Null })
        }
        DataType::Float32 => {
            let a = array
                .as_any()
                .downcast_ref::<Float32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float32Array downcast failed".into()))?;
            let f = a.value(row_idx) as f64;
            charge(cell_bytes_acc, 4)?;
            Ok(if f.is_finite() { JsonValue::Float(f) } else { JsonValue::Null })
        }
        DataType::Float64 => {
            let a = array
                .as_any()
                .downcast_ref::<Float64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float64Array downcast failed".into()))?;
            let f = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            Ok(if f.is_finite() { JsonValue::Float(f) } else { JsonValue::Null })
        }
        DataType::Utf8 => {
            let a = array
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::LargeUtf8 => {
            let a = array
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeStringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Utf8View => {
            let a = array
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringViewArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Binary => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::LargeBinary => {
            let a = array
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::BinaryView => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryViewArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::FixedSizeBinary(_) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::Timestamp(unit, _) => {
            charge(cell_bytes_acc, 8)?;
            let ns = match unit {
                TimeUnit::Second => {
                    let raw = array
                        .as_any()
                        .downcast_ref::<TimestampSecondArray>()
                        .ok_or_else(|| {
                            DbError::Codec("TimestampSecondArray downcast failed".into())
                        })?
                        .value(row_idx);
                    raw.checked_mul(1_000_000_000).ok_or_else(|| {
                        DbError::InvalidArgument(
                            "Arrow Timestamp(Second) value overflows 64-bit nanosecond range"
                                .into(),
                        )
                    })?
                }
                TimeUnit::Millisecond => {
                    let raw = array
                        .as_any()
                        .downcast_ref::<TimestampMillisecondArray>()
                        .ok_or_else(|| {
                            DbError::Codec("TimestampMillisecondArray downcast failed".into())
                        })?
                        .value(row_idx);
                    raw.checked_mul(1_000_000).ok_or_else(|| {
                        DbError::InvalidArgument(
                            "Arrow Timestamp(Millisecond) value overflows 64-bit nanosecond range"
                                .into(),
                        )
                    })?
                }
                TimeUnit::Microsecond => {
                    let raw = array
                        .as_any()
                        .downcast_ref::<TimestampMicrosecondArray>()
                        .ok_or_else(|| {
                            DbError::Codec("TimestampMicrosecondArray downcast failed".into())
                        })?
                        .value(row_idx);
                    raw.checked_mul(1_000).ok_or_else(|| {
                        DbError::InvalidArgument(
                            "Arrow Timestamp(Microsecond) value overflows 64-bit nanosecond range"
                                .into(),
                        )
                    })?
                }
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampNanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
            };
            Ok(JsonValue::Int(ns))
        }
        DataType::Date32 => {
            let a = array
                .as_any()
                .downcast_ref::<Date32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Date64 => {
            let a = array
                .as_any()
                .downcast_ref::<Date64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::Time32(unit) => {
            charge(cell_bytes_acc, 4)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<Time32SecondArray>()
                    .ok_or_else(|| DbError::Codec("Time32SecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<Time32MillisecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time32MillisecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                _ => return Err(DbError::Codec(format!("unexpected Time32 unit {unit:?}"))),
            };
            Ok(JsonValue::Int(v as i64))
        }
        DataType::Time64(unit) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<Time64MicrosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time64MicrosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<Time64NanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time64NanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                _ => return Err(DbError::Codec(format!("unexpected Time64 unit {unit:?}"))),
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Decimal128(_, scale) => {
            let a = array
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .ok_or_else(|| DbError::Codec("Arrow Decimal128Array downcast failed".into()))?;
            let raw = a.value(row_idx);
            charge(cell_bytes_acc, 16)?;
            if *scale == 0
                && let Ok(i) = i64::try_from(raw)
            {
                Ok(JsonValue::Int(i))
            } else {
                Ok(JsonValue::Float((raw as f64) / 10f64.powi(*scale as i32)))
            }
        }
        DataType::List(_) => {
            let a = array
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or_else(|| DbError::Codec("Arrow ListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            charge(cell_bytes_acc, sub.len().max(1))?;
            let mut out = Vec::with_capacity(sub.len().min(MAX_FLIGHT_LIST_PREALLOC));
            for i in 0..sub.len() {
                out.push(flight_arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    depth + 1,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::LargeList(_) => {
            let a = array
                .as_any()
                .downcast_ref::<LargeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            charge(cell_bytes_acc, sub.len().max(1))?;
            let mut out = Vec::with_capacity(sub.len().min(MAX_FLIGHT_LIST_PREALLOC));
            for i in 0..sub.len() {
                out.push(flight_arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    depth + 1,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::FixedSizeList(_, _) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            charge(cell_bytes_acc, sub.len().max(1))?;
            let mut out = Vec::with_capacity(sub.len().min(MAX_FLIGHT_LIST_PREALLOC));
            for i in 0..sub.len() {
                out.push(flight_arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    depth + 1,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::Struct(fields) => {
            let a = array
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or_else(|| DbError::Codec("Arrow StructArray downcast failed".into()))?;
            charge(cell_bytes_acc, fields.len().max(1))?;
            let mut m = BTreeMap::new();
            for (fi, field) in fields.iter().enumerate() {
                m.insert(
                    field.name().clone(),
                    flight_arrow_cell_to_json(
                        a.column(fi).as_ref(),
                        row_idx,
                        cell_bytes_acc,
                        max_cell_bytes,
                        depth + 1,
                    )?,
                );
            }
            Ok(JsonValue::Object(m))
        }
        DataType::Map(_, _) => {
            let a = array
                .as_any()
                .downcast_ref::<arrow_array::MapArray>()
                .ok_or_else(|| DbError::Codec("Arrow MapArray downcast failed".into()))?;
            let entries = a.value(row_idx);
            let mut m = BTreeMap::new();
            for i in 0..entries.len() {
                let k_val = flight_arrow_cell_to_json(
                    entries.column(0).as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    depth + 1,
                )?;
                let k = match k_val {
                    JsonValue::String(s) => s,
                    other => other.to_canonical_string(),
                };
                let v_val = flight_arrow_cell_to_json(
                    entries.column(1).as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                    depth + 1,
                )?;
                m.insert(k, v_val);
            }
            Ok(JsonValue::Object(m))
        }
        other => Err(DbError::InvalidArgument(format!(
            "unsupported Arrow Flight DoPut column data type '{other}'"
        ))),
    }
}

/// Decode streaming `FlightData` messages into `(Option<Arc<Schema>>, Vec<RecordBatch>)` with strict
/// byte and row DoS caps. Returns `(None, Vec::new())` if no `data_header` IPC messages were sent.
fn decode_doput_flight_data_batches(
    frames: &[ParsedFlightData],
) -> Result<(Option<Arc<Schema>>, Vec<RecordBatch>)> {
    let ipc_frames: Vec<&ParsedFlightData> = frames
        .iter()
        .filter(|f| !f.data_header.is_empty())
        .collect();
    if ipc_frames.is_empty() {
        return Ok((None, Vec::new()));
    }
    let mut raw_total = 0usize;
    for f in &ipc_frames {
        raw_total = raw_total
            .saturating_add(f.data_header.len())
            .saturating_add(f.data_body.len())
            .saturating_add(16);
        if raw_total > MAX_FLIGHT_INGEST_BYTES {
            return Err(DbError::ResourceExhausted(format!(
                "Arrow Flight DoPut stream exceeds {MAX_FLIGHT_INGEST_BYTES} byte limit"
            )));
        }
    }
    // Reframe existing IPC buffers using the protocol minimum, not the
    // Rust writer's 64-byte default. PyArrow aligns Flight bodies to 8.
    let opts = IpcWriteOptions::try_new(8, false, arrow_ipc::MetadataVersion::V5)
        .map_err(|e| DbError::Codec(format!("Arrow IPC framing options: {e}")))?;
    let mut ipc_stream = Vec::with_capacity(raw_total + 16);
    for f in &ipc_frames {
        write_message(
            &mut ipc_stream,
            EncodedData {
                ipc_message: f.data_header.clone(),
                arrow_data: f.data_body.clone(),
            },
            &opts,
        )
        .map_err(|e| DbError::InvalidArgument(format!("invalid Arrow IPC FlightData frame: {e}")))?;
    }
    ipc_stream.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);

    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None)
        .map_err(|e| DbError::InvalidArgument(format!("Arrow IPC stream decode failed: {e}")))?;
    let schema = reader.schema();
    let mut batches = Vec::new();
    let mut total_rows = 0usize;
    for batch_res in reader {
        let batch = batch_res
            .map_err(|e| DbError::InvalidArgument(format!("Arrow IPC RecordBatch error: {e}")))?;
        total_rows = total_rows.saturating_add(batch.num_rows());
        if total_rows > MAX_FLIGHT_INGEST_ROWS {
            return Err(DbError::ResourceExhausted(format!(
                "Arrow Flight DoPut stream exceeds {MAX_FLIGHT_INGEST_ROWS} row limit"
            )));
        }
        batches.push(batch);
    }
    Ok((Some(schema), batches))
}

fn batches_to_positional_param_rows_bounded(
    batches: &[RecordBatch],
    max_rows: usize,
    max_bytes: usize,
) -> Result<(Vec<Vec<JsonValue>>, usize)> {
    let mut rows = Vec::new();
    let mut cell_bytes = 0usize;
    for batch in batches {
        let ncols = batch.num_columns();
        for r in 0..batch.num_rows() {
            if rows.len() >= max_rows {
                return Err(if max_rows == 1 {
                    DbError::InvalidArgument(
                        "prepared read-only query accepts at most 1 bound parameter row".into(),
                    )
                } else {
                    DbError::ResourceExhausted(format!(
                        "Arrow Flight DoPut parameter rows exceed {max_rows} limit"
                    ))
                });
            }
            let mut vals = Vec::with_capacity(ncols);
            for c in 0..ncols {
                vals.push(flight_arrow_cell_to_json(
                    batch.column(c).as_ref(),
                    r,
                    &mut cell_bytes,
                    max_bytes,
                    0,
                )?);
            }
            rows.push(vals);
        }
    }
    let approx_bytes = estimate_param_rows_bytes(&rows).max(cell_bytes);
    if approx_bytes > max_bytes {
        return Err(DbError::ResourceExhausted(format!(
            "Arrow Flight DoPut bound parameters exceed {max_bytes} byte safety limit"
        )));
    }
    Ok((rows, approx_bytes))
}

fn batches_to_positional_param_rows(batches: &[RecordBatch]) -> Result<Vec<Vec<JsonValue>>> {
    let (rows, _) = batches_to_positional_param_rows_bounded(
        batches,
        MAX_FLIGHT_INGEST_ROWS,
        MAX_FLIGHT_INGEST_BYTES,
    )?;
    Ok(rows)
}

fn batches_to_named_rows(
    schema: &Schema,
    batches: &[RecordBatch],
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    let col_names: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
    let mut rows = Vec::new();
    let mut cell_bytes = 0usize;
    for batch in batches {
        for r in 0..batch.num_rows() {
            if rows.len() >= MAX_FLIGHT_INGEST_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight DoPut ingest exceeds {MAX_FLIGHT_INGEST_ROWS} row limit"
                )));
            }
            let mut map = BTreeMap::new();
            for (c, cname) in col_names.iter().enumerate() {
                let v = flight_arrow_cell_to_json(
                    batch.column(c).as_ref(),
                    r,
                    &mut cell_bytes,
                    MAX_FLIGHT_INGEST_BYTES,
                    0,
                )?;
                map.insert(cname.clone(), v);
            }
            rows.push(map);
        }
    }
    Ok(rows)
}

fn encode_do_put_update_result(record_count: i64) -> Vec<u8> {
    let mut dur = ProtoWriter::new();
    dur.write_varint(1, record_count as u64);
    let mut pr = ProtoWriter::new();
    pr.write_bytes(1, &dur.into_bytes());
    pr.into_bytes()
}

fn encode_do_put_prepared_result(handle: &[u8]) -> Vec<u8> {
    let mut dpr = ProtoWriter::new();
    dpr.write_bytes(1, handle);
    let mut pr = ProtoWriter::new();
    pr.write_bytes(1, &dpr.into_bytes());
    pr.into_bytes()
}

fn extract_affected_record_count(res: &crate::query::executor::QueryResult) -> i64 {
    let status = res
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let affected = res
        .columns
        .iter()
        .position(|c| c.eq_ignore_ascii_case("affected"))
        .and_then(|ci| res.rows.first().and_then(|r| r.get(ci)))
        .and_then(|v| v.as_i64());
    if status.starts_with("INSERT") || status.starts_with("UPDATE") || status.starts_with("DELETE")
    {
        affected.unwrap_or(0)
    } else if status.starts_with("CREATE")
        || status.starts_with("DROP")
        || status.starts_with("ALTER")
        || status.starts_with("TRUNCATE")
        || status.starts_with("RENAME")
    {
        0
    } else {
        affected.unwrap_or(0)
    }
}

fn slice_batches_range(
    batches: &[RecordBatch],
    start: usize,
    end: usize,
) -> Vec<RecordBatch> {
    if start >= end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for b in batches {
        let blen = b.num_rows();
        let b_end = cursor + blen;
        let lo = start.max(cursor);
        let hi = end.min(b_end);
        if lo < hi {
            out.push(b.slice(lo - cursor, hi - lo));
        }
        cursor = b_end;
        if cursor >= end {
            break;
        }
    }
    out
}

fn partition_batches_disjoint(
    batches: &[RecordBatch],
    total_rows: usize,
    total_partitions: usize,
) -> Vec<Vec<RecordBatch>> {
    let n = total_partitions.max(1);
    let mut parts = Vec::with_capacity(n);
    for p in 0..n {
        let start = (total_rows * p) / n;
        let end = (total_rows * (p + 1)) / n;
        parts.push(slice_batches_range(batches, start, end));
    }
    parts
}

fn encode_partitioned_ticket_payload(
    snapshot_id: u64,
    partition_idx: usize,
    total_partitions: usize,
    is_flight_sql: bool,
    tx_session: Option<&str>,
    sql: &str,
) -> Vec<u8> {
    let tx_b = tx_session.unwrap_or("").as_bytes();
    let tx_len = tx_b.len().min(u16::MAX as usize);
    let mut buf = Vec::with_capacity(8 + 4 + 4 + 1 + 2 + tx_len + sql.len());
    buf.extend_from_slice(&snapshot_id.to_be_bytes());
    buf.extend_from_slice(&(partition_idx as u32).to_be_bytes());
    buf.extend_from_slice(&(total_partitions as u32).to_be_bytes());
    buf.push(if is_flight_sql { 1 } else { 0 });
    buf.extend_from_slice(&(tx_len as u16).to_be_bytes());
    buf.extend_from_slice(&tx_b[..tx_len]);
    buf.extend_from_slice(sql.as_bytes());
    buf
}

fn decode_partitioned_ticket_payload(payload: &[u8]) -> Result<FlightCommand> {
    if payload.len() < 19 {
        return Err(DbError::InvalidArgument(
            "malformed partitioned Arrow Flight ticket payload".into(),
        ));
    }
    let snapshot_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
    let partition_idx = u32::from_be_bytes(payload[8..12].try_into().unwrap()) as usize;
    let total_partitions = u32::from_be_bytes(payload[12..16].try_into().unwrap()) as usize;
    let is_flight_sql = (payload[16] & 1) != 0;
    let tx_len = u16::from_be_bytes(payload[17..19].try_into().unwrap()) as usize;
    if total_partitions == 0
        || total_partitions > MAX_FLIGHT_PARTITIONS
        || partition_idx >= total_partitions
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid partition {partition_idx}/{total_partitions} in Flight ticket"
        )));
    }
    let tx_end = 19usize
        .checked_add(tx_len)
        .filter(|&e| e <= payload.len())
        .ok_or_else(|| {
            DbError::InvalidArgument("malformed tx_session in partitioned Flight ticket".into())
        })?;
    let tx_session = if tx_len == 0 {
        None
    } else {
        Some(
            std::str::from_utf8(&payload[19..tx_end])
                .map_err(|_| DbError::InvalidArgument("invalid UTF-8 tx_session".into()))?
                .to_string(),
        )
    };
    let sql = std::str::from_utf8(&payload[tx_end..])
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 SQL in partitioned Flight ticket".into()))?
        .to_string();
    Ok(FlightCommand::PartitionedQuery {
        snapshot_id,
        partition_idx,
        total_partitions,
        sql,
        is_flight_sql,
        tx_session,
    })
}

const MAX_FLIGHT_LIKE_PATTERN_CHARS: usize = 1024;
const MAX_FLIGHT_LIKE_VALUE_CHARS: usize = 4096;

/// Bounded case-sensitive SQL `LIKE` matcher (O(|pattern|) memory; zero OOM DoS) that honours
/// the advertised `\` search-string escape (SQL_SEARCH_STRING_ESCAPE).
fn sql_like_match(value: &str, pattern: &str) -> bool {
    if pattern.chars().count() > MAX_FLIGHT_LIKE_PATTERN_CHARS
        || value.chars().count() > MAX_FLIGHT_LIKE_VALUE_CHARS
    {
        return false;
    }
    crate::query::executor::sql_like_cs_with_escape(value, pattern, Some('\\'))
}

fn encode_arrow_ipc_schema(schema: &Schema) -> Result<Vec<u8>> {
    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::default();
    let enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(schema, &mut tracker, &opts);
    let mut out = Vec::new();
    write_message(&mut out, enc, &opts)
        .map_err(|e| DbError::Storage(format!("Arrow IPC schema encode error: {e}")))?;
    Ok(out)
}

#[derive(Debug)]
enum FlightSendError {
    Encode(DbError),
    Transport(std::io::Error),
    Reset,
    Cancelled,
}

/// Emit the IPC schema once, then each batch's dictionaries and data in order.
/// The consumer must finish a message before we encode the next batch.
fn stream_flight_data(
    schema: &Schema,
    batches: &[RecordBatch],
    mut emit: impl FnMut(&[u8]) -> std::result::Result<(), FlightSendError>,
) -> std::result::Result<(), FlightSendError> {
    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::default();
    let mut write_ctx = Default::default();
    // Keep room for the gRPC prefix in the same reusable buffer as the
    // FlightData protobuf. Avoid an additional framed copy for every batch.
    let mut frame = ProtoWriter::new();
    let mut send = |frame: &mut ProtoWriter| {
        let len = frame.buf.len() - 5;
        if len > MAX_FLIGHT_MESSAGE_BYTES {
            return Err(FlightSendError::Encode(DbError::ResourceExhausted(
                format!("Arrow Flight message exceeds {MAX_FLIGHT_MESSAGE_BYTES} bytes"),
            )));
        }
        frame.buf[1..5].copy_from_slice(&(len as u32).to_be_bytes());
        emit(&frame.buf)?;
        frame.buf.truncate(5);
        Ok(())
    };
    frame.buf.resize(5, 0);
    let schema_enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(schema, &mut tracker, &opts);
    frame.write_bytes(2, &schema_enc.ipc_message);
    send(&mut frame)?;

    for batch in batches {
        let (dicts, encoded) = ipc_gen
            .encode(batch, &mut tracker, &opts, &mut write_ctx)
            .map_err(|e| {
                FlightSendError::Encode(DbError::Storage(format!(
                    "Arrow Flight batch encode error: {e}"
                )))
            })?;
        for dict in dicts {
            frame.write_bytes(2, &dict.ipc_message);
            frame.write_bytes(1000, &dict.arrow_data);
            send(&mut frame)?;
        }
        frame.write_bytes(2, &encoded.ipc_message);
        let bmeta = batch.schema();
        if bmeta.metadata().get("tdb_batch_kind").map(String::as_str) == Some("grpo_rlvr")
            && let Some(cur) = bmeta.metadata().get("cursor_token")
        {
            let mut am = BTreeMap::new();
            am.insert("cursor_token".into(), JsonValue::String(cur.clone()));
            if let Some(bs) = bmeta.metadata().get("batch_seq") {
                am.insert("batch_seq".into(), JsonValue::String(bs.clone()));
            }
            if let Some(sl) = bmeta.metadata().get("seq_len") {
                am.insert("seq_len".into(), JsonValue::String(sl.clone()));
            }
            if let Some(gc) = bmeta.metadata().get("group_count") {
                am.insert("group_count".into(), JsonValue::String(gc.clone()));
            }
            frame.write_bytes(3, JsonValue::Object(am).to_canonical_string().as_bytes());
        }
        frame.write_bytes(1000, &encoded.arrow_data);
        send(&mut frame)?;
    }
    Ok(())
}

fn send_flight_batches(
    conn: &mut H2ConnState<'_>,
    stream_id: u32,
    schema: &Schema,
    batches: &[RecordBatch],
    cancelled: impl Fn() -> bool,
) -> std::io::Result<()> {
    write_grpc_headers(conn, stream_id, &[])?;
    // Set one deadline for the entire response. The estimate is available
    // without pre-encoding all messages and the existing stall cap applies.
    let bytes = batches.iter().fold(0usize, |size, batch| {
        size.saturating_add(batch.get_array_memory_size())
    });
    conn.active_rpc_send_deadline = Some(conn.compute_send_deadline(bytes));
    conn.active_rpc_stall_cycles = 0;
    let result = stream_flight_data(schema, batches, |message| {
        if cancelled() {
            return Err(FlightSendError::Cancelled);
        }
        if !conn
            .send_data_flow_controlled(stream_id, message)
            .map_err(FlightSendError::Transport)?
        {
            return Err(FlightSendError::Reset);
        }
        Ok(())
    });
    conn.active_rpc_send_deadline = None;
    conn.active_rpc_stall_cycles = 0;
    match result {
        Ok(()) => write_grpc_trailers(conn, stream_id, GRPC_OK, None),
        Err(FlightSendError::Reset) => Ok(()),
        Err(FlightSendError::Transport(e)) => Err(e),
        Err(FlightSendError::Cancelled) => write_grpc_trailers(
            conn,
            stream_id,
            GRPC_CANCELLED,
            Some("Arrow Flight query ticket was cancelled"),
        ),
        Err(FlightSendError::Encode(e)) => write_grpc_trailers(
            conn,
            stream_id,
            grpc_error_code_for_db(&e),
            Some(&e.to_string()),
        ),
    }
}

fn build_query_arrow_batches(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    batch_rows: usize,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    build_query_arrow_batches_with_hints(columns, &[], rows, batch_rows)
}

fn build_query_arrow_batches_with_hints(
    columns: &[String],
    type_hints: &[Option<String>],
    rows: &[Vec<JsonValue>],
    batch_rows: usize,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let (schema, resolved_cols) = crate::codec::arrow_parquet::resolve_arrow_schema_and_cols(
        columns,
        type_hints,
        rows,
        true,
    )?;
    if rows.is_empty() {
        return Ok((schema, Vec::new()));
    }
    let step = batch_rows.max(256);
    let mut batches = Vec::with_capacity(rows.len().div_ceil(step));
    for chunk in rows.chunks(step) {
        let batch = crate::codec::arrow_parquet::build_typed_record_batch(
            &schema,
            &resolved_cols,
            chunk,
            true,
        )?;
        batches.push(batch);
    }
    Ok((schema, batches))
}

fn custom_col_type_to_arrow_dt(ty: &crate::storage::custom_tables::CustomColType) -> DataType {
    crate::codec::arrow_parquet::custom_col_type_to_arrow_datatype(ty)
}

fn flight_builtin_table_schemas() -> Vec<(String, Arc<Schema>)> {
    let tables: Vec<(&str, Vec<(&str, DataType)>)> = vec![
        (
            "spans",
            vec![
                ("trace_id", DataType::Utf8),
                ("span_id", DataType::Utf8),
                ("kind", DataType::Utf8),
                ("name", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("conversation_id", DataType::Utf8),
                ("project_id", DataType::Utf8),
                ("model", DataType::Utf8),
                ("provider", DataType::Utf8),
                ("agent_name", DataType::Utf8),
                ("tool_name", DataType::Utf8),
                ("experiment_id", DataType::Utf8),
                ("status", DataType::Utf8),
                ("start_ns", DataType::Int64),
                ("duration_ns", DataType::Int64),
                ("duration_ms", DataType::Float64),
                ("input_tokens", DataType::Int64),
                ("output_tokens", DataType::Int64),
                ("total_tokens", DataType::Int64),
                ("cost_usd", DataType::Float64),
                ("output_text", DataType::Utf8),
                ("attributes", DataType::Utf8),
            ],
        ),
        (
            "traces",
            vec![
                ("trace_id", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("conversation_id", DataType::Utf8),
                ("agent_name", DataType::Utf8),
                ("experiment_id", DataType::Utf8),
                ("span_count", DataType::Int64),
                ("duration_ms", DataType::Float64),
                ("total_tokens", DataType::Int64),
                ("cost_usd", DataType::Float64),
                ("error_count", DataType::Int64),
                ("status", DataType::Utf8),
            ],
        ),
        (
            "users",
            vec![
                ("user_id", DataType::Utf8),
                ("conversation_count", DataType::Int64),
                ("trace_count", DataType::Int64),
                ("span_count", DataType::Int64),
                ("total_tokens", DataType::Int64),
                ("total_cost_usd", DataType::Float64),
                ("pass_rate", DataType::Float64),
            ],
        ),
        (
            "conversations",
            vec![
                ("conversation_id", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("trace_count", DataType::Int64),
                ("span_count", DataType::Int64),
                ("total_tokens", DataType::Int64),
                ("cost_usd", DataType::Float64),
                ("avg_score", DataType::Float64),
            ],
        ),
        (
            "scores",
            vec![
                ("score_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("name", DataType::Utf8),
                ("value_num", DataType::Float64),
                ("value_bool", DataType::Boolean),
                ("pass", DataType::Boolean),
                ("source", DataType::Utf8),
                ("experiment_id", DataType::Utf8),
            ],
        ),
        (
            "sensor_frames",
            vec![
                ("frame_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("embodiment_id", DataType::Utf8),
                ("timestamp_ns", DataType::Int64),
            ],
        ),
        (
            "memories",
            vec![
                ("memory_id", DataType::Utf8),
                ("tier", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("agent_name", DataType::Utf8),
                ("confidence", DataType::Float64),
                ("content", DataType::Utf8),
            ],
        ),
        (
            "experiments",
            vec![
                ("experiment_id", DataType::Utf8),
                ("name", DataType::Utf8),
                ("model", DataType::Utf8),
            ],
        ),
        (
            "voice_sessions",
            vec![
                ("session_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("turn_count", DataType::Int64),
                ("avg_e2e_ms", DataType::Float64),
                ("barge_in_count", DataType::Int64),
            ],
        ),
        (
            "voice_turns",
            vec![
                ("turn_id", DataType::Utf8),
                ("session_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("speaker", DataType::Utf8),
                ("transcript", DataType::Utf8),
                ("e2e_latency_ms", DataType::Float64),
            ],
        ),
        (
            "media_tracks",
            vec![
                ("track_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("modality", DataType::Utf8),
                ("codec", DataType::Utf8),
                ("sample_rate_hz", DataType::Int64),
            ],
        ),
        (
            "datasets",
            vec![
                ("name", DataType::Utf8),
                ("version", DataType::Int64),
                ("item_count", DataType::Int64),
            ],
        ),
    ];
    tables
        .into_iter()
        .map(|(tname, cols)| {
            let fields: Vec<Field> = cols
                .into_iter()
                .map(|(cname, dt)| Field::new(cname, dt, true))
                .collect();
            (tname.to_string(), Arc::new(Schema::new(fields)))
        })
        .collect()
}

enum FlightRoleTableFilter {
    All {
        explicit: std::collections::HashSet<String>,
    },
    None,
    Restricted(std::collections::HashSet<String>),
}

impl FlightRoleTableFilter {
    fn resolve(db: &TrajectDb, role: Option<&str>) -> Self {
        let Some(rname) = role else {
            return Self::All {
                explicit: std::collections::HashSet::new(),
            };
        };
        match db.role_table_scope(rname) {
            Ok(Some((true, _))) => Self::All {
                explicit: std::collections::HashSet::new(),
            },
            Ok(Some((false, allowed))) => {
                let lower: std::collections::HashSet<String> = allowed
                    .into_iter()
                    .map(|t| t.to_ascii_lowercase())
                    .collect();
                if lower.contains("*") {
                    let explicit = lower.into_iter().filter(|t| t != "*").collect();
                    Self::All { explicit }
                } else if lower.is_empty() {
                    Self::None
                } else {
                    Self::Restricted(lower)
                }
            }
            // Fail-closed on missing role or storage error
            Ok(None) | Err(_) => Self::None,
        }
    }

    fn allows(&self, table_name: &str) -> bool {
        match self {
            Self::All { .. } => true,
            Self::None => false,
            Self::Restricted(set) => set.contains(&table_name.to_ascii_lowercase()),
        }
    }

    fn explicitly_allows(&self, table_name: &str) -> bool {
        match self {
            Self::All { explicit } => explicit.contains(&table_name.to_ascii_lowercase()),
            Self::Restricted(set) => set.contains(&table_name.to_ascii_lowercase()),
            Self::None => false,
        }
    }

    fn collect_db_prefixes(&self, out: &mut std::collections::HashSet<String>) {
        let set = match self {
            Self::All { explicit } => explicit,
            Self::Restricted(set) => set,
            Self::None => return,
        };
        for item in set {
            if let Some((prefix, _)) = item.split_once('.')
                && !prefix.is_empty()
                && prefix != "*"
            {
                out.insert(prefix.to_ascii_lowercase());
            }
        }
    }
}

struct FlightTableEntry {
    schema_name: String,
    name: String,
    sql_name: String,
    table_type: &'static str,
    schema: Arc<Schema>,
}

fn flight_system_table_schemas() -> Vec<(String, Arc<Schema>)> {
    let tables: Vec<(&str, Vec<(&str, DataType)>)> = vec![
        (
            "tables",
            vec![
                ("database", DataType::Utf8),
                ("name", DataType::Utf8),
                ("engine", DataType::Utf8),
                ("total_rows", DataType::Int64),
            ],
        ),
        (
            "databases",
            vec![
                ("name", DataType::Utf8),
                ("engine", DataType::Utf8),
            ],
        ),
        (
            "columns",
            vec![
                ("database", DataType::Utf8),
                ("table", DataType::Utf8),
                ("name", DataType::Utf8),
                ("type", DataType::Utf8),
            ],
        ),
        (
            "query_log",
            vec![
                ("query_id", DataType::Utf8),
                ("query", DataType::Utf8),
                ("duration_ms", DataType::Float64),
                ("result_rows", DataType::Int64),
            ],
        ),
    ];
    tables
        .into_iter()
        .map(|(tname, cols)| {
            let fields: Vec<Field> = cols
                .into_iter()
                .map(|(cname, dt)| Field::new(cname, dt, true))
                .collect();
            (tname.to_string(), Arc::new(Schema::new(fields)))
        })
        .collect()
}

fn flight_mv_def_arrow_schema(
    mv: &crate::storage::materialized_views::MaterializedViewDef,
) -> Arc<Schema> {
    use crate::storage::materialized_views::{MvAggregateFunc, MvGroupKey};
    let mut fields = Vec::with_capacity(mv.group_by_keys.len() + mv.aggregates.len());
    for gk in &mv.group_by_keys {
        let dt = match gk {
            MvGroupKey::TimeBucket { .. } => DataType::Int64,
            _ => DataType::Utf8,
        };
        fields.push(Field::new(gk.output_name(), dt, true));
    }
    for agg in &mv.aggregates {
        let dt = match agg.func {
            MvAggregateFunc::Count | MvAggregateFunc::Uniq => DataType::Int64,
            MvAggregateFunc::Sum
            | MvAggregateFunc::Avg
            | MvAggregateFunc::Min
            | MvAggregateFunc::Max
            | MvAggregateFunc::Quantile(_) => DataType::Float64,
            MvAggregateFunc::Quantiles(_) => {
                DataType::List(Arc::new(Field::new("item", DataType::Float64, true)))
            }
            MvAggregateFunc::ArgMax { .. } | MvAggregateFunc::ArgMin { .. } => DataType::Utf8,
        };
        fields.push(Field::new(&agg.alias, dt, true));
    }
    if fields.is_empty() {
        fields.push(Field::new("value", DataType::Utf8, true));
    }
    Arc::new(Schema::new(fields))
}

fn flight_all_tables(
    db: &TrajectDb,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> Vec<FlightTableEntry> {
    const LIVE_VIEW_PREFIX: &str = "/*__VIEW__*/";
    let role_filter = FlightRoleTableFilter::resolve(db, resolved_role);
    let mut out: Vec<FlightTableEntry> = flight_builtin_table_schemas()
        .into_iter()
        .filter(|(tname, _)| role_filter.allows(tname))
        .map(|(tname, base_schema)| {
            let schema = if tname == "spans" || tname == "scores" {
                let exts = db.builtin_table_extensions(&tname);
                if !exts.is_empty() {
                    let mut fields: Vec<Field> = base_schema
                        .fields()
                        .iter()
                        .map(|f| (**f).clone())
                        .collect();
                    for ext in exts {
                        if !fields
                            .iter()
                            .any(|f| f.name().eq_ignore_ascii_case(&ext.name))
                        {
                            fields.push(Field::new(
                                ext.name,
                                custom_col_type_to_arrow_dt(&ext.col_type),
                                true,
                            ));
                        }
                    }
                    Arc::new(Schema::new(fields))
                } else {
                    base_schema
                }
            } else {
                base_schema
            };
            FlightTableEntry {
                schema_name: "public".into(),
                sql_name: tname.clone(),
                name: tname,
                table_type: "TABLE",
                schema,
            }
        })
        .collect();

    let mut seen: std::collections::HashSet<String> = out
        .iter()
        .map(|e| format!("{}.{}", e.schema_name, e.name.to_ascii_lowercase()))
        .collect();

    for (tname, cols) in db.list_user_table_schemas() {
        let key = format!("public.{}", tname.to_ascii_lowercase());
        if !role_filter.allows(&tname) || !seen.insert(key) {
            continue;
        }
        let fields: Vec<Field> = cols
            .into_iter()
            .map(|(cname, dtype)| {
                let low = dtype.to_ascii_lowercase();
                let dt = if low.contains("int") {
                    DataType::Int64
                } else if low.contains("float") || low.contains("double") || low.contains("real") {
                    DataType::Float64
                } else if low.contains("bool") {
                    DataType::Boolean
                } else {
                    DataType::Utf8
                };
                Field::new(cname, dt, true)
            })
            .collect();
        out.push(FlightTableEntry {
            schema_name: "public".into(),
            sql_name: tname.clone(),
            name: tname,
            table_type: "TABLE",
            schema: Arc::new(Schema::new(fields)),
        });
    }

    if let Ok(custom_schemas) = db.custom_tables().list_tables() {
        for schema in custom_schemas {
            let db_is_default =
                schema.database.is_empty() || schema.database.eq_ignore_ascii_case("default");
            let schema_name = if db_is_default {
                "public".to_string()
            } else {
                schema.database.clone()
            };
            let sql_name = if db_is_default {
                schema.name.clone()
            } else {
                format!("{}.{}", schema.database, schema.name)
            };
            let key = format!(
                "{}.{}",
                schema_name.to_ascii_lowercase(),
                schema.name.to_ascii_lowercase()
            );
            if (!role_filter.allows(&schema.name) && !role_filter.allows(&sql_name))
                || !seen.insert(key)
            {
                continue;
            }
            if schema
                .check_owner_access(resolved_role, is_admin, caller_tenant)
                .is_err()
            {
                continue;
            }
            let fields: Vec<Field> = schema
                .columns
                .into_iter()
                .map(|col| Field::new(col.name, custom_col_type_to_arrow_dt(&col.col_type), true))
                .collect();
            out.push(FlightTableEntry {
                schema_name,
                sql_name,
                name: schema.name,
                table_type: "TABLE",
                schema: Arc::new(Schema::new(fields)),
            });
        }
    }

    // Incremental ClickHouse AggregatingMergeTree Materialized Views
    if let Ok(mvs) = db.mv_catalog().list_mvs() {
        for mv in mvs {
            let key = format!("public.{}", mv.name.to_ascii_lowercase());
            if !role_filter.allows(&mv.name) || !seen.insert(key) {
                continue;
            }
            if mv
                .check_owner_access(resolved_role, is_admin, caller_tenant)
                .is_err()
            {
                continue;
            }
            let arrow_schema = flight_mv_def_arrow_schema(&mv);
            out.push(FlightTableEntry {
                schema_name: "public".into(),
                sql_name: mv.name.clone(),
                name: mv.name,
                table_type: "MATERIALIZED VIEW",
                schema: arrow_schema,
            });
        }
    }

    // SQL Views (`CREATE VIEW`) & Snapshot Materialized Views (`CREATE MATERIALIZED VIEW`)
    let is_priv = is_admin && !matches!(role_filter, FlightRoleTableFilter::None);
    if let Ok(legacy_mvs) = db.list_materialized_views() {
        for mv in legacy_mvs {
            let key = format!("public.{}", mv.name.to_ascii_lowercase());
            if !role_filter.allows(&mv.name) || !seen.insert(key) {
                continue;
            }
            let allowed_owner = is_priv
                || resolved_role.is_some_and(|r| {
                    mv.owner_role
                        .as_deref()
                        .is_some_and(|o| o.eq_ignore_ascii_case(r))
                })
                || (mv.owner_role.is_none() && role_filter.explicitly_allows(&mv.name));
            if !allowed_owner {
                continue;
            }
            let table_type = if mv.query_sql.starts_with(LIVE_VIEW_PREFIX) {
                "VIEW"
            } else {
                "MATERIALIZED VIEW"
            };
            let arrow_schema = if !mv.columns.is_empty() {
                build_query_arrow_batches(&mv.columns, &mv.rows, FLIGHT_BATCH_ROWS)
                    .map(|(s, _)| s)
                    .unwrap_or_else(|_| {
                        Arc::new(Schema::new(
                            mv.columns
                                .iter()
                                .map(|c| Field::new(c, DataType::Utf8, true))
                                .collect::<Vec<_>>(),
                        ))
                    })
            } else {
                Arc::new(Schema::new(vec![Field::new("value", DataType::Utf8, true)]))
            };
            out.push(FlightTableEntry {
                schema_name: "public".into(),
                sql_name: mv.name.clone(),
                name: mv.name,
                table_type,
                schema: arrow_schema,
            });
        }
    }

    // System virtual tables (`SYSTEM TABLE`) — never expose `system.query_log` to non-admin roles!
    for (tname, tschema) in flight_system_table_schemas() {
        let sql_name = format!("system.{tname}");
        if tname.eq_ignore_ascii_case("query_log") {
            if !is_priv {
                continue;
            }
        } else if !is_priv && !role_filter.allows(&sql_name) && !role_filter.allows(&tname) {
            continue;
        }
        let key = format!("system.{}", tname.to_ascii_lowercase());
        if !seen.insert(key) {
            continue;
        }
        out.push(FlightTableEntry {
            schema_name: "system".into(),
            name: tname,
            sql_name,
            table_type: "SYSTEM TABLE",
            schema: tschema,
        });
    }

    out
}

/// Return `(role_authorized, visible_databases)` strictly scoped to the caller's RBAC role:
/// - `FlightRoleTableFilter::None` (missing/revoked role): `(false, [])` (fail-closed!)
/// - Admin (`is_admin`): all databases
/// - Non-admin: ONLY `default`, `system`, and custom databases containing tables accessible to the role.
fn visible_flight_databases(
    db: &TrajectDb,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> (bool, Vec<String>) {
    let role_filter = FlightRoleTableFilter::resolve(db, resolved_role);
    if matches!(role_filter, FlightRoleTableFilter::None) {
        return (false, Vec::new());
    }
    let all_dbs = db.list_databases();
    if is_admin {
        return (true, all_dbs);
    }
    let mut allowed_dbs: std::collections::HashSet<String> =
        std::collections::HashSet::from(["default".to_string(), "system".to_string()]);
    for entry in flight_all_tables(db, resolved_role, is_admin, caller_tenant) {
        if let Some((prefix, _)) = entry.name.split_once('.') {
            allowed_dbs.insert(prefix.to_ascii_lowercase());
        }
        if let Some((prefix, _)) = entry.sql_name.split_once('.') {
            allowed_dbs.insert(prefix.to_ascii_lowercase());
        }
    }
    role_filter.collect_db_prefixes(&mut allowed_dbs);
    let visible = all_dbs
        .into_iter()
        .filter(|d| allowed_dbs.contains(&d.to_ascii_lowercase()))
        .collect();
    (true, visible)
}

fn build_catalogs_batch(
    db: &TrajectDb,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let schema = Arc::new(Schema::new(vec![Field::new(
        "catalog_name",
        DataType::Utf8,
        false,
    )]));
    let (role_ok, visible_dbs) =
        visible_flight_databases(db, resolved_role, is_admin, caller_tenant);
    if !role_ok {
        return Ok((schema, Vec::new()));
    }
    let mut b = StringBuilder::new();
    let mut seen = std::collections::HashSet::new();
    b.append_value("trajectdb");
    seen.insert("trajectdb".to_string());
    for db_name in visible_dbs {
        let low = db_name.to_ascii_lowercase();
        if seen.insert(low) {
            b.append_value(&db_name);
        }
    }
    let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(b.finish())])
        .map_err(|e| DbError::Storage(format!("Flight SQL catalogs batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn build_db_schemas_batch(
    db: &TrajectDb,
    catalog: Option<&str>,
    schema_filter: Option<&str>,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("catalog_name", DataType::Utf8, true),
        Field::new("db_schema_name", DataType::Utf8, false),
    ]));
    let (role_ok, dbs) = visible_flight_databases(db, resolved_role, is_admin, caller_tenant);
    if !role_ok {
        return Ok((schema, Vec::new()));
    }
    let mut cat_b = StringBuilder::new();
    let mut sch_b = StringBuilder::new();
    let mut rows: Vec<(String, String)> = vec![("trajectdb".to_string(), "public".to_string())];
    let mut seen_under_trajectdb = std::collections::HashSet::from(["public".to_string()]);
    for db_name in &dbs {
        let low = db_name.to_ascii_lowercase();
        if low != "trajectdb" && seen_under_trajectdb.insert(low) {
            rows.push(("trajectdb".to_string(), db_name.clone()));
        }
    }
    if let Some(c) = catalog
        && !c.is_empty()
        && !c.eq_ignore_ascii_case("trajectdb")
        && let Some(found) = dbs.iter().find(|d| d.eq_ignore_ascii_case(c))
    {
        rows.push((found.clone(), "public".to_string()));
    }
    let mut count = 0usize;
    for (cat, sch) in &rows {
        if let Some(c) = catalog
            && !c.is_empty()
            && !c.eq_ignore_ascii_case(cat)
        {
            continue;
        }
        if let Some(pat) = schema_filter
            && !pat.is_empty()
            && !sql_like_match(sch, pat)
        {
            continue;
        }
        cat_b.append_value(cat);
        sch_b.append_value(sch);
        count += 1;
    }
    if count == 0 {
        return Ok((schema, Vec::new()));
    }
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(cat_b.finish()), Arc::new(sch_b.finish())],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL db_schemas batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

struct GetTablesQuery<'a> {
    catalog: Option<&'a str>,
    schema_filter: Option<&'a str>,
    table_filter: Option<&'a str>,
    table_types: &'a [String],
    include_schema: bool,
    resolved_role: Option<&'a str>,
    is_admin: bool,
    caller_tenant: Option<&'a str>,
}

fn build_tables_batch(
    db: &TrajectDb,
    q: &GetTablesQuery<'_>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let mut fields = vec![
        Field::new("catalog_name", DataType::Utf8, true),
        Field::new("db_schema_name", DataType::Utf8, true),
        Field::new("table_name", DataType::Utf8, false),
        Field::new("table_type", DataType::Utf8, false),
    ];
    if q.include_schema {
        fields.push(Field::new("table_schema", DataType::Binary, false));
    }
    let schema = Arc::new(Schema::new(fields));

    let (role_ok, valid_dbs) =
        visible_flight_databases(db, q.resolved_role, q.is_admin, q.caller_tenant);
    if !role_ok {
        return Ok((schema, Vec::new()));
    }
    let effective_catalog = match q.catalog.filter(|c| !c.is_empty()) {
        Some(c) if c.eq_ignore_ascii_case("trajectdb") => "trajectdb",
        Some(c) if valid_dbs.iter().any(|d| d.eq_ignore_ascii_case(c)) => c,
        Some(_) => return Ok((schema, Vec::new())),
        None => "trajectdb",
    };

    let mut cat_b = StringBuilder::new();
    let mut sch_b = StringBuilder::new();
    let mut tbl_b = StringBuilder::new();
    let mut typ_b = StringBuilder::new();
    let mut tsch_b = BinaryBuilder::new();
    let mut count = 0usize;

    for entry in flight_all_tables(db, q.resolved_role, q.is_admin, q.caller_tenant) {
        if let Some(sf) = q.schema_filter
            && !sf.is_empty()
        {
            let matches_schema = sql_like_match(&entry.schema_name, sf)
                || (entry.schema_name == "public" && sql_like_match("default", sf));
            if !matches_schema {
                continue;
            }
        }
        if let Some(tf) = q.table_filter
            && !tf.is_empty()
            && !sql_like_match(&entry.name, tf)
            && !sql_like_match(&entry.sql_name, tf)
        {
            continue;
        }
        if !q.table_types.is_empty() {
            let type_ok = q.table_types.iter().any(|tt| {
                tt.eq_ignore_ascii_case(entry.table_type)
                    || (entry.table_type == "TABLE" && tt.eq_ignore_ascii_case("BASE TABLE"))
            });
            if !type_ok {
                continue;
            }
        }
        cat_b.append_value(effective_catalog);
        sch_b.append_value(&entry.schema_name);
        tbl_b.append_value(&entry.name);
        typ_b.append_value(entry.table_type);
        if q.include_schema {
            let ipc = encode_arrow_ipc_schema(&entry.schema)?;
            tsch_b.append_value(&ipc);
        }
        count += 1;
    }

    if count == 0 {
        return Ok((schema, Vec::new()));
    }
    let mut cols: Vec<ArrayRef> = vec![
        Arc::new(cat_b.finish()),
        Arc::new(sch_b.finish()),
        Arc::new(tbl_b.finish()),
        Arc::new(typ_b.finish()),
    ];
    if q.include_schema {
        cols.push(Arc::new(tsch_b.finish()));
    }
    let batch = RecordBatch::try_new(schema.clone(), cols)
        .map_err(|e| DbError::Storage(format!("Flight SQL tables batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn build_table_types_batch() -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let schema = Arc::new(Schema::new(vec![Field::new(
        "table_type",
        DataType::Utf8,
        false,
    )]));
    let mut b = StringBuilder::new();
    for tt in ["TABLE", "VIEW", "MATERIALIZED VIEW", "SYSTEM TABLE"] {
        b.append_value(tt);
    }
    let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(b.finish())])
        .map_err(|e| DbError::Storage(format!("Flight SQL table_types batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn build_xdbc_type_info_batch(
    filter_data_type: Option<i32>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let create_params_dt = DataType::List(Arc::new(Field::new("item", DataType::Utf8, false)));
    let schema = Arc::new(Schema::new(vec![
        Field::new("type_name", DataType::Utf8, false),
        Field::new("data_type", DataType::Int32, false),
        Field::new("column_size", DataType::Int32, true),
        Field::new("literal_prefix", DataType::Utf8, true),
        Field::new("literal_suffix", DataType::Utf8, true),
        Field::new("create_params", create_params_dt.clone(), true),
        Field::new("nullable", DataType::Int32, false),
        Field::new("case_sensitive", DataType::Boolean, false),
        Field::new("searchable", DataType::Int32, false),
        Field::new("unsigned_attribute", DataType::Boolean, true),
        Field::new("fixed_prec_scale", DataType::Boolean, false),
        Field::new("auto_increment", DataType::Boolean, true),
        Field::new("local_type_name", DataType::Utf8, true),
        Field::new("minimum_scale", DataType::Int32, true),
        Field::new("maximum_scale", DataType::Int32, true),
        Field::new("sql_data_type", DataType::Int32, false),
        Field::new("datetime_subcode", DataType::Int32, true),
        Field::new("num_prec_radix", DataType::Int32, true),
        Field::new("interval_precision", DataType::Int32, true),
    ]));

    #[allow(clippy::type_complexity)]
    let types: &[(&str, i32, Option<i32>, Option<&str>, Option<&str>, &[&str], bool, i32, Option<bool>, bool, Option<bool>, Option<i32>, Option<i32>, i32, Option<i32>, Option<i32>)] = &[
        ("VARCHAR", 12, Some(65535), Some("'"), Some("'"), &["length"], true, 3, None, false, None, None, None, 12, None, None),
        ("BOOLEAN", 16, Some(1), None, None, &[], false, 2, None, false, Some(false), None, None, 16, None, None),
        ("BIT", -7, Some(1), None, None, &[], false, 2, None, false, Some(false), None, None, -7, None, None),
        ("TINYINT", -6, Some(3), None, None, &[], false, 2, Some(false), false, Some(false), Some(0), Some(0), -6, None, Some(10)),
        ("SMALLINT", 5, Some(5), None, None, &[], false, 2, Some(false), false, Some(false), Some(0), Some(0), 5, None, Some(10)),
        ("INTEGER", 4, Some(10), None, None, &[], false, 2, Some(false), false, Some(false), Some(0), Some(0), 4, None, Some(10)),
        ("BIGINT", -5, Some(19), None, None, &[], false, 2, Some(false), false, Some(false), Some(0), Some(0), -5, None, Some(10)),
        ("REAL", 7, Some(7), None, None, &[], false, 2, Some(false), false, Some(false), None, None, 7, None, Some(2)),
        ("DOUBLE", 8, Some(15), None, None, &[], false, 2, Some(false), false, Some(false), None, None, 8, None, Some(2)),
        ("DECIMAL", 3, Some(38), None, None, &["precision", "scale"], false, 2, Some(false), true, Some(false), Some(0), Some(38), 3, None, Some(10)),
        ("BINARY", -2, Some(65535), Some("X'"), Some("'"), &["length"], false, 2, None, false, None, None, None, -2, None, None),
        ("VARBINARY", -3, Some(65535), Some("X'"), Some("'"), &["length"], false, 2, None, false, None, None, None, -3, None, None),
        ("DATE", 91, Some(10), Some("'"), Some("'"), &[], false, 2, None, false, None, None, None, 9, Some(1), None),
        ("TIMESTAMP", 93, Some(29), Some("'"), Some("'"), &[], false, 2, None, false, None, Some(0), Some(9), 9, Some(3), None),
    ];

    let mut type_name_b = StringBuilder::new();
    let mut data_type_b = Int32Builder::new();
    let mut col_size_b = Int32Builder::new();
    let mut lit_pre_b = StringBuilder::new();
    let mut lit_suf_b = StringBuilder::new();
    let mut create_params_b = ListBuilder::new(StringBuilder::new())
        .with_field(Field::new("item", DataType::Utf8, false));
    let mut nullable_b = Int32Builder::new();
    let mut case_sens_b = BooleanBuilder::new();
    let mut searchable_b = Int32Builder::new();
    let mut unsigned_b = BooleanBuilder::new();
    let mut fixed_ps_b = BooleanBuilder::new();
    let mut auto_inc_b = BooleanBuilder::new();
    let mut local_name_b = StringBuilder::new();
    let mut min_scale_b = Int32Builder::new();
    let mut max_scale_b = Int32Builder::new();
    let mut sql_dt_b = Int32Builder::new();
    let mut dt_sub_b = Int32Builder::new();
    let mut radix_b = Int32Builder::new();
    let mut intv_prec_b = Int32Builder::new();

    let mut count = 0usize;
    for &(
        tname,
        dt,
        csz,
        lpre,
        lsuf,
        cparams,
        csens,
        srch,
        unsig,
        fps,
        ainc,
        mins,
        maxs,
        sqldt,
        dtsub,
        radix,
    ) in types
    {
        if let Some(want) = filter_data_type
            && dt != want
        {
            continue;
        }
        type_name_b.append_value(tname);
        data_type_b.append_value(dt);
        col_size_b.append_option(csz);
        lit_pre_b.append_option(lpre);
        lit_suf_b.append_option(lsuf);
        if cparams.is_empty() {
            create_params_b.append(false);
        } else {
            for p in cparams {
                create_params_b.values().append_value(*p);
            }
            create_params_b.append(true);
        }
        nullable_b.append_value(1); // XDBC_NULLABLE = 1
        case_sens_b.append_value(csens);
        searchable_b.append_value(srch);
        unsigned_b.append_option(unsig);
        fixed_ps_b.append_value(fps);
        auto_inc_b.append_option(ainc);
        local_name_b.append_value(tname);
        min_scale_b.append_option(mins);
        max_scale_b.append_option(maxs);
        sql_dt_b.append_value(sqldt);
        dt_sub_b.append_option(dtsub);
        radix_b.append_option(radix);
        intv_prec_b.append_null();
        count += 1;
    }

    if count == 0 {
        return Ok((schema, Vec::new()));
    }
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(type_name_b.finish()),
            Arc::new(data_type_b.finish()),
            Arc::new(col_size_b.finish()),
            Arc::new(lit_pre_b.finish()),
            Arc::new(lit_suf_b.finish()),
            Arc::new(create_params_b.finish()),
            Arc::new(nullable_b.finish()),
            Arc::new(case_sens_b.finish()),
            Arc::new(searchable_b.finish()),
            Arc::new(unsigned_b.finish()),
            Arc::new(fixed_ps_b.finish()),
            Arc::new(auto_inc_b.finish()),
            Arc::new(local_name_b.finish()),
            Arc::new(min_scale_b.finish()),
            Arc::new(max_scale_b.finish()),
            Arc::new(sql_dt_b.finish()),
            Arc::new(dt_sub_b.finish()),
            Arc::new(radix_b.finish()),
            Arc::new(intv_prec_b.finish()),
        ],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL XdbcTypeInfo batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn build_primary_keys_batch(
    db: &TrajectDb,
    catalog: Option<&str>,
    db_schema: Option<&str>,
    table: &str,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    // Official Apache Arrow Flight SQL `CommandGetPrimaryKeys` schema:
    // <catalog_name: utf8, db_schema_name: utf8, table_name: utf8 not null,
    //  column_name: utf8 not null, key_name: utf8, key_sequence: int32 not null>
    let schema = Arc::new(Schema::new(vec![
        Field::new("catalog_name", DataType::Utf8, true),
        Field::new("db_schema_name", DataType::Utf8, true),
        Field::new("table_name", DataType::Utf8, false),
        Field::new("column_name", DataType::Utf8, false),
        Field::new("key_name", DataType::Utf8, true),
        Field::new("key_sequence", DataType::Int32, false),
    ]));

    let (role_ok, valid_dbs) =
        visible_flight_databases(db, resolved_role, is_admin, caller_tenant);
    if !role_ok {
        return Ok((schema, Vec::new()));
    }
    let effective_cat = match catalog.filter(|c| !c.is_empty()) {
        Some(c) if c.eq_ignore_ascii_case("trajectdb") => "trajectdb",
        Some(c) if valid_dbs.iter().any(|d| d.eq_ignore_ascii_case(c)) => c,
        Some(_) => return Ok((schema, Vec::new())),
        None => "trajectdb",
    };
    if let Some(ds) = db_schema
        && !ds.is_empty()
        && !ds.eq_ignore_ascii_case("public")
        && !ds.eq_ignore_ascii_case("default")
    {
        return Ok((schema, Vec::new()));
    }

    let role_filter = FlightRoleTableFilter::resolve(db, resolved_role);
    let target = table.trim();
    if target.is_empty() || !role_filter.allows(target) {
        return Ok((schema, Vec::new()));
    }

    let mut pk_cols: Vec<String> = match target.to_ascii_lowercase().as_str() {
        "spans" => vec!["trace_id".into(), "span_id".into()],
        "traces" => vec!["trace_id".into()],
        "users" => vec!["user_id".into()],
        "conversations" => vec!["conversation_id".into()],
        "scores" => vec!["score_id".into()],
        "sensor_frames" => vec!["frame_id".into()],
        "memories" => vec!["memory_id".into()],
        "experiments" => vec!["experiment_id".into()],
        "voice_sessions" => vec!["session_id".into()],
        "voice_turns" => vec!["turn_id".into()],
        "media_tracks" => vec!["track_id".into()],
        "datasets" => vec!["name".into(), "version".into()],
        _ => Vec::new(),
    };
    if pk_cols.is_empty()
        && let Ok(custom_tables) = db.custom_tables().list_tables()
        && let Some(ct) = custom_tables
            .into_iter()
            .find(|t| t.name.eq_ignore_ascii_case(target))
        && ct
            .check_owner_access(resolved_role, is_admin, caller_tenant)
            .is_ok()
    {
        pk_cols = ct.order_by;
    }

    if pk_cols.is_empty() {
        return Ok((schema, Vec::new()));
    }

    let mut cat_b = StringBuilder::new();
    let mut sch_b = StringBuilder::new();
    let mut tbl_b = StringBuilder::new();
    let mut col_b = StringBuilder::new();
    let mut kname_b = StringBuilder::new();
    let mut kseq_b = Int32Builder::new();
    let pk_name = format!("pk_{}", target.to_ascii_lowercase());
    for (idx, col) in pk_cols.iter().enumerate() {
        cat_b.append_value(effective_cat);
        sch_b.append_value("public");
        tbl_b.append_value(target);
        col_b.append_value(col);
        kname_b.append_value(&pk_name);
        kseq_b.append_value((idx + 1) as i32);
    }

    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(cat_b.finish()),
            Arc::new(sch_b.finish()),
            Arc::new(tbl_b.finish()),
            Arc::new(col_b.finish()),
            Arc::new(kname_b.finish()),
            Arc::new(kseq_b.finish()),
        ],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL PrimaryKeys batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn build_foreign_keys_empty_batch() -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    // Official Apache Arrow Flight SQL schema shared by CommandGetExportedKeys,
    // CommandGetImportedKeys, and CommandGetCrossReference.
    let schema = Arc::new(Schema::new(vec![
        Field::new("pk_catalog_name", DataType::Utf8, true),
        Field::new("pk_db_schema_name", DataType::Utf8, true),
        Field::new("pk_table_name", DataType::Utf8, false),
        Field::new("pk_column_name", DataType::Utf8, false),
        Field::new("fk_catalog_name", DataType::Utf8, true),
        Field::new("fk_db_schema_name", DataType::Utf8, true),
        Field::new("fk_table_name", DataType::Utf8, false),
        Field::new("fk_column_name", DataType::Utf8, false),
        Field::new("key_sequence", DataType::Int32, false),
        Field::new("fk_key_name", DataType::Utf8, true),
        Field::new("pk_key_name", DataType::Utf8, true),
        Field::new("update_rule", DataType::UInt8, false),
        Field::new("delete_rule", DataType::UInt8, false),
    ]));
    Ok((schema, Vec::new()))
}

enum SqlInfoVal {
    Str(&'static str),
    Bool(bool),
    #[allow(dead_code)]
    BigInt(i64),
    Int32(i32),
    StrList(&'static [&'static str]),
}

fn build_sql_info_batch(
    db: &TrajectDb,
    requested_ids: &[u32],
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let read_only = db.is_read_only() || db.is_multi_raft_replica_guard();
    let str_list_dt = DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)));
    let map_val_dt = DataType::List(Arc::new(Field::new("item", DataType::Int32, true)));
    let map_entries = Field::new(
        "entries",
        DataType::Struct(Fields::from(vec![
            Field::new("key", DataType::Int32, false),
            Field::new("value", map_val_dt, true),
        ])),
        false,
    );
    let map_dt = DataType::Map(Arc::new(map_entries), false);

    let union_fields = UnionFields::try_new(
        vec![0i8, 1, 2, 3, 4, 5],
        vec![
            Field::new("string_value", DataType::Utf8, false),
            Field::new("bool_value", DataType::Boolean, false),
            Field::new("bigint_value", DataType::Int64, false),
            Field::new("int32_bitmask", DataType::Int32, false),
            Field::new("string_list", str_list_dt.clone(), false),
            Field::new("int32_to_int32_list_map", map_dt.clone(), false),
        ],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL SqlInfo UnionFields error: {e}")))?;

    let schema = Arc::new(Schema::new(vec![
        Field::new("info_name", DataType::UInt32, false),
        Field::new(
            "value",
            DataType::Union(union_fields.clone(), UnionMode::Dense),
            false,
        ),
    ]));

    // Verified 1:1 against official Apache Arrow `format/FlightSql.proto` `enum SqlInfo`:
    let catalog_entries: Vec<(u32, SqlInfoVal)> = vec![
        (0, SqlInfoVal::Str("TrajectDB")),                     // FLIGHT_SQL_SERVER_NAME
        (1, SqlInfoVal::Str(env!("CARGO_PKG_VERSION"))),       // FLIGHT_SQL_SERVER_VERSION
        (2, SqlInfoVal::Str("60.2.0")),                        // FLIGHT_SQL_SERVER_ARROW_VERSION
        (3, SqlInfoVal::Bool(read_only)),                      // FLIGHT_SQL_SERVER_READ_ONLY
        (4, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_SQL
        (5, SqlInfoVal::Bool(false)),                          // FLIGHT_SQL_SERVER_SUBSTRAIT
        (8, SqlInfoVal::Int32(if read_only { 0 } else { 1 })), // FLIGHT_SQL_SERVER_TRANSACTION
        (9, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_CANCEL
        (10, SqlInfoVal::Bool(!read_only)),                    // FLIGHT_SQL_SERVER_BULK_INGESTION
        (11, SqlInfoVal::Bool(!read_only)),                    // FLIGHT_SQL_SERVER_INGEST_TRANSACTIONS_SUPPORTED
        (500, SqlInfoVal::Bool(!read_only)),                   // SQL_DDL_CATALOG
        (501, SqlInfoVal::Bool(false)),                        // SQL_DDL_SCHEMA
        (502, SqlInfoVal::Bool(!read_only)),                   // SQL_DDL_TABLE
        (503, SqlInfoVal::Int32(1)),                           // SQL_IDENTIFIER_CASE (1 = CASE_INSENSITIVE)
        (504, SqlInfoVal::Str("\"")),                          // SQL_IDENTIFIER_QUOTE_CHAR
        (505, SqlInfoVal::Int32(3)),                           // SQL_QUOTED_IDENTIFIER_CASE (3 = LOWERCASE/exact)
        (506, SqlInfoVal::Bool(true)),                         // SQL_ALL_TABLES_ARE_SELECTABLE
        (507, SqlInfoVal::Int32(3)),                           // SQL_NULL_ORDERING (3 = SQL_NULLS_SORTED_AT_END)
        (
            508, // SQL_KEYWORDS
            SqlInfoVal::StrList(&[
                "SELECT", "FROM", "WHERE", "GROUP", "BY", "HAVING", "ORDER", "LIMIT", "OFFSET",
                "JOIN", "WITH", "UNION", "EXPLAIN", "DESCRIBE", "SHOW", "DISTINCT", "AS", "AND",
                "OR", "NOT", "IN", "ILIKE", "LIKE", "BETWEEN", "CASE", "WHEN", "THEN", "ELSE",
                "END", "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE", "CREATE", "TABLE",
                "DATABASE", "VIEW", "MATERIALIZED", "DROP", "ALTER", "BEGIN", "COMMIT", "ROLLBACK",
            ]),
        ),
        (
            509, // SQL_NUMERIC_FUNCTIONS
            SqlInfoVal::StrList(&[
                "ABS", "ROUND", "FLOOR", "CEIL", "SQRT", "P50", "P95", "P99", "QUANTILE", "AVG",
                "SUM", "MIN", "MAX", "STDDEV",
            ]),
        ),
        (
            510, // SQL_STRING_FUNCTIONS
            SqlInfoVal::StrList(&[
                "LOWER", "UPPER", "LENGTH", "SUBSTRING", "CONCAT", "TRIM", "REPLACE", "COALESCE",
            ]),
        ),
        (
            511, // SQL_SYSTEM_FUNCTIONS
            SqlInfoVal::StrList(&["CURRENT_DATABASE", "VERSION"]),
        ),
        (
            512, // SQL_DATETIME_FUNCTIONS
            SqlInfoVal::StrList(&["NOW", "TO_TIMESTAMP", "DATE_TRUNC", "EXTRACT"]),
        ),
        (513, SqlInfoVal::Str("\\")),                          // SQL_SEARCH_STRING_ESCAPE
        (515, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_COLUMN_ALIASING
        (516, SqlInfoVal::Bool(true)),                         // SQL_NULL_PLUS_NULL_IS_NULL
        (518, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_TABLE_CORRELATION_NAMES
        (520, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_EXPRESSIONS_IN_ORDER_BY
        (521, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_ORDER_BY_UNRELATED
        (522, SqlInfoVal::Int32(3)),                           // SQL_SUPPORTED_GROUP_BY (UNRELATED | BEYOND_SELECT)
        (523, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_LIKE_ESCAPE_CLAUSE
        (524, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_NON_NULLABLE_COLUMNS
        (525, SqlInfoVal::Int32(3)),                           // SQL_SUPPORTED_GRAMMAR (MINIMUM | CORE)
        (526, SqlInfoVal::Int32(1)),                           // SQL_ANSI92_SUPPORTED_LEVEL (ENTRY)
        (537, SqlInfoVal::Bool(false)),                        // SQL_STORED_PROCEDURES_SUPPORTED
        (538, SqlInfoVal::Int32(15)),                          // SQL_SUPPORTED_SUBQUERIES
        (562, SqlInfoVal::Int32(2)),                           // SQL_DEFAULT_TRANSACTION_ISOLATION (READ_COMMITTED)
        (563, SqlInfoVal::Bool(!read_only)),                   // SQL_TRANSACTIONS_SUPPORTED
        (564, SqlInfoVal::Int32(1 << 2)),                      // SQL_SUPPORTED_TRANSACTIONS_ISOLATION_LEVELS
    ];

    let mut info_names = UInt32Builder::new();
    let mut type_ids: Vec<i8> = Vec::new();
    let mut offsets: Vec<i32> = Vec::new();

    let mut str_b = StringBuilder::new();
    let mut bool_b = BooleanBuilder::new();
    let mut i64_b = Int64Builder::new();
    let mut i32_b = Int32Builder::new();
    let mut list_b = ListBuilder::new(StringBuilder::new());
    let mut str_n = 0i32;
    let mut bool_n = 0i32;
    let mut i64_n = 0i32;
    let mut i32_n = 0i32;
    let mut list_n = 0i32;

    for (id, val) in catalog_entries {
        if !requested_ids.is_empty() && !requested_ids.contains(&id) {
            continue;
        }
        info_names.append_value(id);
        match val {
            SqlInfoVal::Str(s) => {
                type_ids.push(0);
                offsets.push(str_n);
                str_b.append_value(s);
                str_n += 1;
            }
            SqlInfoVal::Bool(v) => {
                type_ids.push(1);
                offsets.push(bool_n);
                bool_b.append_value(v);
                bool_n += 1;
            }
            SqlInfoVal::BigInt(v) => {
                type_ids.push(2);
                offsets.push(i64_n);
                i64_b.append_value(v);
                i64_n += 1;
            }
            SqlInfoVal::Int32(v) => {
                type_ids.push(3);
                offsets.push(i32_n);
                i32_b.append_value(v);
                i32_n += 1;
            }
            SqlInfoVal::StrList(items) => {
                type_ids.push(4);
                offsets.push(list_n);
                for it in items {
                    list_b.values().append_value(*it);
                }
                list_b.append(true);
                list_n += 1;
            }
        }
    }

    if type_ids.is_empty() {
        return Ok((schema, Vec::new()));
    }

    let children: Vec<ArrayRef> = vec![
        Arc::new(str_b.finish()),
        Arc::new(bool_b.finish()),
        Arc::new(i64_b.finish()),
        Arc::new(i32_b.finish()),
        Arc::new(list_b.finish()),
        arrow_array::new_empty_array(&map_dt),
    ];
    let union_arr = UnionArray::try_new(
        union_fields,
        type_ids.into(),
        Some(offsets.into()),
        children,
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL SqlInfo UnionArray build error: {e}")))?;

    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(info_names.finish()), Arc::new(union_arr)],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL SqlInfo RecordBatch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn execute_rl_rollout_forest_flight(
    db: &TrajectDb,
    query: &crate::rl::forest_io::RolloutForestQuery,
    resolved_role: Option<&str>,
    is_admin: bool,
) -> Result<(Arc<Schema>, Vec<RecordBatch>, i64)> {
    // 1. Resolve RBAC (`spans` SELECT grant) + RLS span policies + snapshot LSM/Merkle handle
    //    under a brief read lock, then release BEFORE scanning spans or building the forest!
    let (span_rls_policies, scores, rl_signals, mut merkle_handle) = {
        let inner = db
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut span_pols: Vec<crate::security::RlsPolicy> = Vec::new();
        if let Some(rn) = resolved_role {
            let Some(rdef) = inner.eval_lsm.get_role(rn)? else {
                return Err(DbError::PermissionDenied(format!("unknown role '{rn}'")));
            };
            if !rdef.is_superuser {
                let role_pols = inner.policies_for_role_effective(rn)?;
                let role_has_any_policy = !role_pols.is_empty();
                let unscoped_admin = is_admin && rdef.can_admin && !role_has_any_policy;
                if !unscoped_admin {
                    if !rdef.allows_table("spans") {
                        return Err(DbError::PermissionDenied(format!(
                            "role '{}' lacks SELECT privilege on table 'spans'",
                            rdef.role_name
                        )));
                    }
                    for p in role_pols {
                        if p.table_name == "spans" || p.table_name == "*" {
                            span_pols.push(p);
                        }
                    }
                    if role_has_any_policy && span_pols.is_empty() {
                        return Err(DbError::PermissionDenied(format!(
                            "role '{}' is policy-bound without a span row-level security scope",
                            rdef.role_name
                        )));
                    }
                }
            }
        }
        let scores = inner.eval_lsm.all_scores()?;
        let rl_signals = inner.eval_lsm.all_rl_signals()?;
        let merkle_handle = inner.merkle.read_handle();
        (span_pols, scores, rl_signals, merkle_handle)
    };

    // 2. Strictly enforce tenant RLS before building the MerkleRolloutForest so a tenant-scoped
    //    role can NEVER observe another tenant's traces, hashes, rewards, or KV-cache telemetry!
    let scan_filter = crate::engine::SpanScanFilter {
        rls_policies: if span_rls_policies.is_empty() {
            None
        } else {
            Some(span_rls_policies.as_slice())
        },
        ..Default::default()
    };
    let mut spans = db.scan_spans_bounded(&scan_filter)?;
    if db.is_stateless_s3() {
        merkle_handle.index_inline_prompts(&mut spans, query.hydrate_top_k > 0);
    }

    // 3. Build MerkleRolloutForest with ZERO payload chunk reads (unless hydrate_top_k > 0)
    //    and stream scored rows as zero-copy Apache Arrow RecordBatches!
    let (_forest, rows) = crate::rl::forest_io::compute_rollout_forest_from_spans_with_handle(
        &spans,
        &scores,
        &rl_signals,
        &merkle_handle,
        query,
    )?;
    if rows.len() > MAX_FLIGHT_RESULT_ROWS {
        return Err(DbError::ResourceExhausted(format!(
            "Arrow Flight rl_rollout_forest returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
            rows.len()
        )));
    }

    let schema = crate::rl::forest_io::rollout_forest_arrow_schema();
    let total = rows.len() as i64;
    if rows.is_empty() {
        return Ok((schema, Vec::new(), 0));
    }

    let mut batches = Vec::with_capacity(rows.len().div_ceil(FLIGHT_BATCH_ROWS));
    for chunk in rows.chunks(FLIGHT_BATCH_ROWS) {
        batches.push(crate::rl::forest_io::rollout_forest_record_batch(chunk)?);
    }
    Ok((schema, batches, total))
}

struct FlightExecCtx<'a> {
    db: &'a TrajectDb,
    state: &'a FlightSqlSessionState,
    principal: &'a crate::engine::AuthenticatedPrincipal,
    resolved_role: Option<&'a str>,
    is_admin: bool,
    caller_tenant: Option<&'a str>,
    owner_role: &'a str,
    owner_tenant: &'a str,
    ticket_nonce: Option<[u8; 16]>,
}

fn grpo_rlvr_arrow_schema(meta: HashMap<String, String>) -> Arc<Schema> {
    Arc::new(Schema::new_with_metadata(
        vec![
            Field::new("rollout_id", DataType::UInt64, false),
            Field::new("rollout_group_id", DataType::UInt64, false),
            Field::new("policy_version", DataType::UInt64, false),
            Field::new("token_ids", DataType::Binary, false),
            Field::new("attention_mask", DataType::Binary, false),
            Field::new("reward", DataType::Float32, false),
            Field::new("advantage", DataType::Float32, false),
        ],
        meta,
    ))
}

fn extract_grpc_tenant_scopes_from_list(
    scopes: &[String],
    oidc_col: Option<&str>,
) -> Vec<String> {
    let mut allowed_tenants: Vec<String> = Vec::new();
    for raw in scopes {
        if raw == "*" || raw.starts_with("scope:") || raw.starts_with("role:") {
            continue;
        }
        if let Some(body) = raw.strip_prefix("rls:") {
            for pred in body.split('&') {
                if let Some((col, val)) = pred.split_once('=') {
                    let c = col.trim().to_ascii_lowercase();
                    let v = val.trim();
                    if v.is_empty() {
                        continue;
                    }
                    let is_tenant_col = matches!(
                        c.as_str(),
                        "tenant_id"
                            | "project_id"
                            | "org_id"
                            | "workspace_id"
                            | "customer_id"
                            | "user_id"
                    ) || oidc_col.is_some_and(|oc| oc == c.as_str());
                    if is_tenant_col && !allowed_tenants.iter().any(|e| e == v) {
                        allowed_tenants.push(v.to_string());
                    }
                }
            }
        } else if !raw.contains(':') {
            let v = raw.trim();
            if !v.is_empty() && !allowed_tenants.iter().any(|e| e == v) {
                allowed_tenants.push(v.to_string());
            }
        }
    }
    allowed_tenants
}

fn resolve_grpc_tenant_required(
    db: &TrajectDb,
    principal: &crate::engine::AuthenticatedPrincipal,
    requested_tenant: Option<&str>,
) -> Result<String> {
    let req_clean: Option<String> = match requested_tenant {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() || t.len() > 256 {
                return Err(DbError::InvalidArgument(
                    "tenant_id must be a non-empty string <= 256 bytes".into(),
                ));
            }
            Some(t.to_string())
        }
        None => None,
    };

    if principal.is_superuser {
        return Ok(req_clean
            .unwrap_or_else(|| crate::storage::branching::DEFAULT_TENANT_ID.to_string()));
    }
    if req_clean.as_deref() == Some(crate::query::streaming_alerts::GLOBAL_TENANT_SCOPE) {
        return Err(DbError::PermissionDenied(
            "wildcard tenant '*' requires SUPERUSER privileges".into(),
        ));
    }

    let resolved = crate::query::executor::resolve_merkle_tenant_scope(
        db,
        req_clean.as_deref(),
        principal.resolved_role.as_deref(),
    )?;

    let oidc_col = db
        .oidc_verifier()
        .config_snapshot()
        .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if !principal.tenant_scopes.iter().any(|s| s == "*") {
        let eff_scopes = db.effective_media_scopes(principal);
        let allowed_tenants = extract_grpc_tenant_scopes_from_list(&eff_scopes, oidc_col.as_deref());
        if !allowed_tenants.is_empty() {
            if let Some(ref rt) = resolved {
                if !allowed_tenants.iter().any(|allowed| allowed == rt) {
                    return Err(DbError::PermissionDenied(format!(
                        "forbidden: tenant '{rt}' is outside caller RLS scope"
                    )));
                }
                return Ok(rt.clone());
            }
            return Ok(allowed_tenants[0].clone());
        }
        let unscoped_admin = db.principal_is_unscoped_admin(principal)?;
        if !unscoped_admin && !principal.unscoped_single_tenant {
            return Err(DbError::PermissionDenied(
                "forbidden: caller lacks an authorized tenant RLS scope in a multi-tenant deployment"
                    .into(),
            ));
        }
    }

    Ok(resolved.unwrap_or_else(|| crate::storage::branching::DEFAULT_TENANT_ID.to_string()))
}

fn check_grpc_rlvr_read_rbac(ctx: &FlightExecCtx<'_>) -> Result<()> {
    if let Some(rn) = ctx.resolved_role
        && !ctx.db.principal_is_unscoped_admin(ctx.principal)?
    {
        let inner = ctx
            .db
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        match inner.eval_lsm.get_role(rn)? {
            Some(rdef) if rdef.allows_any_table(&["spans", "rl_signals"]) => {}
            Some(rdef) => {
                return Err(DbError::PermissionDenied(format!(
                    "role '{}' lacks SELECT privilege on RLVR stream tables",
                    rdef.role_name
                )));
            }
            None => {
                return Err(DbError::PermissionDenied(format!("unknown role '{rn}'")));
            }
        }
    }
    Ok(())
}

struct FlightExecResult {
    schema: Arc<Schema>,
    batches: Vec<RecordBatch>,
    total_records: i64,
    resolved_sql: Option<String>,
    resolved_tx_session: Option<String>,
    is_flight_sql: bool,
}

fn execute_flight_sql(
    ctx: &FlightExecCtx<'_>,
    sql: String,
    is_flight_sql: bool,
    tx_session: Option<String>,
) -> Result<FlightExecResult> {
    let res = super::with_query_permit(&sql, || {
        ctx.db
            .query_flight_read(&sql, ctx.resolved_role, tx_session.as_deref())
    })?;
    if res.rows.len() > MAX_FLIGHT_RESULT_ROWS {
        return Err(DbError::ResourceExhausted(format!(
            "Arrow Flight query returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
            res.rows.len()
        )));
    }
    let type_hints = res.declared_arrow_type_hints_with_db(ctx.db, Some(&sql));
    let (schema, batches) = build_query_arrow_batches_with_hints(
        &res.columns,
        &type_hints,
        &res.rows,
        FLIGHT_BATCH_ROWS,
    )?;
    Ok(FlightExecResult {
        schema,
        batches,
        total_records: res.rows.len() as i64,
        resolved_sql: Some(sql),
        resolved_tx_session: tx_session,
        is_flight_sql,
    })
}

fn execute_flight_command(
    ctx: &FlightExecCtx<'_>,
    cmd: &FlightCommand,
) -> Result<FlightExecResult> {
    match cmd {
        FlightCommand::StatementQuery {
            sql,
            is_flight_sql,
            transaction_id,
        } => {
            validate_flight_readonly_sql(sql)?;
            let tx_session = match transaction_id {
                Some(raw_tx) if !raw_tx.is_empty() => Some(ctx.state.resolve_tx_session(
                    ctx.db,
                    raw_tx,
                    ctx.owner_role,
                    ctx.owner_tenant,
                )?),
                _ => None,
            };
            execute_flight_sql(ctx, sql.clone(), *is_flight_sql, tx_session)
        }
        FlightCommand::PreparedStatementQuery { handle } => {
            let stmt_id = verify_flight_handle(
                &ctx.state.ticket_secret,
                HANDLE_KIND_PREPARED,
                handle,
                ctx.owner_role,
                ctx.owner_tenant,
            )?;
            let (sql_template, param_count, bound_rows, tx_session) = {
                let mut guard = ctx
                    .state
                    .prepared
                    .lock()
                    .map_err(|_| DbError::LockPoisoned("prepared statement map poisoned".into()))?;
                let now = Instant::now();
                FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                let entry = guard.get_mut(&stmt_id).ok_or_else(|| {
                    DbError::InvalidArgument(
                        "prepared statement handle not found, closed, or expired".into(),
                    )
                })?;
                if entry.owner_role != ctx.owner_role || entry.owner_tenant != ctx.owner_tenant {
                    return Err(DbError::PermissionDenied(
                        "permission denied: prepared statement owner mismatch".into(),
                    ));
                }
                if !entry.is_read_only {
                    return Err(DbError::InvalidArgument(
                        "prepared statement is an update/DDL statement; execute via DoPut".into(),
                    ));
                }
                entry.last_used_at = now;
                (
                    entry.sql_template.clone(),
                    entry.param_count,
                    entry.bound_param_rows.clone(),
                    entry.tx_session.clone(),
                )
            };
            let bound_sql = if param_count > 0 {
                let params = bound_rows.first().ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "prepared query requires {param_count} bound parameter(s); submit via DoPut before GetFlightInfo"
                    ))
                })?;
                bind_arrow_params_to_sql(&sql_template, params)?
            } else {
                sql_template
            };
            validate_flight_readonly_sql(&bound_sql)?;
            execute_flight_sql(ctx, bound_sql, true, tx_session)
        }
        FlightCommand::PartitionedQuery {
            snapshot_id,
            partition_idx,
            total_partitions,
            sql,
            is_flight_sql,
            tx_session,
        } => {
            // Signed transaction tickets also use this payload format.
            // ID zero names a single, unsliced execution in the transaction session.
            if *snapshot_id == 0 && *total_partitions == 1 && tx_session.is_some() {
                validate_flight_readonly_sql(sql)?;
                return execute_flight_sql(ctx, sql.clone(), *is_flight_sql, tx_session.clone());
            }
            let Some((schema, batches)) = ctx.state.get_partition_batches(
                *snapshot_id,
                *partition_idx,
                ctx.owner_role,
                ctx.owner_tenant,
                ctx.db.data_generation(),
                compute_live_rbac_hash(ctx.db, ctx.principal),
                ctx.ticket_nonce,
            )? else {
                // Offsets only have meaning within the original execution, even if
                // a repeat of the SQL would produce the same number of rows.
                return Err(DbError::QueryExec(
                    "aborted: Arrow Flight partition snapshot unavailable; re-issue GetFlightInfo"
                        .into(),
                ));
            };
            let total_records = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: *is_flight_sql,
            })
        }
        FlightCommand::GetCatalogs => {
            let (schema, batches) = build_catalogs_batch(
                ctx.db,
                ctx.resolved_role,
                ctx.is_admin,
                ctx.caller_tenant,
            )?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetDbSchemas {
            catalog,
            schema_filter,
            ..
        } => {
            let (schema, batches) = build_db_schemas_batch(
                ctx.db,
                catalog.as_deref(),
                schema_filter.as_deref(),
                ctx.resolved_role,
                ctx.is_admin,
                ctx.caller_tenant,
            )?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetTables {
            catalog,
            schema_filter,
            table_filter,
            table_types,
            include_schema,
            ..
        } => {
            let (schema, batches) = build_tables_batch(
                ctx.db,
                &GetTablesQuery {
                    catalog: catalog.as_deref(),
                    schema_filter: schema_filter.as_deref(),
                    table_filter: table_filter.as_deref(),
                    table_types,
                    include_schema: *include_schema,
                    resolved_role: ctx.resolved_role,
                    is_admin: ctx.is_admin,
                    caller_tenant: ctx.caller_tenant,
                },
            )?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetSqlInfo { requested_ids, .. } => {
            let (schema, batches) = build_sql_info_batch(ctx.db, requested_ids)?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetTableTypes => {
            let (schema, batches) = build_table_types_batch()?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetXdbcTypeInfo { data_type, .. } => {
            let (schema, batches) = build_xdbc_type_info_batch(*data_type)?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetPrimaryKeys {
            catalog,
            db_schema,
            table,
            ..
        } => {
            let (schema, batches) = build_primary_keys_batch(
                ctx.db,
                catalog.as_deref(),
                db_schema.as_deref(),
                table,
                ctx.resolved_role,
                ctx.is_admin,
                ctx.caller_tenant,
            )?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetExportedKeys { .. }
        | FlightCommand::GetImportedKeys { .. }
        | FlightCommand::GetCrossReference { .. } => {
            let (schema, batches) = build_foreign_keys_empty_batch()?;
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::RlRolloutForest { query, .. } => {
            let (schema, batches, total) = execute_rl_rollout_forest_flight(
                ctx.db,
                query,
                ctx.resolved_role,
                ctx.is_admin,
            )?;
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: false,
            })
        }
        FlightCommand::RlvrStream {
            prompt_group,
            method,
            partition_idx,
            total_partitions,
            limit,
            grpo,
            ..
        } => {
            if let Some(g) = grpo {
                check_grpc_rlvr_read_rbac(ctx)?;
                let eff_tenant =
                    resolve_grpc_tenant_required(ctx.db, ctx.principal, g.tenant_id.as_deref())?;
                let (grpo_batches, next_cursor) = ctx.db.stream_grpo_batches(
                    &eff_tenant,
                    g.rank,
                    g.world_size,
                    g.batch_size,
                    g.epoch,
                    g.seed,
                    g.min_group_size,
                    g.min_policy_version,
                    g.skip_zero_variance,
                    g.cursor_token.as_deref(),
                )?;
                let mut arrow_batches = Vec::with_capacity(grpo_batches.len());
                let mut total_rows: usize = 0;
                for b in &grpo_batches {
                    let rb = crate::storage::dlpack_feeder::pack_grpo_batch_to_arrow(b)?;
                    total_rows = total_rows.saturating_add(rb.num_rows());
                    if total_rows > MAX_FLIGHT_RESULT_ROWS {
                        return Err(DbError::ResourceExhausted(format!(
                            "Arrow Flight GRPO stream returned {total_rows} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}"
                        )));
                    }
                    arrow_batches.push(rb);
                }
                let schema = if arrow_batches.len() == 1 {
                    arrow_batches[0].schema()
                } else {
                    let mut meta = HashMap::new();
                    meta.insert("tdb_batch_kind".into(), "grpo_rlvr".into());
                    meta.insert("tenant_id".into(), eff_tenant);
                    meta.insert("rank".into(), g.rank.to_string());
                    meta.insert("world_size".into(), g.world_size.to_string());
                    meta.insert("epoch".into(), g.epoch.to_string());
                    meta.insert("batch_count".into(), arrow_batches.len().to_string());
                    if let Some(cur) = next_cursor {
                        meta.insert("cursor_token".into(), cur);
                    }
                    if let Some(last) = grpo_batches.last() {
                        meta.insert("batch_seq".into(), last.batch_seq.to_string());
                        meta.insert("seq_len".into(), last.packed.seq_len.to_string());
                        let total_groups: usize =
                            grpo_batches.iter().map(|x| x.group_count).sum();
                        meta.insert("group_count".into(), total_groups.to_string());
                    }
                    grpo_rlvr_arrow_schema(meta)
                };
                return Ok(FlightExecResult {
                    schema,
                    batches: arrow_batches,
                    total_records: total_rows as i64,
                    resolved_sql: None,
                    resolved_tx_session: None,
                    is_flight_sql: false,
                });
            }
            let parsed_method = match method.as_deref() {
                Some(m) if !m.trim().is_empty() => {
                    crate::rl::forest_io::RolloutForestMethod::from_str_opt(m).ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "unsupported rollout forest advantage method '{m}' (expected grpo|bellman|gae|rloo)"
                        ))
                    })?
                }
                _ => crate::rl::forest_io::RolloutForestMethod::Grpo,
            };
            let query = crate::rl::forest_io::RolloutForestQuery {
                prompt_group: prompt_group
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                method: parsed_method,
                limit: *limit,
                ..crate::rl::forest_io::RolloutForestQuery::default()
            };
            let (schema, all_batches, total) = execute_rl_rollout_forest_flight(
                ctx.db,
                &query,
                ctx.resolved_role,
                ctx.is_admin,
            )?;
            let batches = if *total_partitions > 1 {
                let n = (*total_partitions).max(1);
                let tot = total.max(0) as usize;
                let start = (tot * *partition_idx) / n;
                let end = (tot * (*partition_idx + 1)) / n;
                slice_batches_range(&all_batches, start, end)
            } else {
                all_batches
            };
            let part_total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: part_total,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: false,
            })
        }
        FlightCommand::VlaStream {
            embodiment_id,
            partition_idx,
            total_partitions,
            limit,
            ..
        } => {
            let mut sql = String::from("SELECT * FROM sensor_frames");
            if let Some(emb) = embodiment_id {
                let esc = emb.replace('\0', "").replace('\'', "''");
                sql.push_str(&format!(" WHERE embodiment_id = '{esc}'"));
            }
            if let Some(lim) = limit {
                sql.push_str(&format!(" LIMIT {}", (*lim).min(MAX_FLIGHT_RESULT_ROWS)));
            }
            let res = super::with_query_permit(&sql, || {
                ctx.db.query_stateless_as_role(&sql, ctx.resolved_role)
            })?;
            if res.rows.len() > MAX_FLIGHT_RESULT_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight VLA stream returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
                    res.rows.len()
                )));
            }
            let (schema, all_batches) =
                build_query_arrow_batches(&res.columns, &res.rows, FLIGHT_BATCH_ROWS)?;
            let batches = if *total_partitions > 1 {
                let n = (*total_partitions).max(1);
                let tot = res.rows.len();
                let start = (tot * *partition_idx) / n;
                let end = (tot * (*partition_idx + 1)) / n;
                slice_batches_range(&all_batches, start, end)
            } else {
                all_batches
            };
            let part_total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: part_total,
                resolved_sql: Some(sql),
                resolved_tx_session: None,
                is_flight_sql: false,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_flight_ticket_bytes(
    secret: &[u8; 32],
    cmd: &FlightCommand,
    owner_role: &str,
    owner_tenant: &str,
    nonce: [u8; 16],
    resolved_sql: Option<&str>,
    resolved_tx_session: Option<&str>,
) -> Vec<u8> {
    match cmd {
        FlightCommand::StatementQuery {
            sql,
            is_flight_sql,
            ..
        } => {
            let effective_sql = resolved_sql.unwrap_or(sql.as_str());
            let signed = if resolved_tx_session.is_some() {
                let payload = encode_partitioned_ticket_payload(
                    0,
                    0,
                    1,
                    *is_flight_sql,
                    resolved_tx_session,
                    effective_sql,
                );
                sign_flight_ticket(
                    secret,
                    TICKET_KIND_PARTITIONED_QUERY,
                    owner_role,
                    owner_tenant,
                    nonce,
                    &payload,
                )
            } else {
                sign_flight_ticket(
                    secret,
                    TICKET_KIND_QUERY,
                    owner_role,
                    owner_tenant,
                    nonce,
                    effective_sql.as_bytes(),
                )
            };
            if *is_flight_sql {
                let mut tsq = ProtoWriter::new();
                tsq.write_bytes(1, &signed);
                encode_pb_any(FLIGHT_SQL_TICKET_STATEMENT_QUERY, &tsq.into_bytes())
            } else {
                signed
            }
        }
        FlightCommand::PreparedStatementQuery { handle } => {
            let signed = if let Some(sql) = resolved_sql {
                if resolved_tx_session.is_some() {
                    let payload = encode_partitioned_ticket_payload(
                        0,
                        0,
                        1,
                        true,
                        resolved_tx_session,
                        sql,
                    );
                    sign_flight_ticket(
                        secret,
                        TICKET_KIND_PARTITIONED_QUERY,
                        owner_role,
                        owner_tenant,
                        nonce,
                        &payload,
                    )
                } else {
                    sign_flight_ticket(
                        secret,
                        TICKET_KIND_QUERY,
                        owner_role,
                        owner_tenant,
                        nonce,
                        sql.as_bytes(),
                    )
                }
            } else {
                sign_flight_ticket(
                    secret,
                    TICKET_KIND_PREPARED_QUERY,
                    owner_role,
                    owner_tenant,
                    nonce,
                    handle,
                )
            };
            let mut tsq = ProtoWriter::new();
            tsq.write_bytes(1, &signed);
            encode_pb_any(FLIGHT_SQL_TICKET_STATEMENT_QUERY, &tsq.into_bytes())
        }
        FlightCommand::PartitionedQuery {
            snapshot_id,
            partition_idx,
            total_partitions,
            sql,
            is_flight_sql,
            tx_session,
        } => {
            let payload = encode_partitioned_ticket_payload(
                *snapshot_id,
                *partition_idx,
                *total_partitions,
                *is_flight_sql,
                tx_session.as_deref(),
                sql,
            );
            let signed = sign_flight_ticket(
                secret,
                TICKET_KIND_PARTITIONED_QUERY,
                owner_role,
                owner_tenant,
                nonce,
                &payload,
            );
            if *is_flight_sql {
                let mut tsq = ProtoWriter::new();
                tsq.write_bytes(1, &signed);
                encode_pb_any(FLIGHT_SQL_TICKET_STATEMENT_QUERY, &tsq.into_bytes())
            } else {
                signed
            }
        }
        FlightCommand::GetCatalogs => sign_flight_ticket(
            secret,
            TICKET_KIND_CATALOGS,
            owner_role,
            owner_tenant,
            nonce,
            &[],
        ),
        FlightCommand::GetDbSchemas { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_DB_SCHEMAS,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::GetTables { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_TABLES,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::GetSqlInfo { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_SQL_INFO,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::GetTableTypes => sign_flight_ticket(
            secret,
            TICKET_KIND_TABLE_TYPES,
            owner_role,
            owner_tenant,
            nonce,
            &[],
        ),
        FlightCommand::GetXdbcTypeInfo { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_XDBC_TYPE_INFO,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::GetPrimaryKeys { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_PRIMARY_KEYS,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::GetExportedKeys { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_EXPORTED_KEYS,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::GetImportedKeys { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_IMPORTED_KEYS,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::GetCrossReference { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_CROSS_REFERENCE,
            owner_role,
            owner_tenant,
            nonce,
            raw_proto,
        ),
        FlightCommand::RlRolloutForest { spec, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_RL_ROLLOUT_FOREST,
            owner_role,
            owner_tenant,
            nonce,
            spec.as_bytes(),
        ),
        FlightCommand::RlvrStream { spec, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_RLVR_STREAM,
            owner_role,
            owner_tenant,
            nonce,
            spec.as_bytes(),
        ),
        FlightCommand::VlaStream { spec, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_VLA_STREAM,
            owner_role,
            owner_tenant,
            nonce,
            spec.as_bytes(),
        ),
    }
}

fn decode_flight_ticket(
    secret: &[u8; 32],
    raw_ticket: &[u8],
    owner_role: &str,
    owner_tenant: &str,
    require_signed: bool,
) -> Result<FlightCommand> {
    decode_flight_ticket_with_nonce(secret, raw_ticket, owner_role, owner_tenant, require_signed)
        .map(|(cmd, _)| cmd)
}

fn decode_flight_ticket_with_nonce(
    secret: &[u8; 32],
    raw_ticket: &[u8],
    owner_role: &str,
    owner_tenant: &str,
    require_signed: bool,
) -> Result<(FlightCommand, Option<[u8; 16]>)> {
    if raw_ticket.is_empty() {
        return Err(DbError::InvalidArgument("missing Flight Ticket payload".into()));
    }

    // 1. google.protobuf.Any wrapped TicketStatementQuery OR direct Flight SQL Command* / Stream Ticket
    if let Some((type_url, val)) = parse_pb_any(raw_ticket) {
        let short = type_url.strip_prefix(TYPE_URL_PREFIX).unwrap_or(&type_url);
        if short == "arrow.flight.protocol.sql.TicketStatementQuery" {
            let handle = pb_find_bytes_field(&val, 1)?;
            let (kind, nonce, payload) =
                verify_flight_ticket(secret, &handle, owner_role, owner_tenant)?;
            let cmd = match kind {
                TICKET_KIND_QUERY => {
                    let sql = String::from_utf8(payload).map_err(|_| {
                        DbError::InvalidArgument("non-UTF-8 SQL in Flight SQL ticket".into())
                    })?;
                    FlightCommand::StatementQuery {
                        sql,
                        is_flight_sql: true,
                        transaction_id: None,
                    }
                }
                TICKET_KIND_PARTITIONED_QUERY => decode_partitioned_ticket_payload(&payload)?,
                TICKET_KIND_PREPARED_QUERY => {
                    FlightCommand::PreparedStatementQuery { handle: payload }
                }
                _ => {
                    return Err(DbError::InvalidArgument(
                        "TicketStatementQuery handle kind mismatch".into(),
                    ));
                }
            };
            return Ok((cmd, Some(nonce)));
        }
        if require_signed {
            return Err(DbError::InvalidArgument(
                "CancelFlightInfo requires a server-signed Flight SQL ticket (TFS1)".into(),
            ));
        }
        return parse_flight_sql_any(&type_url, &val).map(|c| (c, None));
    }

    // 2. Signed opaque Flight SQL ticket (`TFS1...`)
    if raw_ticket.len() >= 4 && &raw_ticket[..4] == TICKET_MAGIC {
        let (kind, nonce, payload) =
            verify_flight_ticket(secret, raw_ticket, owner_role, owner_tenant)?;
        let cmd = match kind {
            TICKET_KIND_QUERY => {
                let sql = String::from_utf8(payload)
                    .map_err(|_| DbError::InvalidArgument("non-UTF-8 SQL in ticket".into()))?;
                FlightCommand::StatementQuery {
                    sql,
                    is_flight_sql: true,
                    transaction_id: None,
                }
            }
            TICKET_KIND_PARTITIONED_QUERY => decode_partitioned_ticket_payload(&payload)?,
            TICKET_KIND_PREPARED_QUERY => {
                FlightCommand::PreparedStatementQuery { handle: payload }
            }
            TICKET_KIND_CATALOGS => FlightCommand::GetCatalogs,
            TICKET_KIND_DB_SCHEMAS => {
                let (catalog, schema_filter) = parse_cmd_get_db_schemas(&payload)?;
                FlightCommand::GetDbSchemas {
                    catalog,
                    schema_filter,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_TABLES => {
                let parsed = parse_cmd_get_tables(&payload)?;
                FlightCommand::GetTables {
                    catalog: parsed.catalog,
                    schema_filter: parsed.schema_filter,
                    table_filter: parsed.table_filter,
                    table_types: parsed.table_types,
                    include_schema: parsed.include_schema,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_SQL_INFO => {
                let requested_ids = parse_cmd_get_sql_info(&payload)?;
                FlightCommand::GetSqlInfo {
                    requested_ids,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_TABLE_TYPES => FlightCommand::GetTableTypes,
            TICKET_KIND_XDBC_TYPE_INFO => {
                let data_type = parse_cmd_get_xdbc_type_info(&payload)?;
                FlightCommand::GetXdbcTypeInfo {
                    data_type,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_PRIMARY_KEYS => {
                let (catalog, db_schema, table) = parse_cmd_table_keys(&payload)?;
                FlightCommand::GetPrimaryKeys {
                    catalog,
                    db_schema,
                    table,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_EXPORTED_KEYS => {
                let (catalog, db_schema, table) = parse_cmd_table_keys(&payload)?;
                FlightCommand::GetExportedKeys {
                    catalog,
                    db_schema,
                    table,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_IMPORTED_KEYS => {
                let (catalog, db_schema, table) = parse_cmd_table_keys(&payload)?;
                FlightCommand::GetImportedKeys {
                    catalog,
                    db_schema,
                    table,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_CROSS_REFERENCE => {
                let parsed = parse_cmd_get_cross_reference(&payload)?;
                FlightCommand::GetCrossReference {
                    pk_catalog: parsed.pk_catalog,
                    pk_db_schema: parsed.pk_db_schema,
                    pk_table: parsed.pk_table,
                    fk_catalog: parsed.fk_catalog,
                    fk_db_schema: parsed.fk_db_schema,
                    fk_table: parsed.fk_table,
                    raw_proto: payload,
                }
            }
            TICKET_KIND_RL_ROLLOUT_FOREST => {
                let spec = String::from_utf8(payload).map_err(|_| {
                    DbError::InvalidArgument(
                        "non-UTF-8 spec in signed rl_rollout_forest Flight ticket".into(),
                    )
                })?;
                let query = crate::rl::forest_io::parse_rollout_forest_ticket_params(&spec)?;
                FlightCommand::RlRolloutForest { spec, query }
            }
            TICKET_KIND_RLVR_STREAM => {
                let spec = String::from_utf8(payload).map_err(|_| {
                    DbError::InvalidArgument("non-UTF-8 spec in signed rlvr_stream ticket".into())
                })?;
                parse_rlvr_stream_spec(&spec)?
            }
            TICKET_KIND_VLA_STREAM => {
                let spec = String::from_utf8(payload).map_err(|_| {
                    DbError::InvalidArgument("non-UTF-8 spec in signed vla_stream ticket".into())
                })?;
                parse_vla_stream_spec(&spec)?
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unknown signed Flight ticket kind {other}"
                )));
            }
        };
        return Ok((cmd, Some(nonce)));
    }

    if require_signed {
        return Err(DbError::InvalidArgument(
            "CancelFlightInfo requires a server-signed Flight SQL ticket (TFS1)".into(),
        ));
    }

    // 3. Legacy raw UTF-8 SQL or native stream prefixes
    let sql = std::str::from_utf8(raw_ticket)
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 in legacy Flight ticket".into()))?
        .trim()
        .to_string();
    if sql.is_empty() {
        return Err(DbError::InvalidArgument("missing Flight Ticket SQL".into()));
    }
    if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RL_ROLLOUT_FOREST_PREFIX) {
        let query = crate::rl::forest_io::parse_rollout_forest_ticket_params(spec)?;
        return Ok((
            FlightCommand::RlRolloutForest {
                spec: spec.to_string(),
                query,
            },
            None,
        ));
    }
    if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RLVR_STREAM_PREFIX) {
        return parse_rlvr_stream_spec(spec).map(|c| (c, None));
    }
    if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_VLA_STREAM_PREFIX) {
        return parse_vla_stream_spec(spec).map(|c| (c, None));
    }
    Ok((
        FlightCommand::StatementQuery {
            sql,
            is_flight_sql: false,
            transaction_id: None,
        },
        None,
    ))
}

fn encode_flight_info_endpoints(
    schema_ipc: &[u8],
    descriptor_bytes: &[u8],
    endpoints: &[(Vec<u8>, Option<Vec<u8>>)],
    total_records: i64,
) -> Vec<u8> {
    let mut info_pw = ProtoWriter::new();
    if !schema_ipc.is_empty() {
        info_pw.write_bytes(1, schema_ipc);
    }
    if !descriptor_bytes.is_empty() {
        info_pw.write_message(2, descriptor_bytes);
    }
    for (ticket_bytes, app_meta) in endpoints {
        let mut ticket_pw = ProtoWriter::new();
        ticket_pw.write_bytes(1, ticket_bytes);
        let mut ep_pw = ProtoWriter::new();
        ep_pw.write_message(1, &ticket_pw.into_bytes());
        if let Some(meta) = app_meta
            && !meta.is_empty()
        {
            ep_pw.write_bytes(4, meta);
        }
        info_pw.write_message(3, &ep_pw.into_bytes());
    }
    info_pw.write_varint(4, total_records as u64);
    info_pw.write_varint(5, (-1i64) as u64); // total_bytes = -1 (unknown)
    info_pw.into_bytes()
}

fn encode_flight_info(
    schema_ipc: &[u8],
    descriptor_bytes: &[u8],
    ticket_bytes: &[u8],
    total_records: i64,
) -> Vec<u8> {
    encode_flight_info_endpoints(
        schema_ipc,
        descriptor_bytes,
        &[(ticket_bytes.to_vec(), None)],
        total_records,
    )
}

fn ingest_arrow_batches_into_table(
    db: &TrajectDb,
    table_name: &str,
    schema: &Schema,
    batches: &[RecordBatch],
    resolved_role: Option<&str>,
    tx_session: Option<&str>,
) -> Result<usize> {
    let (database, clean) = crate::query::namespace::split_name(table_name.trim(), "default");
    if ![database, clean].iter().all(|part| {
        !part.is_empty() && part.len() <= 128
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    }) {
        return Err(DbError::InvalidArgument(format!(
            "invalid Arrow Flight bulk ingest target table '{table_name}'"
        )));
    }
    // 1. Direct high-speed ingest into built-in `spans` (with anti-spoofing + RBAC + tenant RLS!)
    if clean.eq_ignore_ascii_case("spans") {
        db.custom_tables().check_table_database("spans", database)?;
        if tx_session.is_some() {
            return Err(DbError::InvalidArgument(
                "transactional Arrow Flight bulk ingest is not supported for non-transactional table 'spans'; omit transaction_id"
                    .into(),
            ));
        }
        let named_rows = batches_to_named_rows(schema, batches)?;
        if named_rows.is_empty() {
            return Ok(0);
        }
        let mut spans = Vec::with_capacity(named_rows.len());
        for row_map in named_rows {
            let mut sp = crate::model::span::Span::from_json(&JsonValue::Object(row_map))?;
            sp.attributes
                .retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
            spans.push(sp);
        }
        return db.ingest_spans_as_role(spans, resolved_role);
    }

    // 2. Direct high-speed ingest into custom tables (MergeTree / ReplacingMergeTree / etc.)
    if let Some(found) = db.custom_tables().resolve_table_name(clean) {
        db.custom_tables().check_table_database(&found, database)?;
        if tx_session.is_some() {
            return Err(DbError::InvalidArgument(format!(
                "transactional Arrow Flight bulk ingest is not supported for non-transactional custom table '{found}'; omit transaction_id"
            )));
        }
        let named_rows = batches_to_named_rows(schema, batches)?;
        if named_rows.is_empty() {
            return Ok(0);
        }
        return db.insert_custom_rows_as_role_in(&found, Some(database), named_rows, resolved_role);
    }

    if !database.eq_ignore_ascii_case("default") {
        return Err(DbError::NotFound(format!("table '{database}.{clean}' not found")));
    }
    let named_rows = batches_to_named_rows(schema, batches)?;
    if named_rows.is_empty() {
        return Ok(0);
    }

    // 3. User SQL tables (created via standard SQL `CREATE TABLE`) via safe chunked SQL INSERT
    let user_tables = db.list_user_table_schemas();
    if let Some((actual_name, _)) = user_tables
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(clean))
    {
        let col_names: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
        for cn in &col_names {
            if cn.is_empty()
                || !cn
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(DbError::InvalidArgument(format!(
                    "invalid column identifier '{cn}' in Arrow Flight bulk ingest"
                )));
            }
        }
        let col_list = col_names.join(", ");
        let mut total_inserted = 0usize;
        for chunk in named_rows.chunks(256) {
            let mut sql = format!("INSERT INTO {actual_name} ({col_list}) VALUES ");
            for (ri, row) in chunk.iter().enumerate() {
                if ri > 0 {
                    sql.push_str(", ");
                }
                sql.push('(');
                for (ci, cn) in col_names.iter().enumerate() {
                    if ci > 0 {
                        sql.push_str(", ");
                    }
                    let val = row.get(cn).unwrap_or(&JsonValue::Null);
                    sql.push_str(&format_typed_sql_literal(val));
                }
                sql.push(')');
            }
            let res = match tx_session {
                Some(sid) => db.query_in_session(&sql, resolved_role, sid)?,
                None => db.query_stateless_as_role(&sql, resolved_role)?,
            };
            total_inserted =
                total_inserted.saturating_add(extract_affected_record_count(&res).max(0) as usize);
        }
        return Ok(total_inserted);
    }

    Err(DbError::InvalidArgument(format!(
        "target table '{clean}' not found for Arrow Flight bulk ingest"
    )))
}

fn grpc_error_code_for_db(e: &DbError) -> u32 {
    match e {
        DbError::PermissionDenied(_) => GRPC_PERMISSION_DENIED,
        DbError::ResourceExhausted(_) | DbError::PayloadTooLarge(_) => GRPC_RESOURCE_EXHAUSTED,
        DbError::Timeout(_) => GRPC_DEADLINE_EXCEEDED,
        DbError::QueryCancelled(_) => GRPC_CANCELLED,
        DbError::NotFound(_) => GRPC_NOT_FOUND,
        DbError::Unavailable { .. } => GRPC_UNAVAILABLE,
        _ => {
            let low = e.to_string().to_ascii_lowercase();
            if low.contains("permission denied")
                || low.contains("access denied")
                || low.contains("forbidden")
                || low.contains("lacks write privilege")
            {
                GRPC_PERMISSION_DENIED
            } else if low.contains("aborted:")
                || low.contains("snapshot expired")
                || low.contains("snapshot evicted")
            {
                GRPC_ABORTED
            } else {
                GRPC_INVALID_ARGUMENT
            }
        }
    }
}

/// OTLP exporters only retry RESOURCE_EXHAUSTED with RetryInfo, which we don't send with it.
/// Use UNAVAILABLE for ingest backpressure and node faults, not for framing or payload size
/// limits.
fn otlp_ingest_error_code(e: &DbError) -> u32 {
    match e {
        DbError::Storage(_)
        | DbError::Io(_)
        | DbError::StorageFull(_)
        | DbError::Http(_)
        | DbError::LockPoisoned(_)
        | DbError::ResourceExhausted(_)
        | DbError::Unavailable { .. } => GRPC_UNAVAILABLE,
        DbError::Timeout(_) => GRPC_DEADLINE_EXCEEDED,
        DbError::QueryCancelled(_) => GRPC_CANCELLED,
        DbError::InvalidArgument(_)
        | DbError::Json(_)
        | DbError::Protobuf(_)
        | DbError::QueryParse(_) => GRPC_INVALID_ARGUMENT,
        DbError::PermissionDenied(_) => GRPC_PERMISSION_DENIED,
        DbError::Conflict(_) => GRPC_ABORTED,
        DbError::PayloadTooLarge(_) => GRPC_RESOURCE_EXHAUSTED,
        DbError::Corruption(_)
        | DbError::Codec(_)
        | DbError::QueryExec(_)
        | DbError::NotFound(_) => GRPC_INTERNAL,
    }
}

/// Retry delay used for an OTLP `Export` `UNAVAILABLE` error whose cause gives none; it
/// matches the `Retry-After: 1` sent on OTLP/HTTP.
const OTLP_DEFAULT_RETRY_DELAY_MS: u64 = 1_000;

/// Delay sent as `google.rpc.RetryInfo` with a failed OTLP `Export`. Only `UNAVAILABLE` (14)
/// carries one. A `RESOURCE_EXHAUSTED` (8) size-limit error never does, so OTLP exporters
/// treat it as permanent and do not resend a batch that can never fit.
fn otlp_ingest_retry_delay(e: &DbError) -> Option<Duration> {
    if otlp_ingest_error_code(e) != GRPC_UNAVAILABLE {
        return None;
    }
    Some(Duration::from_millis(
        e.retry_after_ms().unwrap_or(OTLP_DEFAULT_RETRY_DELAY_MS),
    ))
}

/// Finish all per-span checks before handing any accepted spans to the ingestor.
fn select_otlp_partial_batch(
    spans: Vec<Span>,
    mut check_scope: impl FnMut(&mut Span) -> Result<()>,
) -> Result<(Vec<Span>, i64, Option<DbError>)> {
    let mut accepted = Vec::with_capacity(spans.len());
    let mut rejected_spans = 0i64;
    let mut first_err = None;
    for mut sp in spans {
        if sp.trace_id.0 == [0u8; 16] {
            rejected_spans += 1;
            first_err.get_or_insert_with(|| {
                DbError::InvalidArgument("OTLP span rejected: all-zero trace_id".into())
            });
            continue;
        }
        if sp.span_id.0 == [0u8; 8] {
            rejected_spans += 1;
            first_err.get_or_insert_with(|| {
                DbError::InvalidArgument("OTLP span rejected: all-zero span_id".into())
            });
            continue;
        }
        if let Err(e) = check_scope(&mut sp) {
            // A transient scope lookup failure must not become a permanent span rejection.
            if matches!(
                otlp_ingest_error_code(&e),
                GRPC_UNAVAILABLE | GRPC_DEADLINE_EXCEEDED
            ) {
                return Err(e);
            }
            rejected_spans += 1;
            first_err.get_or_insert(e);
            continue;
        }
        accepted.push(sp);
    }
    if accepted.is_empty() && rejected_spans > 0 {
        return Err(first_err.unwrap_or_else(|| {
            DbError::PermissionDenied("all OTLP spans rejected by write policy".into())
        }));
    }
    Ok((accepted, rejected_spans, first_err))
}

pub(crate) fn encode_otlp_partial_success_response(rejected_spans: i64, error_message: &str) -> Vec<u8> {
    let mut ps = ProtoWriter::new();
    ps.write_varint(1, rejected_spans as u64);
    if !error_message.is_empty() {
        ps.write_string(2, error_message);
    }
    let mut resp = ProtoWriter::new();
    resp.write_message(1, &ps.into_bytes());
    resp.into_bytes()
}

fn dispatch_grpc_stream(
    w: &mut H2ConnState<'_>,
    stream_id: u32,
    st: StreamState,
    db: &TrajectDb,
    draining: &AtomicBool,
    flight_state: &FlightSqlSessionState,
) -> std::io::Result<()> {
    let path = st.headers.get(":path").map(|s| s.as_str()).unwrap_or("");
    let grpc_encoding = st.headers.get("grpc-encoding").map(String::as_str);
    let ticket_secret = &flight_state.ticket_secret;

    // 1. Standard Kubernetes gRPC Health Check (never requires auth!)
    if path == "/grpc.health.v1.Health/Check" {
        let serving_status: u64 = if draining.load(Ordering::SeqCst) {
            2 // NOT_SERVING
        } else {
            1 // SERVING
        };
        let mut pw = ProtoWriter::new();
        pw.write_varint(1, serving_status);
        return send_grpc_response_messages(w, stream_id, &[pw.into_bytes()], GRPC_OK, None);
    }

    if draining.load(Ordering::SeqCst) {
        return send_grpc_error(w, stream_id, GRPC_UNAVAILABLE, "server is draining");
    }

    // 2. Reuse principal already authenticated on `END_HEADERS` (or authenticate Handshake BasicAuth payload / fail-closed).
    let (principal, auth_token) = if let Some(p) = st.principal {
        (p, st.auth_token.clone())
    } else {
        let api_key = match extract_grpc_api_key(&st.headers) {
            Some(k) => Some(k),
            None if st.is_handshake => {
                match parse_flight_handshake_basic_auth(&st.data, grpc_encoding) {
                    Ok(k) => k,
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                }
            }
            None => None,
        };
        match db.authenticate_http_bearer(api_key.as_deref()) {
            Ok(p) => (p, api_key),
            Err(crate::engine::HttpAuthFailure::Unauthorized(msg)) => {
                return send_grpc_error(w, stream_id, GRPC_UNAUTHENTICATED, &msg);
            }
            Err(crate::engine::HttpAuthFailure::Forbidden(msg)) => {
                return send_grpc_error(w, stream_id, GRPC_PERMISSION_DENIED, &msg);
            }
            Err(crate::engine::HttpAuthFailure::Unavailable(msg)) => {
                return send_grpc_error(w, stream_id, GRPC_UNAVAILABLE, &msg);
            }
        }
    };
    w.mark_authenticated();
    let _audit = crate::engine::audit::AuditRequest::enter(&principal);
    let resolved_role = principal.resolved_role.clone();
    let is_admin = principal.is_admin;
    let oidc_col = db
        .oidc_verifier()
        .config_snapshot()
        .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let eff_scopes = db.effective_media_scopes(&principal);
    let caller_tenant: Option<String> =
        extract_grpc_tenant_scopes_from_list(&eff_scopes, oidc_col.as_deref())
            .into_iter()
            .next();
    let (owner_role, owner_tenant) = canonical_owner_binding(&principal);
    let mut exec_ctx = FlightExecCtx {
        db,
        state: flight_state,
        principal: &principal,
        resolved_role: resolved_role.as_deref(),
        is_admin,
        caller_tenant: caller_tenant.as_deref(),
        owner_role: &owner_role,
        owner_tenant: &owner_tenant,
        ticket_nonce: None,
    };

    match path {
        // 3. OpenTelemetry OTLP/gRPC Trace Export (`:4317`)
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export" => {
            if db.is_multi_raft_replica_guard() {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_UNAVAILABLE,
                    "multi-raft replica rejects direct external OTLP writes; route writes through the coordinator / Raft leader",
                );
            }
            if !principal.can_write {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_PERMISSION_DENIED,
                    "role lacks write privileges for OTLP trace ingest",
                );
            }
            // Enforce read-only replica guard AND RBAC `allowed_tables` grant on `spans`
            // strictly BEFORE decompressing or parsing the OTLP protobuf payload!
            if let Err(e) = db.check_span_write_rbac(resolved_role.as_deref()) {
                return send_otlp_ingest_error(w, stream_id, &e);
            }
            let msg = match unpack_grpc_message_with_encoding(&st.data, grpc_encoding) {
                Ok(m) => m,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let mut spans = match parse_otlp_protobuf(&msg) {
                Ok(s) => s,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            // The decoder strips client markers before recording original string IDs.
            let has_zero_id = spans
                .iter()
                .any(|sp| sp.trace_id.0 == [0u8; 16] || sp.span_id.0 == [0u8; 8]);

            // Fast path: all IDs valid AND batch passes tenant RLS write-scope cleanly!
            let batch_ok = !has_zero_id
                && (principal.is_superuser
                    || db
                        .validate_span_write_scope(&mut spans, resolved_role.as_deref())
                        .is_ok());

            let effective_role = if principal.is_superuser {
                None
            } else {
                resolved_role.as_deref()
            };

            if batch_ok {
                return match db.ingest_spans_otlp_idempotent_as_role(spans, effective_role) {
                    Ok(_) => {
                        // Empty ExportTraceServiceResponse indicates 0 rejected spans per OTLP spec!
                        send_grpc_response_messages(w, stream_id, &[Vec::new()], GRPC_OK, None)
                    }
                    Err(e) => send_otlp_ingest_error(w, stream_id, &e),
                };
            }

            let batch = select_otlp_partial_batch(spans, |sp| {
                if principal.is_superuser {
                    return Ok(());
                }
                db.validate_span_write_scope(std::slice::from_mut(sp), resolved_role.as_deref())
            });
            let (accepted, rejected_spans, first_err) = match batch {
                Ok(batch) => batch,
                Err(e) => return send_otlp_ingest_error(w, stream_id, &e),
            };

            match db.ingest_spans_otlp_idempotent_as_role(accepted, effective_role) {
                Ok(_) => {
                    let resp = if rejected_spans > 0 {
                        let emsg = first_err
                            .as_ref()
                            .map(|e| e.to_string())
                            .unwrap_or_else(|| "one or more spans rejected".into());
                        encode_otlp_partial_success_response(rejected_spans, &emsg)
                    } else {
                        Vec::new()
                    };
                    send_grpc_response_messages(w, stream_id, &[resp], GRPC_OK, None)
                }
                Err(e) => send_otlp_ingest_error(w, stream_id, &e),
            }
        }

        // 4. Apache Arrow Flight / Flight SQL: Handshake
        //    Verifies Basic / Bearer / API-key / BasicAuth payload credentials and returns
        //    `authorization: Bearer <token>` response header (required by ADBC & Flight SQL JDBC!).
        "/arrow.flight.protocol.FlightService/Handshake" => {
            // Enforce the 16 KiB decompression cap even when headers supplied credentials.
            if st.data.len() >= 5 && st.data[0] != 0
                && let Err(e) =
                    unpack_grpc_message_with_limit(&st.data, grpc_encoding, MAX_HANDSHAKE_DATA_BYTES)
            {
                return send_grpc_error(
                    w,
                    stream_id,
                    grpc_error_code_for_db(&e),
                    &e.to_string(),
                );
            }
            let bearer_tok = auth_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("anonymous");
            let bearer_hdr = format!("Bearer {bearer_tok}");
            send_grpc_response_with_headers(
                w,
                stream_id,
                &[("authorization", &bearer_hdr)],
                &[Vec::new()],
                GRPC_OK,
                None,
            )
        }

        // 5. Apache Arrow Flight / Flight SQL: GetFlightInfo
        //    Supports standard Flight SQL `Any`-wrapped commands (`CommandStatementQuery`,
        //    `CommandPreparedStatementQuery`, `CommandGetCatalogs`, `CommandGetDbSchemas`,
        //    `CommandGetTables`, `CommandGetSqlInfo`, `CommandGetTableTypes`,
        //    `CommandGetXdbcTypeInfo`, `CommandGetPrimaryKeys`, `CommandGetExportedKeys`,
        //    `CommandGetImportedKeys`, `CommandGetCrossReference`),
        //    `TicketRlvrStream` / `TicketVlaStream`, multi-partition parallel `FlightEndpoint`
        //    fanout (`X-TrajectDB-Partitions: N`), PATH descriptors,
        //    and legacy raw SQL!
        "/arrow.flight.protocol.FlightService/GetFlightInfo" => {
            let msg = match unpack_grpc_message_with_encoding(&st.data, grpc_encoding) {
                Ok(m) => m,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let desc = match parse_flight_descriptor(&msg) {
                Ok(d) => d,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let cmd = match decode_flight_descriptor_cmd(&desc) {
                Ok(c) => c,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let requested_partitions: Option<usize> = match st.headers.get(FLIGHT_HEADER_PARTITIONS) {
                Some(raw_p) => match raw_p.trim().parse::<usize>() {
                    Ok(n) if (1..=MAX_FLIGHT_PARTITIONS).contains(&n) => Some(n),
                    _ => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            "X-TrajectDB-Partitions header must be an integer in 1..=64",
                        );
                    }
                },
                None => None,
            };
            let gen_before = db.data_generation();
            let live_rbac_hash = compute_live_rbac_hash(db, &principal);
            let exec_res = match execute_flight_command(&exec_ctx, &cmd) {
                Ok(v) => v,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let can_cache =
                db.data_generation() == gen_before && exec_res.resolved_tx_session.is_none();
            let schema_ipc = match encode_arrow_ipc_schema(&exec_res.schema) {
                Ok(b) => b,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
            };

            let already_partitioned = matches!(
                cmd,
                FlightCommand::RlvrStream { total_partitions, .. }
                | FlightCommand::VlaStream { total_partitions, .. }
                    if total_partitions > 1
            );
            let partitionable = !already_partitioned
                && (exec_res.resolved_sql.is_some()
                    || matches!(
                        cmd,
                        FlightCommand::RlvrStream { grpo: None, .. } | FlightCommand::VlaStream { .. }
                    ));
            let num_partitions = requested_partitions.unwrap_or(1);
            let use_partition_snapshot = partitionable && can_cache && num_partitions > 1;

            let info_bytes = if use_partition_snapshot {
                let total_rows = exec_res.total_records.max(0) as usize;
                let part_batches =
                    partition_batches_disjoint(&exec_res.batches, total_rows, num_partitions);
                let approx_bytes: usize = exec_res
                    .batches
                    .iter()
                    .map(|b| b.get_array_memory_size())
                    .sum();
                let snapshot_id = flight_state.alloc_id();
                let snap_nonce = generate_ticket_nonce();
                let part_row_counts: Vec<usize> = part_batches
                    .iter()
                    .map(|pb| pb.iter().map(|b| b.num_rows()).sum())
                    .collect();
                let stored = flight_state.store_partition_snapshot(
                    snapshot_id,
                    PartitionedResultSnapshot {
                        schema: Arc::clone(&exec_res.schema),
                        partitions: part_batches,
                        approx_bytes,
                        owner_role: owner_role.clone(),
                        owner_tenant: owner_tenant.clone(),
                        data_gen: gen_before,
                        allowed_tables_hash: live_rbac_hash,
                        ticket_nonce: snap_nonce,
                        created_at: Instant::now(),
                    },
                );
                if !stored {
                    return send_grpc_error(
                        w,
                        stream_id,
                        GRPC_RESOURCE_EXHAUSTED,
                        "cannot retain Arrow Flight partition snapshot; retry GetFlightInfo without X-TrajectDB-Partitions",
                    );
                }
                let mut endpoints = Vec::with_capacity(num_partitions);
                for (p_idx, p_rows) in part_row_counts.into_iter().enumerate() {
                    let p_cmd = FlightCommand::PartitionedQuery {
                        snapshot_id,
                        partition_idx: p_idx,
                        total_partitions: num_partitions,
                        sql: String::new(),
                        is_flight_sql: exec_res.is_flight_sql,
                        tx_session: None,
                    };
                    let tk = build_flight_ticket_bytes(
                        ticket_secret,
                        &p_cmd,
                        &owner_role,
                        &owner_tenant,
                        snap_nonce,
                        None,
                        None,
                    );
                    let meta = format!(
                        r#"{{"partition_idx":{p_idx},"total_partitions":{num_partitions},"row_count":{p_rows}}}"#
                    );
                    endpoints.push((tk, Some(meta.into_bytes())));
                }
                encode_flight_info_endpoints(&schema_ipc, &msg, &endpoints, exec_res.total_records)
            } else {
                let ticket_nonce = generate_ticket_nonce();
                let ticket_bytes = build_flight_ticket_bytes(
                    ticket_secret,
                    &cmd,
                    &owner_role,
                    &owner_tenant,
                    ticket_nonce,
                    exec_res.resolved_sql.as_deref(),
                    exec_res.resolved_tx_session.as_deref(),
                );
                // Eliminate single-partition SQL double execution ONLY when no concurrent mutation
                // or transaction session is active; entry is strictly bound to `(data_gen,
                // live_rbac_hash, ticket_nonce)` and invalidated immediately on write/erasure/RBAC!
                if can_cache
                    && matches!(
                        cmd,
                        FlightCommand::StatementQuery { .. }
                            | FlightCommand::PreparedStatementQuery { .. }
                    )
                {
                    flight_state.store_single_ticket_result(
                        &owner_role,
                        &owner_tenant,
                        &ticket_bytes,
                        gen_before,
                        live_rbac_hash,
                        ticket_nonce,
                        Arc::clone(&exec_res.schema),
                        exec_res.batches,
                    );
                }
                encode_flight_info(&schema_ipc, &msg, &ticket_bytes, exec_res.total_records)
            };
            send_grpc_response_messages(w, stream_id, &[info_bytes], GRPC_OK, None)
        }

        // 6. Apache Arrow Flight / Flight SQL: GetSchema (`FlightDescriptor` -> `SchemaResult`)
        "/arrow.flight.protocol.FlightService/GetSchema" => {
            let msg = match unpack_grpc_message_with_encoding(&st.data, grpc_encoding) {
                Ok(m) => m,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let desc = match parse_flight_descriptor(&msg) {
                Ok(d) => d,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let cmd = match decode_flight_descriptor_cmd(&desc) {
                Ok(c) => c,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            if let FlightCommand::PreparedStatementQuery { ref handle } = cmd {
                let stmt_id = match verify_flight_handle(
                    ticket_secret,
                    HANDLE_KIND_PREPARED,
                    handle,
                    &owner_role,
                    &owner_tenant,
                ) {
                    Ok(id) => id,
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                };
                let cached_schema_ipc = {
                    let Ok(mut guard) = flight_state.prepared.lock() else {
                        return send_grpc_error(w, stream_id, GRPC_INTERNAL, "prepared map poisoned");
                    };
                    let now = Instant::now();
                    FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                    match guard.get_mut(&stmt_id) {
                        Some(entry)
                            if entry.owner_role == owner_role
                                && entry.owner_tenant == owner_tenant =>
                        {
                            entry.last_used_at = now;
                            entry.dataset_schema_ipc.clone()
                        }
                        Some(_) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "permission denied: prepared statement owner mismatch",
                            );
                        }
                        None => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "prepared statement handle not found, closed, or expired",
                            );
                        }
                    }
                };
                let mut sr = ProtoWriter::new();
                sr.write_bytes(1, &cached_schema_ipc);
                return send_grpc_response_messages(w, stream_id, &[sr.into_bytes()], GRPC_OK, None);
            }
            let schema = if matches!(
                cmd,
                FlightCommand::RlRolloutForest { .. } | FlightCommand::RlvrStream { .. }
            ) {
                // Verify RBAC `spans` SELECT grant without scanning or hydrating the forest!
                if let Err(e) = check_grpc_rlvr_read_rbac(&exec_ctx) {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
                if let FlightCommand::RlvrStream { grpo: Some(ref g), .. } = cmd {
                    let eff_tenant = match resolve_grpc_tenant_required(
                        db,
                        &principal,
                        g.tenant_id.as_deref(),
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    };
                    let mut meta = HashMap::new();
                    meta.insert("tdb_batch_kind".into(), "grpo_rlvr".into());
                    meta.insert("tenant_id".into(), eff_tenant);
                    meta.insert("rank".into(), g.rank.to_string());
                    meta.insert("world_size".into(), g.world_size.to_string());
                    meta.insert("epoch".into(), g.epoch.to_string());
                    grpo_rlvr_arrow_schema(meta)
                } else {
                    crate::rl::forest_io::rollout_forest_arrow_schema()
                }
            } else {
                match execute_flight_command(&exec_ctx, &cmd) {
                    Ok(res) => res.schema,
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                }
            };
            let schema_ipc = match encode_arrow_ipc_schema(&schema) {
                Ok(b) => b,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
            };
            let mut sr = ProtoWriter::new();
            sr.write_bytes(1, &schema_ipc);
            send_grpc_response_messages(w, stream_id, &[sr.into_bytes()], GRPC_OK, None)
        }

        // 7. Apache Arrow Flight: ListFlights (`Criteria` -> stream of `FlightInfo` for all tables)
        "/arrow.flight.protocol.FlightService/ListFlights" => {
            let filter_expr = if st.data.len() >= 5 {
                match unpack_grpc_message_with_encoding(&st.data, grpc_encoding) {
                    Ok(m) => pb_find_bytes_field(&m, 1)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase(),
                    Err(_) => String::new(),
                }
            } else {
                String::new()
            };
            let mut infos = Vec::new();
            for entry in flight_all_tables(
                db,
                resolved_role.as_deref(),
                is_admin,
                caller_tenant.as_deref(),
            ) {
                if !filter_expr.is_empty()
                    && !entry.name.to_ascii_lowercase().contains(&filter_expr)
                    && !entry.sql_name.to_ascii_lowercase().contains(&filter_expr)
                {
                    continue;
                }
                let schema_ipc = match encode_arrow_ipc_schema(&entry.schema) {
                    Ok(b) => b,
                    Err(e) => return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
                };
                let mut desc_pw = ProtoWriter::new();
                desc_pw.write_varint(1, 1); // DescriptorType::PATH
                desc_pw.write_string(3, &entry.schema_name);
                desc_pw.write_string(3, &entry.name);
                let desc_bytes = desc_pw.into_bytes();
                let cmd = FlightCommand::StatementQuery {
                    sql: format!("SELECT * FROM {}", entry.sql_name),
                    is_flight_sql: true,
                    transaction_id: None,
                };
                let ticket_bytes = build_flight_ticket_bytes(
                    ticket_secret,
                    &cmd,
                    &owner_role,
                    &owner_tenant,
                    generate_ticket_nonce(),
                    None,
                    None,
                );
                infos.push(encode_flight_info(&schema_ipc, &desc_bytes, &ticket_bytes, -1));
            }
            send_grpc_response_messages(w, stream_id, &infos, GRPC_OK, None)
        }

        // 8. Apache Arrow Flight / Flight SQL: DoGet
        //    Send Arrow IPC messages one batch at a time.
        "/arrow.flight.protocol.FlightService/DoGet" => {
            let msg = match unpack_grpc_message_with_encoding(&st.data, grpc_encoding) {
                Ok(m) => m,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let raw_ticket = match pb_find_bytes_field(&msg, 1) {
                Ok(b) => b,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let cancel_key = cancelled_ticket_key(&owner_role, &owner_tenant, &raw_ticket);
            if flight_state.is_ticket_cancelled(&cancel_key) {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_CANCELLED,
                    "Arrow Flight query ticket was cancelled",
                );
            }
            let (cmd, ticket_nonce) = match decode_flight_ticket_with_nonce(
                ticket_secret,
                &raw_ticket,
                &owner_role,
                &owner_tenant,
                false,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            exec_ctx.ticket_nonce = ticket_nonce;
            // Single-execution fast path: consume short-TTL cached single-partition result ONLY
            // when live `data_generation`, live RBAC `allowed_tables_hash`, and ticket nonce match!
            let current_gen = db.data_generation();
            let current_rbac_hash = compute_live_rbac_hash(db, &principal);
            let (schema, batches) = if matches!(
                cmd,
                FlightCommand::StatementQuery { .. } | FlightCommand::PreparedStatementQuery { .. }
            ) && let Some(nonce) = ticket_nonce
                && let Some(cached) = flight_state.take_single_ticket_result(
                    &owner_role,
                    &owner_tenant,
                    &raw_ticket,
                    current_gen,
                    current_rbac_hash,
                    nonce,
                )
            {
                cached
            } else {
                match execute_flight_command(&exec_ctx, &cmd) {
                    Ok(v) => (v.schema, v.batches),
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                }
            };
            send_flight_batches(w, stream_id, &schema, &batches, || {
                flight_state.is_ticket_cancelled(&cancel_key)
            })
        }

        // 9. Apache Arrow Flight / Flight SQL: DoPut
        //    Full Write Support:
        //    - `CommandStatementUpdate` (SQL DML/DDL -> `DoPutUpdateResult { record_count }`)
        //    - `CommandPreparedStatementUpdate` (Prepared DML + Arrow IPC param batches -> `DoPutUpdateResult`)
        //    - `CommandPreparedStatementQuery` (Bind Arrow IPC param batches -> `DoPutPreparedStatementResult`)
        //    - `CommandStatementIngest` & Direct PATH Bulk Ingest (`["spans"]` / `["table"]` -> `DoPutUpdateResult`)
        "/arrow.flight.protocol.FlightService/DoPut" => {
            let raw_msgs = match unpack_grpc_messages_with_encoding(&st.data, grpc_encoding) {
                Ok(m) => m,
                Err(e) => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoPut",
                        );
                    }
                    return send_grpc_error(w, stream_id, grpc_error_code_for_db(&e), &e.to_string());
                }
            };
            if raw_msgs.is_empty() {
                if !principal.can_write {
                    return send_grpc_error(
                        w,
                        stream_id,
                        GRPC_PERMISSION_DENIED,
                        "role lacks write privileges for Arrow Flight DoPut",
                    );
                }
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_INVALID_ARGUMENT,
                    "DoPut stream must contain at least one FlightData message",
                );
            }
            let mut frames = Vec::with_capacity(raw_msgs.len());
            for rm in &raw_msgs {
                match parse_flight_data(rm) {
                    Ok(fd) => frames.push(fd),
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            &e.to_string(),
                        );
                    }
                }
            }
            let Some(desc) = frames[0].descriptor.clone() else {
                if !principal.can_write {
                    return send_grpc_error(
                        w,
                        stream_id,
                        GRPC_PERMISSION_DENIED,
                        "role lacks write privileges for Arrow Flight DoPut",
                    );
                }
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_INVALID_ARGUMENT,
                    "first DoPut FlightData message must include flight_descriptor",
                );
            };

            // Dispatch on Any-wrapped Flight SQL command OR Direct PATH bulk ingest
            if !desc.cmd.is_empty() {
                let Some((type_url, val)) = parse_pb_any(&desc.cmd) else {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoPut",
                        );
                    }
                    return send_grpc_error(
                        w,
                        stream_id,
                        GRPC_INVALID_ARGUMENT,
                        "DoPut FlightDescriptor.cmd must be a google.protobuf.Any Flight SQL command",
                    );
                };
                let short = type_url.strip_prefix(TYPE_URL_PREFIX).unwrap_or(&type_url);
                match short {
                    // Bind parameter batches to a prepared SELECT query (allowed for read-only
                    // roles ONLY when the verified handle is a read-only SELECT owned by caller!)
                    "arrow.flight.protocol.sql.CommandPreparedStatementQuery" => {
                        let handle = match pb_find_bytes_field(&val, 1) {
                            Ok(h) if !h.is_empty() => h,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CommandPreparedStatementQuery missing prepared_statement_handle",
                                );
                            }
                        };
                        let stmt_id = match verify_flight_handle(
                            ticket_secret,
                            HANDLE_KIND_PREPARED,
                            &handle,
                            &owner_role,
                            &owner_tenant,
                        ) {
                            Ok(id) => id,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        // Pre-check handle ownership, read-only status, and write permission
                        // BEFORE allocating parameter rows so a read-only SELECT cannot be flooded.
                        let (entry_is_read_only, entry_param_count) = {
                            let Ok(mut guard) = flight_state.prepared.lock() else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INTERNAL,
                                    "prepared statement lock poisoned",
                                );
                            };
                            let now = Instant::now();
                            FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                            let Some(entry) = guard.get(&stmt_id) else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "prepared statement handle not found, closed, or expired",
                                );
                            };
                            if entry.owner_role != owner_role || entry.owner_tenant != owner_tenant {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "permission denied: prepared statement owner mismatch",
                                );
                            }
                            if !entry.is_read_only && !principal.can_write {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "role lacks write privileges for mutating prepared statement",
                                );
                            }
                            (entry.is_read_only, entry.param_count)
                        };
                        let (_schema, batches) = match decode_doput_flight_data_batches(&frames) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        let (max_param_rows, max_param_bytes) = if entry_is_read_only {
                            (1usize, MAX_PREPARED_QUERY_PARAM_BYTES)
                        } else {
                            (
                                MAX_FLIGHT_INGEST_ROWS,
                                MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES,
                            )
                        };
                        let (param_rows, bound_param_bytes) =
                            match batches_to_positional_param_rows_bounded(
                                &batches,
                                max_param_rows,
                                max_param_bytes,
                            ) {
                                Ok(r) => r,
                                Err(e) => {
                                    return send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    );
                                }
                            };
                        if entry_param_count > 0
                            && param_rows.iter().any(|r| r.len() < entry_param_count)
                        {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &format!(
                                    "bound parameter batch has fewer columns than required {entry_param_count}"
                                ),
                            );
                        }
                        {
                            let Ok(mut guard) = flight_state.prepared.lock() else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INTERNAL,
                                    "prepared statement lock poisoned",
                                );
                            };
                            let now = Instant::now();
                            FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                            let Some(existing) = guard.get(&stmt_id) else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "prepared statement handle not found, closed, or expired",
                                );
                            };
                            if existing.owner_role != owner_role
                                || existing.owner_tenant != owner_tenant
                            {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "permission denied: prepared statement owner mismatch",
                                );
                            }
                            let new_entry_bytes = existing
                                .sql_template
                                .len()
                                .saturating_add(existing.dataset_schema_ipc.len())
                                .saturating_add(bound_param_bytes);
                            let old_entry_bytes = existing.approx_bytes;
                            let global_bytes: usize = guard
                                .values()
                                .map(|e| e.approx_bytes)
                                .sum::<usize>()
                                .saturating_sub(old_entry_bytes)
                                .saturating_add(new_entry_bytes);
                            let role_bytes: usize = guard
                                .values()
                                .filter(|e| {
                                    e.owner_role == owner_role && e.owner_tenant == owner_tenant
                                })
                                .map(|e| e.approx_bytes)
                                .sum::<usize>()
                                .saturating_sub(old_entry_bytes)
                                .saturating_add(new_entry_bytes);
                            if global_bytes > MAX_PREPARED_STATEMENTS_TOTAL_BYTES
                                || role_bytes > MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES
                            {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_RESOURCE_EXHAUSTED,
                                    "prepared statement memory budget exceeded; close unused handles or reduce bound parameter size",
                                );
                            }
                            if let Some(entry) = guard.get_mut(&stmt_id) {
                                entry.bound_param_rows = param_rows;
                                entry.approx_bytes = new_entry_bytes;
                                entry.last_used_at = now;
                            }
                        }
                        let put_res = encode_do_put_prepared_result(&handle);
                        return send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None);
                    }

                    // All write/DML/DDL/Ingest commands strictly enforce Multi-Raft replica guard & `principal.can_write`!
                    "arrow.flight.protocol.sql.CommandStatementUpdate" => {
                        if db.is_multi_raft_replica_guard() {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_UNAVAILABLE,
                                "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader",
                            );
                        }
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight CommandStatementUpdate",
                            );
                        }
                        let (raw_sql, tx_id) = match parse_string_and_tx_id(&val) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                        let sql = raw_sql.trim();
                        if sql.is_empty() {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "CommandStatementUpdate.query must not be empty",
                            );
                        }
                        let tx_session = match tx_id {
                            Some(raw_tx) => match flight_state.resolve_tx_session(
                                db,
                                &raw_tx,
                                &owner_role,
                                &owner_tenant,
                            ) {
                                Ok(s) => Some(s),
                                Err(e) => {
                                    return send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    );
                                }
                            },
                            None => None,
                        };
                        // A statement update can also carry read SQL.
                        let res = super::with_query_permit(sql, || match tx_session.as_deref() {
                            Some(sid) => db.query_in_session(sql, resolved_role.as_deref(), sid),
                            None => db.query_stateless_as_role(sql, resolved_role.as_deref()),
                        });
                        match res {
                            Ok(qr) => {
                                let count = extract_affected_record_count(&qr);
                                let put_res = encode_do_put_update_result(count);
                                return send_grpc_response_messages(
                                    w,
                                    stream_id,
                                    &[put_res],
                                    GRPC_OK,
                                    None,
                                );
                            }
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        }
                    }

                    "arrow.flight.protocol.sql.CommandPreparedStatementUpdate" => {
                        if db.is_multi_raft_replica_guard() {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_UNAVAILABLE,
                                "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader",
                            );
                        }
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight CommandPreparedStatementUpdate",
                            );
                        }
                        let handle = match pb_find_bytes_field(&val, 1) {
                            Ok(h) if !h.is_empty() => h,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CommandPreparedStatementUpdate missing prepared_statement_handle",
                                );
                            }
                        };
                        let stmt_id = match verify_flight_handle(
                            ticket_secret,
                            HANDLE_KIND_PREPARED,
                            &handle,
                            &owner_role,
                            &owner_tenant,
                        ) {
                            Ok(id) => id,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        let (sql_template, param_count, prebound_rows, tx_session) = {
                            let Ok(mut guard) = flight_state.prepared.lock() else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INTERNAL,
                                    "prepared statement lock poisoned",
                                );
                            };
                            let now = Instant::now();
                            FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                            let Some(entry) = guard.get_mut(&stmt_id) else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "prepared statement handle not found, closed, or expired",
                                );
                            };
                            if entry.owner_role != owner_role || entry.owner_tenant != owner_tenant {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "permission denied: prepared statement owner mismatch",
                                );
                            }
                            entry.last_used_at = now;
                            (
                                entry.sql_template.clone(),
                                entry.param_count,
                                entry.bound_param_rows.clone(),
                                entry.tx_session.clone(),
                            )
                        };
                        let (_schema, batches) = match decode_doput_flight_data_batches(&frames) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        let stream_rows = match batches_to_positional_param_rows(&batches) {
                            Ok(r) => r,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        let exec_rows = if !stream_rows.is_empty() {
                            stream_rows
                        } else if !prebound_rows.is_empty() {
                            prebound_rows
                        } else if param_count == 0 {
                            vec![Vec::new()]
                        } else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &format!(
                                    "prepared update requires {param_count} parameter(s) in Arrow IPC RecordBatch"
                                ),
                            );
                        };
                        let mut total_affected = 0i64;
                        for row_params in &exec_rows {
                            let bound_sql = if param_count == 0 {
                                sql_template.clone()
                            } else {
                                match bind_arrow_params_to_sql(&sql_template, row_params) {
                                    Ok(s) => s,
                                    Err(e) => {
                                        return send_grpc_error(
                                            w,
                                            stream_id,
                                            grpc_error_code_for_db(&e),
                                            &e.to_string(),
                                        );
                                    }
                                }
                            };
                            let qr = super::with_query_permit(&bound_sql, || {
                                match tx_session.as_deref() {
                                    Some(sid) => db.query_in_session(&bound_sql, resolved_role.as_deref(), sid),
                                    None => db.query_stateless_as_role(&bound_sql, resolved_role.as_deref()),
                                }
                            });
                            match qr {
                                Ok(res) => {
                                    total_affected = total_affected
                                        .saturating_add(extract_affected_record_count(&res));
                                }
                                Err(e) => {
                                    return send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    );
                                }
                            }
                        }
                        let put_res = encode_do_put_update_result(total_affected);
                        return send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None);
                    }

                    "arrow.flight.protocol.sql.CommandStatementIngest" => {
                        if db.is_multi_raft_replica_guard() {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_UNAVAILABLE,
                                "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader",
                            );
                        }
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight CommandStatementIngest",
                            );
                        }
                        let (table_name, tx_id) = match parse_cmd_statement_ingest(&val) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                        let tx_session = match tx_id {
                            Some(raw_tx) => match flight_state.resolve_tx_session(
                                db,
                                &raw_tx,
                                &owner_role,
                                &owner_tenant,
                            ) {
                                Ok(s) => Some(s),
                                Err(e) => {
                                    return send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    );
                                }
                            },
                            None => None,
                        };
                        let (schema_opt, batches) = match decode_doput_flight_data_batches(&frames) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        let Some(schema) = schema_opt else {
                            let put_res = encode_do_put_update_result(0);
                            return send_grpc_response_messages(
                                w,
                                stream_id,
                                &[put_res],
                                GRPC_OK,
                                None,
                            );
                        };
                        match ingest_arrow_batches_into_table(
                            db,
                            &table_name,
                            &schema,
                            &batches,
                            resolved_role.as_deref(),
                            tx_session.as_deref(),
                        ) {
                            Ok(n) => {
                                let put_res = encode_do_put_update_result(n as i64);
                                return send_grpc_response_messages(
                                    w,
                                    stream_id,
                                    &[put_res],
                                    GRPC_OK,
                                    None,
                                );
                            }
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        }
                    }

                    other => {
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight DoPut",
                            );
                        }
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            &format!("unsupported Arrow Flight SQL DoPut command '{other}'"),
                        );
                    }
                }
            }

            // Direct High-Speed Arrow IPC Bulk Ingest via `FlightDescriptor::path` (e.g. `["spans"]` or `["table_name"]`)!
            if db.is_multi_raft_replica_guard() {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_UNAVAILABLE,
                    "multi-raft replica rejects direct external bulk ingest; route writes through the coordinator / Raft leader",
                );
            }
            if !principal.can_write {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_PERMISSION_DENIED,
                    "role lacks write privileges for Arrow Flight DoPut bulk ingest",
                );
            }
            let table_name = match flight_table_path(&desc.path, true) {
                Ok(name) => name,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let (schema_opt, batches) = match decode_doput_flight_data_batches(&frames) {
                Ok(v) => v,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let Some(schema) = schema_opt else {
                let put_res = encode_do_put_update_result(0);
                return send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None);
            };
            match ingest_arrow_batches_into_table(
                db,
                &table_name,
                &schema,
                &batches,
                resolved_role.as_deref(),
                None,
            ) {
                Ok(n) => {
                    let put_res = encode_do_put_update_result(n as i64);
                    send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None)
                }
                Err(e) => send_grpc_error(
                    w,
                    stream_id,
                    grpc_error_code_for_db(&e),
                    &e.to_string(),
                ),
            }
        }

        // 10. Apache Arrow Flight / Flight SQL: DoAction
        //     Supports:
        //     - `CreatePreparedStatement` (`ActionCreatePreparedStatementRequest` -> `ActionCreatePreparedStatementResult`)
        //     - `ClosePreparedStatement` (`ActionClosePreparedStatementRequest`)
        //     - `CancelFlightInfo` / `CancelQuery` (`CancelFlightInfoRequest` -> `CancelFlightInfoResult`)
        //     - `BeginTransaction` / `EndTransaction` (session ACID tx handles with strict RBAC)
        "/arrow.flight.protocol.FlightService/DoAction" => {
            let msg = match unpack_grpc_message_with_encoding(&st.data, grpc_encoding) {
                Ok(m) => m,
                Err(e) => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoAction",
                        );
                    }
                    return send_grpc_error(w, stream_id, grpc_error_code_for_db(&e), &e.to_string());
                }
            };
            let (action_type, action_body) = match parse_action(&msg) {
                Ok(v) => v,
                Err(e) => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoAction",
                        );
                    }
                    return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string());
                }
            };

            match action_type.as_str() {
                "CreatePreparedStatement" => {
                    let inner = match unwrap_any_or_raw(
                        &action_body,
                        "arrow.flight.protocol.sql.ActionCreatePreparedStatementRequest",
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let (raw_sql, raw_tx) = match parse_string_and_tx_id(&inner) {
                        Ok(v) => v,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let raw_sql = raw_sql.trim();
                    if raw_sql.is_empty() {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            "ActionCreatePreparedStatementRequest.query must not be empty",
                        );
                    }
                    let (normalized_sql, param_count) =
                        match normalize_flight_sql_placeholders(raw_sql) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                    let mut parsed_stmt =
                        match parse_and_validate_prepared_sql(&normalized_sql, param_count) {
                            Ok(s) => s,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                    let is_read_only = is_readonly_statement(&parsed_stmt);
                    if !is_read_only && db.is_multi_raft_replica_guard() {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_UNAVAILABLE,
                            "multi-raft replica rejects direct external writes; route writes through the coordinator / Raft leader",
                        );
                    }
                    if !is_read_only && !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges to prepare DML/DDL statement",
                        );
                    }
                    let tx_session = match raw_tx {
                        Some(tx_bytes) => match flight_state.resolve_tx_session(
                            db,
                            &tx_bytes,
                            &owner_role,
                            &owner_tenant,
                        ) {
                            Ok(s) => Some(s),
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        },
                        None => None,
                    };
                    let (dataset_schema_ipc, parameter_schema_ipc) = match infer_prepared_schemas(
                        db,
                        &mut parsed_stmt,
                        &normalized_sql,
                        param_count,
                        resolved_role.as_deref(),
                        is_admin,
                        caller_tenant.as_deref(),
                        tx_session.as_deref(),
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    };

                    let stmt_id = flight_state.alloc_id();
                    {
                        let Ok(mut guard) = flight_state.prepared.lock() else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "prepared statement map poisoned",
                            );
                        };
                        let now = Instant::now();
                        FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                        let new_entry_bytes = normalized_sql
                            .len()
                            .saturating_add(dataset_schema_ipc.len());
                        let (role_count, role_bytes) = guard
                            .values()
                            .filter(|e| {
                                e.owner_role == owner_role && e.owner_tenant == owner_tenant
                            })
                            .fold((0usize, 0usize), |(c, b), e| {
                                (c + 1, b.saturating_add(e.approx_bytes))
                            });
                        let global_bytes: usize = guard.values().map(|e| e.approx_bytes).sum();
                        if guard.len() >= MAX_PREPARED_STATEMENTS_GLOBAL
                            || role_count >= MAX_PREPARED_STATEMENTS_PER_ROLE
                            || global_bytes.saturating_add(new_entry_bytes)
                                > MAX_PREPARED_STATEMENTS_TOTAL_BYTES
                            || role_bytes.saturating_add(new_entry_bytes)
                                > MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES
                        {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_RESOURCE_EXHAUSTED,
                                "prepared statement handle or memory capacity exceeded; close unused handles",
                            );
                        }
                        guard.insert(
                            stmt_id,
                            PreparedStmtEntry {
                                sql_template: normalized_sql,
                                is_read_only,
                                param_count,
                                owner_role: owner_role.clone(),
                                owner_tenant: owner_tenant.clone(),
                                tx_session,
                                dataset_schema_ipc: dataset_schema_ipc.clone(),
                                bound_param_rows: Vec::new(),
                                approx_bytes: new_entry_bytes,
                                created_at: now,
                                last_used_at: now,
                            },
                        );
                    }

                    let handle = sign_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_PREPARED,
                        &owner_role,
                        &owner_tenant,
                        stmt_id,
                    );
                    let mut res_pw = ProtoWriter::new();
                    res_pw.write_bytes(1, &handle);
                    if !dataset_schema_ipc.is_empty() {
                        res_pw.write_bytes(2, &dataset_schema_ipc);
                    }
                    if !parameter_schema_ipc.is_empty() {
                        res_pw.write_bytes(3, &parameter_schema_ipc);
                    }
                    let any_res = encode_pb_any(
                        FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES,
                        &res_pw.into_bytes(),
                    );
                    let mut flight_res = ProtoWriter::new();
                    flight_res.write_bytes(1, &any_res);
                    send_grpc_response_messages(
                        w,
                        stream_id,
                        &[flight_res.into_bytes()],
                        GRPC_OK,
                        None,
                    )
                }

                "ClosePreparedStatement" => {
                    let inner = match unwrap_any_or_raw(
                        &action_body,
                        "arrow.flight.protocol.sql.ActionClosePreparedStatementRequest",
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let handle = match pb_find_bytes_field(&inner, 1) {
                        Ok(h) if !h.is_empty() => h,
                        _ => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "ActionClosePreparedStatementRequest missing prepared_statement_handle",
                            );
                        }
                    };
                    let stmt_id = match verify_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_PREPARED,
                        &handle,
                        &owner_role,
                        &owner_tenant,
                    ) {
                        Ok(id) => id,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    };
                    if let Ok(mut guard) = flight_state.prepared.lock() {
                        FlightSqlSessionState::retain_prepared_locked(&mut guard, Instant::now());
                        if let Some(existing) = guard.get(&stmt_id)
                            && (existing.owner_role != owner_role
                                || existing.owner_tenant != owner_tenant)
                        {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "permission denied: cannot close another owner's prepared statement",
                            );
                        }
                        guard.remove(&stmt_id);
                    }
                    send_grpc_response_messages(w, stream_id, &[], GRPC_OK, None)
                }

                "CancelFlightInfo" | "CancelQuery" => {
                    let is_legacy = action_type == "CancelQuery";
                    let info_bytes = if is_legacy {
                        let inner = match unwrap_any_or_raw(
                            &action_body,
                            "arrow.flight.protocol.sql.ActionCancelQueryRequest",
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                        match pb_find_bytes_field(&inner, 1) {
                            Ok(b) if !b.is_empty() => b,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CancelQuery request missing FlightInfo bytes",
                                );
                            }
                        }
                    } else {
                        match pb_find_bytes_field(&action_body, 1) {
                            Ok(b) if !b.is_empty() => b,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CancelFlightInfoRequest missing FlightInfo field",
                                );
                            }
                        }
                    };
                    let tickets = match extract_tickets_from_flight_info(&info_bytes) {
                        Ok(t) if !t.is_empty() => t,
                        Ok(_) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "CancelFlightInfo FlightInfo contains no endpoint tickets",
                            );
                        }
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    // Require server-signed TFS1 tickets AND verify (owner_role, owner_tenant)
                    // BEFORE cancelling or touching any partition snapshot!
                    let mut validated_cmds = Vec::with_capacity(tickets.len());
                    for tk in &tickets {
                        match decode_flight_ticket(
                            ticket_secret,
                            tk,
                            &owner_role,
                            &owner_tenant,
                            true,
                        ) {
                            Ok(cmd) => validated_cmds.push((tk, cmd)),
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        }
                    }
                    for (tk, cmd) in validated_cmds {
                        flight_state.mark_ticket_cancelled(&owner_role, &owner_tenant, tk);
                        flight_state.remove_single_ticket_result(&owner_role, &owner_tenant, tk);
                        if let FlightCommand::PartitionedQuery { snapshot_id, .. } = cmd
                            && snapshot_id != 0
                        {
                            flight_state.remove_partition_snapshot(
                                snapshot_id,
                                &owner_role,
                                &owner_tenant,
                            );
                        }
                    }
                    let mut cancel_res = ProtoWriter::new();
                    cancel_res.write_varint(1, 1); // CANCEL_STATUS_CANCELLED / CANCEL_RESULT_CANCELLED = 1
                    let body = if is_legacy {
                        encode_pb_any(FLIGHT_SQL_ACTION_CANCEL_QUERY_RES, &cancel_res.into_bytes())
                    } else {
                        cancel_res.into_bytes()
                    };
                    let mut flight_res = ProtoWriter::new();
                    flight_res.write_bytes(1, &body);
                    send_grpc_response_messages(
                        w,
                        stream_id,
                        &[flight_res.into_bytes()],
                        GRPC_OK,
                        None,
                    )
                }

                "BeginTransaction" => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight BeginTransaction",
                        );
                    }
                    let tx_id = flight_state.alloc_id();
                    let session_id = format!("flight-tx-{tx_id}");
                    // Purge expired abandoned transactions cleanly before allocating!
                    let (expired_sessions, limit_exceeded) = {
                        let Ok(mut guard) = flight_state.transactions.lock() else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "Flight transaction lock poisoned",
                            );
                        };
                        let now = Instant::now();
                        let mut expired = Vec::new();
                        guard.retain(|_, e| {
                            if now.saturating_duration_since(e.created_at) > FLIGHT_TRANSACTION_TTL
                            {
                                expired.push(e.session_id.clone());
                                false
                            } else {
                                true
                            }
                        });
                        let role_txs = guard
                            .values()
                            .filter(|e| {
                                e.owner_role == owner_role && e.owner_tenant == owner_tenant
                            })
                            .count();
                        let exceeded = guard.len() >= MAX_FLIGHT_TRANSACTIONS_GLOBAL
                            || role_txs >= MAX_FLIGHT_TRANSACTIONS_PER_ROLE;
                        (expired, exceeded)
                    };
                    for exp_sid in expired_sessions {
                        db.expire_tx_in(&exp_sid);
                    }
                    if limit_exceeded {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_RESOURCE_EXHAUSTED,
                            "maximum active Arrow Flight SQL transactions exceeded",
                        );
                    }

                    if let Err(e) =
                        db.begin_tx_in_with_ttl(&session_id, false, FLIGHT_TRANSACTION_TTL)
                    {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                    {
                        let Ok(mut guard) = flight_state.transactions.lock() else {
                            let _ = db.query_in_session(
                                "ROLLBACK",
                                resolved_role.as_deref(),
                                &session_id,
                            );
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "Flight transaction lock poisoned",
                            );
                        };
                        guard.insert(
                            tx_id,
                            FlightTxEntry {
                                session_id,
                                owner_role: owner_role.clone(),
                                owner_tenant: owner_tenant.clone(),
                                created_at: Instant::now(),
                            },
                        );
                    }
                    let tx_handle = sign_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_TRANSACTION,
                        &owner_role,
                        &owner_tenant,
                        tx_id,
                    );
                    let mut res_pw = ProtoWriter::new();
                    res_pw.write_bytes(1, &tx_handle);
                    let any_res = encode_pb_any(
                        FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_RES,
                        &res_pw.into_bytes(),
                    );
                    let mut flight_res = ProtoWriter::new();
                    flight_res.write_bytes(1, &any_res);
                    send_grpc_response_messages(
                        w,
                        stream_id,
                        &[flight_res.into_bytes()],
                        GRPC_OK,
                        None,
                    )
                }

                "EndTransaction" => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight EndTransaction",
                        );
                    }
                    let inner = match unwrap_any_or_raw(
                        &action_body,
                        "arrow.flight.protocol.sql.ActionEndTransactionRequest",
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let (raw_tx, end_action) = match parse_end_transaction_req(&inner) {
                        Ok(v) => v,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let tx_id = match verify_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_TRANSACTION,
                        &raw_tx,
                        &owner_role,
                        &owner_tenant,
                    ) {
                        Ok(id) => id,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    };
                    let sql_cmd = match end_action {
                        1 => "COMMIT",
                        2 => "ROLLBACK",
                        _ => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "ActionEndTransactionRequest.action must be COMMIT (1) or ROLLBACK (2)",
                            );
                        }
                    };
                    let (expired_sessions, entry) = {
                        let Ok(mut guard) = flight_state.transactions.lock() else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "Flight transaction lock poisoned",
                            );
                        };
                        let now = Instant::now();
                        let mut expired = Vec::new();
                        guard.retain(|_, e| {
                            if now.saturating_duration_since(e.created_at) > FLIGHT_TRANSACTION_TTL
                            {
                                expired.push(e.session_id.clone());
                                false
                            } else {
                                true
                            }
                        });
                        let removed = match guard.get(&tx_id) {
                            Some(e)
                                if e.owner_role == owner_role && e.owner_tenant == owner_tenant =>
                            {
                                Ok(guard.remove(&tx_id))
                            }
                            Some(_) => Err(()),
                            None => Ok(None),
                        };
                        (expired, removed)
                    };
                    for exp_sid in expired_sessions {
                        db.expire_tx_in(&exp_sid);
                    }
                    let Ok(entry) = entry else {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "permission denied: Flight SQL transaction owner mismatch",
                        );
                    };
                    let Some(tx) = entry else {
                        let expired_sid = format!("flight-tx-{tx_id}");
                        if db.is_tx_session_expired(&expired_sid) {
                            return match end_action {
                                1 => match db.query_in_session(
                                    "COMMIT",
                                    resolved_role.as_deref(),
                                    &expired_sid,
                                ) {
                                    Ok(_) => send_grpc_error(
                                        w,
                                        stream_id,
                                        GRPC_INVALID_ARGUMENT,
                                        "SQLSTATE 25P02: transaction expired and was rolled back; execute ROLLBACK to reset session",
                                    ),
                                    Err(e) => send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    ),
                                },
                                2 => match db.query_in_session(
                                    "ROLLBACK",
                                    resolved_role.as_deref(),
                                    &expired_sid,
                                ) {
                                    Ok(_) => send_grpc_response_messages(
                                        w,
                                        stream_id,
                                        &[],
                                        GRPC_OK,
                                        None,
                                    ),
                                    Err(e) => send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    ),
                                },
                                _ => unreachable!(),
                            };
                        }
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            "Flight SQL transaction_id not found or already closed",
                        );
                    };
                    match db.query_in_session(sql_cmd, resolved_role.as_deref(), &tx.session_id) {
                        Ok(_) => send_grpc_response_messages(w, stream_id, &[], GRPC_OK, None),
                        Err(e) => send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        ),
                    }
                }

                other => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoAction",
                        );
                    }
                    send_grpc_error(
                        w,
                        stream_id,
                        GRPC_UNIMPLEMENTED,
                        &format!("unsupported Arrow Flight action '{other}'"),
                    )
                }
            }
        }

        // 11. Apache Arrow Flight: ListActions
        "/arrow.flight.protocol.FlightService/ListActions" => {
            let actions = [
                (
                    "CreatePreparedStatement",
                    "Create a prepared SQL statement and return opaque handle + Arrow schemas",
                ),
                (
                    "ClosePreparedStatement",
                    "Close and evict a prepared SQL statement handle",
                ),
                (
                    "CancelFlightInfo",
                    "Validate and cancel an in-flight Arrow Flight query",
                ),
                (
                    "BeginTransaction",
                    "Begin an isolated Arrow Flight SQL ACID transaction",
                ),
                (
                    "EndTransaction",
                    "Commit or rollback an Arrow Flight SQL ACID transaction",
                ),
            ];
            let mut msgs = Vec::with_capacity(actions.len());
            for (ty, desc) in actions {
                let mut pw = ProtoWriter::new();
                pw.write_string(1, ty);
                pw.write_string(2, desc);
                msgs.push(pw.into_bytes());
            }
            send_grpc_response_messages(w, stream_id, &msgs, GRPC_OK, None)
        }

        _ => send_grpc_error(
            w,
            stream_id,
            GRPC_UNIMPLEMENTED,
            &format!("unknown gRPC method '{path}'"),
        ),
    }
}

// ── Minimal RFC 7541 HPACK Encoder & Decoder (Static + Dynamic Table + Huffman) ──────────────────

fn percent_encode_grpc_msg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if (0x20..=0x7e).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hpack_encode_indexed_status_200(out: &mut Vec<u8>) {
    out.push(0x88); // RFC 7541 static index 8 = `:status: 200`
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00); // Literal Header Field without Indexing — New Name
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn hpack_static_entry(idx: usize) -> Option<(&'static str, &'static str)> {
    match idx {
        1 => Some((":authority", "")),
        2 => Some((":method", "GET")),
        3 => Some((":method", "POST")),
        4 => Some((":path", "/")),
        5 => Some((":path", "/index.html")),
        6 => Some((":scheme", "http")),
        7 => Some((":scheme", "https")),
        8 => Some((":status", "200")),
        15 => Some(("accept-charset", "")),
        16 => Some(("accept-encoding", "gzip, deflate")),
        19 => Some(("accept", "")),
        23 => Some(("authorization", "")),
        28 => Some(("content-length", "")),
        31 => Some(("content-type", "")),
        38 => Some(("host", "")),
        57 => Some(("te", "")),
        58 => Some(("user-agent", "")),
        _ => None,
    }
}

fn hpack_lookup(idx: usize, dyn_table: &[(String, String)]) -> Option<(String, String)> {
    if idx == 0 {
        return None;
    }
    if idx <= 61 {
        hpack_static_entry(idx).map(|(k, v)| (k.to_string(), v.to_string()))
    } else {
        dyn_table.get(idx - 62).cloned()
    }
}

fn hpack_decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (data[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift > 28 {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val = val.checked_add(((b & 0x7f) as usize) << shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn hpack_decode_string(data: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= data.len() {
        return None;
    }
    let huffman = (data[*pos] & 0x80) != 0;
    let len = hpack_decode_int(data, pos, 7)?;
    if *pos + len > data.len() {
        return None;
    }
    let raw = &data[*pos..*pos + len];
    *pos += len;
    if huffman {
        let decoded = hpack_huffman_decode(raw)?;
        String::from_utf8(decoded).ok()
    } else {
        String::from_utf8(raw.to_vec()).ok()
    }
}

fn decode_hpack_block(
    data: &[u8],
    dyn_table: &mut Vec<(String, String)>,
    out: &mut HashMap<String, String>,
) {
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            // Indexed Header Field
            let Some(idx) = hpack_decode_int(data, &mut pos, 7) else {
                break;
            };
            if let Some((k, v)) = hpack_lookup(idx, dyn_table) {
                out.insert(k.to_ascii_lowercase(), v);
            }
        } else if (b & 0x40) != 0 {
            // Literal Header Field with Incremental Indexing
            let Some(idx) = hpack_decode_int(data, &mut pos, 6) else {
                break;
            };
            let name = if idx == 0 {
                let Some(n) = hpack_decode_string(data, &mut pos) else {
                    break;
                };
                n
            } else {
                hpack_lookup(idx, dyn_table).map(|(k, _)| k).unwrap_or_default()
            };
            let Some(val) = hpack_decode_string(data, &mut pos) else {
                break;
            };
            let low = name.to_ascii_lowercase();
            // RFC 7541 §4.1 strict aggregate-byte bound (4,096 B max; each entry = name + val + 32 B)
            const HPACK_MAX_TABLE_BYTES: usize = 4_096;
            let entry_bytes = low.len().saturating_add(val.len()).saturating_add(32);
            if entry_bytes <= HPACK_MAX_TABLE_BYTES {
                dyn_table.insert(0, (low.clone(), val.clone()));
                let mut total_bytes: usize = dyn_table
                    .iter()
                    .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(32))
                    .sum();
                while total_bytes > HPACK_MAX_TABLE_BYTES || dyn_table.len() > 64 {
                    if let Some((ek, ev)) = dyn_table.pop() {
                        total_bytes = total_bytes.saturating_sub(
                            ek.len().saturating_add(ev.len()).saturating_add(32),
                        );
                    } else {
                        break;
                    }
                }
            } else {
                dyn_table.clear();
            }
            out.insert(low, val);
        } else if (b & 0x20) != 0 {
            // Dynamic Table Size Update
            if hpack_decode_int(data, &mut pos, 5).is_none() {
                break;
            }
        } else {
            // Literal without Indexing / Never Indexed
            let Some(idx) = hpack_decode_int(data, &mut pos, 4) else {
                break;
            };
            let name = if idx == 0 {
                let Some(n) = hpack_decode_string(data, &mut pos) else {
                    break;
                };
                n
            } else {
                hpack_lookup(idx, dyn_table).map(|(k, _)| k).unwrap_or_default()
            };
            let Some(val) = hpack_decode_string(data, &mut pos) else {
                break;
            };
            out.insert(name.to_ascii_lowercase(), val);
        }
    }
}

/// Complete RFC 7541 Appendix B Huffman table for printable ASCII + path/header bytes (`0..=127`).
const HPACK_HUFFMAN_ASCII: [(u32, u8); 128] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
];

fn hpack_huffman_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut acc: u64 = 0;
    let mut nbits: u8 = 0;
    for &byte in input {
        // Max valid RFC 7541 Huffman code length is 30 bits; guard accumulator against u64 shift overflow!
        if nbits >= 30 {
            return None;
        }
        acc = (acc << 8) | (byte as u64);
        nbits += 8;
        loop {
            let mut matched = false;
            for (sym, &(code, clen)) in HPACK_HUFFMAN_ASCII.iter().enumerate() {
                if nbits >= clen {
                    let shift = nbits - clen;
                    let top = ((acc >> shift) & ((1u64 << clen) - 1)) as u32;
                    if top == code {
                        out.push(sym as u8);
                        nbits -= clen;
                        acc &= if nbits == 0 { 0 } else { (1u64 << nbits) - 1 };
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
        }
        // If >= 30 bits remain unmatched (e.g., illegal EOS / repeated 0xFF / unsupported symbol), fail cleanly!
        if nbits >= 30 {
            return None;
        }
    }
    // Remaining padding bits must be <= 7 all-ones EOS prefix
    if nbits > 7 || (nbits > 0 && acc != (1u64 << nbits) - 1) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DbConfig;
    use crate::model::ids::now_unix_nanos;

    /// A pre-auth gate connection's descriptor budget share moves with its socket to the worker
    /// handoff, and a gate connection dropped before handoff gives its share back.
    #[test]
    fn pre_auth_connection_carries_its_descriptor_permit_to_the_worker() {
        let budget: &'static crate::server::FdBudget =
            Box::leak(Box::new(crate::server::FdBudget::new(1_024)));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _client_a = std::net::TcpStream::connect(addr).unwrap();
        let (server_a, peer_a) = listener.accept().unwrap();
        let _client_b = std::net::TcpStream::connect(addr).unwrap();
        let (server_b, peer_b) = listener.accept().unwrap();
        let gate_conn = |s: std::net::TcpStream, ip: std::net::IpAddr| {
            let mut conn = PreAuthH2Conn::new(
                PreAuthTransport::Plain(s),
                ip,
                Duration::from_secs(5),
                Duration::from_secs(5),
                false,
            );
            conn.fd_permit = Some(budget.try_acquire().expect("descriptor permit"));
            conn
        };
        let handed = gate_conn(server_a, peer_a.ip());
        let dropped = gate_conn(server_b, peer_b.ip());
        assert_eq!(budget.in_use(), 2);

        drop(dropped);
        assert_eq!(budget.in_use(), 1, "a dropped gate connection gives its share back");

        let handoff = handed.into_handoff(false, None).expect("plain handoff");
        assert!(handoff.fd_permit.is_some());
        assert_eq!(budget.in_use(), 1, "the worker holds the share while it serves the connection");
        drop(handoff);
        assert_eq!(budget.in_use(), 0);
    }

    #[test]
    fn tra118_flight_metadata_like_honours_advertised_backslash_escape() {
        assert!(sql_like_match("a_b", "a\\_b"));
        assert!(!sql_like_match("axb", "a\\_b"));
        assert!(sql_like_match("axb", "a_b"));
        assert!(sql_like_match("100%", "100\\%"));
        assert!(!sql_like_match("1000", "100\\%"));
        assert!(sql_like_match("a\\b", "a\\\\b"));
        assert!(sql_like_match("spans", "sp%"));
    }

    #[test]
    fn tra50_full_gate_evicts_heaviest_peers_oldest_never_an_unpolled_newcomer() {
        fn counts_of(
            gate: &[(std::net::IpAddr, Instant, bool)],
        ) -> HashMap<std::net::IpAddr, usize> {
            let mut counts = HashMap::new();
            for (ip, _, _) in gate {
                *counts.entry(*ip).or_insert(0usize) += 1;
            }
            counts
        }
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let lo = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let a = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 1));
        let b = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));
        let c = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 3));

        // 1. One peer (loopback): flood sockets whose preface was read long ago, then a valid
        //    client accepted in the current pass that the poll pass has not reached yet. The
        //    oldest flood socket goes. The old policy ranked "preface not read" first and so
        //    evicted the newcomer.
        let gate = [
            (lo, at(0), false),
            (lo, at(1), false),
            (lo, at(2), false),
            (lo, at(900), false),
        ];
        assert_eq!(
            pick_pre_auth_eviction(gate.iter().copied(), &counts_of(&gate)),
            Some(0)
        );

        // 2. The peer holding the most slots sheds its oldest entry first, even when another
        //    peer's entry is older. A single-connection newcomer from a third peer is untouched.
        let gate = [
            (b, at(0), false),
            (a, at(5), false),
            (a, at(6), false),
            (a, at(7), false),
            (c, at(900), false),
        ];
        assert_eq!(
            pick_pre_auth_eviction(gate.iter().copied(), &counts_of(&gate)),
            Some(1)
        );

        // 3. Pre-authenticated entries are never evicted. With nothing else left the caller
        //    refuses the newcomer instead.
        let gate = [(a, at(0), true), (a, at(1), false), (b, at(2), false)];
        assert_eq!(
            pick_pre_auth_eviction(gate.iter().copied(), &counts_of(&gate)),
            Some(1)
        );
        let gate = [(a, at(0), true), (b, at(1), true)];
        assert_eq!(
            pick_pre_auth_eviction(gate.iter().copied(), &counts_of(&gate)),
            None
        );
    }

    fn send_h2_unary_grpc(addr: &str, path: &str, proto: &[u8], api_key: Option<&str>) -> (u32, Vec<Vec<u8>>) {
        let (status, msgs, _) = send_h2_unary_grpc_with_headers(addr, path, proto, api_key);
        (status, msgs)
    }

    /// [`send_h2_unary_grpc`] that also returns the decoded response headers and trailers.
    fn send_h2_unary_grpc_with_headers(
        addr: &str,
        path: &str,
        proto: &[u8],
        api_key: Option<&str>,
    ) -> (u32, Vec<Vec<u8>>, HashMap<String, String>) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(H2_PREFACE).unwrap();
        write_h2_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();

        let mut hdrs = Vec::new();
        hpack_encode_literal(&mut hdrs, ":method", "POST");
        hpack_encode_literal(&mut hdrs, ":scheme", "http");
        hpack_encode_literal(&mut hdrs, ":path", path);
        hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
        if let Some(k) = api_key {
            hpack_encode_literal(&mut hdrs, "authorization", &format!("Bearer {k}"));
        }
        write_h2_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
        let framed = pack_grpc_message(proto);
        write_h2_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &framed).unwrap();
        s.flush().unwrap();

        let mut dyn_t = Vec::new();
        let mut resp_hdrs = HashMap::new();
        let mut resp_data = Vec::new();
        while let Ok(Some((ftype, flags, sid, payload))) = read_h2_frame(&mut s) {
            if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
                let _ = write_h2_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                let _ = s.flush();
            } else if sid == 1 && ftype == FRAME_HEADERS {
                decode_hpack_block(&payload, &mut dyn_t, &mut resp_hdrs);
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            } else if sid == 1 && ftype == FRAME_DATA {
                resp_data.extend_from_slice(&payload);
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
        }
        let status = resp_hdrs
            .get("grpc-status")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(99);
        let mut msgs = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= resp_data.len() {
            let mlen = u32::from_be_bytes(resp_data[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if pos + 5 + mlen > resp_data.len() {
                break;
            }
            msgs.push(resp_data[pos + 5..pos + 5 + mlen].to_vec());
            pos += 5 + mlen;
        }
        (status, msgs, resp_hdrs)
    }

    #[test]
    fn otlp_grpc_genai_parts_have_distinct_heads_and_searchable_text() {
        use crate::model::ids::{SpanId, TraceId};

        let dir = std::env::temp_dir().join(format!("grpc_parts_{}", now_unix_nanos()));
        let db = TrajectDb::open_path(&dir).expect("open database");
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))
            .expect("start gRPC server");
        let mut heads = Vec::new();
        for (i, prompt) in ["Explain photosynthesis", "Explain gravity"].into_iter().enumerate() {
            let tid = TraceId::new_random();
            let mut value = ProtoWriter::new();
            value.write_string(1, &format!(
                r#"[{{"role":"user","parts":[{{"type":"text","content":"{prompt}"}}]}}]"#
            ));
            let mut kv = ProtoWriter::new();
            kv.write_string(1, "gen_ai.input.messages");
            kv.write_message(2, &value.buf);
            let mut span = ProtoWriter::new();
            span.write_bytes(1, &tid.0);
            span.write_bytes(2, &SpanId::new_random().0);
            span.write_string(5, &format!("chat_{i}"));
            span.write_fixed64(7, 1_700_000_000_000_000_000);
            span.write_fixed64(8, 1_700_000_000_100_000_000);
            span.write_message(9, &kv.buf);
            let mut scope = ProtoWriter::new();
            scope.write_message(2, &span.buf);
            let mut resource = ProtoWriter::new();
            resource.write_message(2, &scope.buf);
            let mut request = ProtoWriter::new();
            request.write_message(1, &resource.buf);
            let (status, _) = send_h2_unary_grpc(
                &srv.addr,
                "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
                &request.buf,
                None,
            );
            assert_eq!(status, GRPC_OK);
            let spans = db.get_trace_spans_hydrated(&tid).expect("hydrate trace");
            assert_eq!(spans[0].input_messages[0].content, prompt);
            heads.push(spans[0].context_dag_head.expect("message head"));
            let result = db.query(&format!("SELECT input_text FROM spans WHERE name = 'chat_{i}'"))
                .expect("select input text");
            assert_eq!(result.rows, vec![vec![JsonValue::String(prompt.into())]]);
        }
        assert_ne!(heads[0], heads[1]);
        srv.stop();
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_otlp_ingest_error_codes() {
        let cases = [
            (DbError::Storage("WAL commit failed".into()), 14),
            (DbError::Io(std::io::ErrorKind::ConnectionReset.into()), 14),
            (DbError::Http("upstream unavailable".into()), 14),
            (DbError::LockPoisoned("write lock".into()), 14),
            (DbError::StorageFull("disk full".into()), 14),
            (DbError::ResourceExhausted("retry buffer full".into()), 14),
            (DbError::Timeout("commit".into()), 4),
            (DbError::QueryCancelled("client cancel".into()), 1),
            (DbError::InvalidArgument("bad span".into()), 3),
            (DbError::Json("bad JSON".into()), 3),
            (DbError::Protobuf("truncated".into()), 3),
            (DbError::QueryParse("syntax".into()), 3),
            (DbError::PermissionDenied("write denied".into()), 7),
            (DbError::PayloadTooLarge("oversized".into()), 8),
            (DbError::Conflict("write conflict".into()), 10),
            (DbError::Corruption("bad checksum".into()), 13),
            (DbError::Codec("encoding failed".into()), 13),
            (DbError::QueryExec("role lookup failed".into()), 13),
            (DbError::NotFound("role missing".into()), 13),
            (DbError::unavailable("wal_sync_failed", 10_000, true, "fsync failed"), 14),
            (DbError::unavailable("manifest_corrupt", 30_000, false, "bad manifest"), 14),
        ];
        for (err, expected) in cases {
            assert_eq!(otlp_ingest_error_code(&err), expected, "{err}");
        }
    }

    /// Only `UNAVAILABLE` carries a retry delay; size limits, request errors and corruption
    /// never do, so exporters drop them instead of resending forever.
    #[test]
    fn otlp_retry_delay_only_on_unavailable() {
        let cases = [
            (DbError::ResourceExhausted("retry buffer full".into()), Some(1_000)),
            (DbError::Storage("PUT failed".into()), Some(1_000)),
            (DbError::Io(std::io::ErrorKind::ConnectionReset.into()), Some(1_000)),
            (DbError::unavailable("manifest_corrupt", 30_000, false, "bad manifest"), Some(30_000)),
            (DbError::unavailable("wal_sync_failed", 10_000, true, "fsync failed"), Some(10_000)),
            (DbError::PayloadTooLarge("oversized".into()), None),
            (DbError::InvalidArgument("bad span".into()), None),
            (DbError::Corruption("bad checksum".into()), None),
            (DbError::Codec("encoding failed".into()), None),
            (DbError::Timeout("commit".into()), None),
        ];
        for (err, delay_ms) in cases {
            assert_eq!(
                otlp_ingest_retry_delay(&err),
                delay_ms.map(Duration::from_millis),
                "{err}"
            );
        }
    }

    /// Decode a `grpc-status-details-bin` value into `(code, message, RetryInfo delay)`.
    fn decode_retry_info_details(value: &str) -> Result<(u64, String, Duration)> {
        let mut padded = value.to_string();
        while !padded.len().is_multiple_of(4) {
            padded.push('=');
        }
        let status = base64_decode_bounded(&padded, 64 * 1024)?;
        let (mut code, mut message, mut any) = (0u64, String::new(), Vec::new());
        let mut r = ProtoReader::new(&status);
        while let Some((field, wire)) = r.read_tag()? {
            match field {
                1 => code = r.read_varint()?,
                2 => message = String::from_utf8_lossy(r.read_bytes()?).into_owned(),
                3 => any = r.read_bytes()?.to_vec(),
                _ => r.skip(wire)?,
            }
        }
        let (mut type_url, mut retry_info) = (String::new(), Vec::new());
        let mut r = ProtoReader::new(&any);
        while let Some((field, wire)) = r.read_tag()? {
            match field {
                1 => type_url = String::from_utf8_lossy(r.read_bytes()?).into_owned(),
                2 => retry_info = r.read_bytes()?.to_vec(),
                _ => r.skip(wire)?,
            }
        }
        assert_eq!(type_url, GRPC_RETRY_INFO_TYPE_URL);
        let mut duration = Vec::new();
        let mut r = ProtoReader::new(&retry_info);
        while let Some((field, wire)) = r.read_tag()? {
            if field == 1 {
                duration = r.read_bytes()?.to_vec();
            } else {
                r.skip(wire)?;
            }
        }
        let (mut secs, mut nanos) = (0u64, 0u64);
        let mut r = ProtoReader::new(&duration);
        while let Some((field, wire)) = r.read_tag()? {
            match field {
                1 => secs = r.read_varint()?,
                2 => nanos = r.read_varint()?,
                _ => r.skip(wire)?,
            }
        }
        Ok((code, message, Duration::new(secs, nanos as u32)))
    }

    #[test]
    fn grpc_status_details_round_trip_retry_info() -> Result<()> {
        let details = encode_grpc_status_with_retry_info(14, "retry later", Duration::from_millis(2_500));
        let encoded = base64_encode(&details);
        let (code, message, delay) = decode_retry_info_details(encoded.trim_end_matches('='))?;
        assert_eq!((code, message.as_str(), delay), (14, "retry later", Duration::from_millis(2_500)));
        Ok(())
    }

    /// A node fault on OTLP `Export` answers `UNAVAILABLE` with a `grpc-status-details-bin`
    /// trailer whose `google.rpc.Status` repeats the code and carries `RetryInfo`.
    #[test]
    fn otlp_export_unavailable_sends_retry_info_trailer() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("trajectdb_grpc_retry_info_{}", now_unix_nanos()));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec![OTLP_API_KEY.into()];
        cfg.wal_max_segment_bytes = 64 * 1024;
        let db = TrajectDb::open(cfg)?;
        // Fill the current segment, then block creation of the next file during rotation.
        db.ingest_spans(vec![Span {
            name: "x".repeat(64 * 1024),
            ..Span::default()
        }])?;
        let wal_dir = dir.join("wal");
        let segments = crate::storage::wal::list_wal_segments(&wal_dir)?;
        let next = segments.last().unwrap().0 + 1;
        let blocked = wal_dir.join(format!("wal_{next:08}.log"));
        std::fs::create_dir(&blocked)?;

        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))?;
        let body = otlp_request("retry-info", &[1]);
        let (status, _, trailers) =
            send_h2_unary_grpc_with_headers(&srv.addr, OTLP_EXPORT, &body, Some(OTLP_API_KEY));
        assert_eq!(status, 14);
        let details = trailers
            .get("grpc-status-details-bin")
            .expect("UNAVAILABLE must carry grpc-status-details-bin");
        let (code, _, delay) = decode_retry_info_details(details)?;
        assert_eq!(code, 14, "Status.code must equal grpc-status");
        assert_eq!(delay, Duration::from_millis(OTLP_DEFAULT_RETRY_DELAY_MS));

        // A rotation failure wrote nothing, so the node stays writable and the retry lands.
        std::fs::remove_dir(blocked)?;
        let (status, _, trailers) =
            send_h2_unary_grpc_with_headers(&srv.addr, OTLP_EXPORT, &body, Some(OTLP_API_KEY));
        assert_eq!(status, 0);
        assert!(!trailers.contains_key("grpc-status-details-bin"));
        srv.stop();
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    const OTLP_EXPORT: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";
    const OTLP_API_KEY: &str = "sk-grpc-retry";

    fn otlp_request(name: &str, span_ids: &[u8]) -> Vec<u8> {
        let mut scope = ProtoWriter::new();
        for &id in span_ids {
            let mut span = ProtoWriter::new();
            span.write_bytes(1, &[1; 16]);
            span.write_bytes(2, &[id; 8]);
            span.write_string(5, name);
            span.write_fixed64(7, 1_700_000_000_000_000_000);
            span.write_fixed64(8, 1_700_000_000_050_000_000);
            scope.write_message(2, &span.into_bytes());
        }
        let mut resource = ProtoWriter::new();
        resource.write_message(2, &scope.into_bytes());
        let mut export = ProtoWriter::new();
        export.write_message(1, &resource.into_bytes());
        export.into_bytes()
    }

    #[test]
    fn test_otlp_transient_scope_error_aborts_partial_batch() -> Result<()> {
        // A permanent rejection and an accepted span must not mask a later lookup failure.
        let body = otlp_request("scope-check", &[0, 1, 2, 3]);
        for (err, code) in [
            (DbError::LockPoisoned("role cache".into()), 14),
            (DbError::Timeout("role lookup".into()), 4),
        ] {
            let mut failure = Some(err);
            let batch = select_otlp_partial_batch(parse_otlp_protobuf(&body)?, |sp| {
                match sp.span_id.0[0] {
                    1 => Ok(()),
                    2 => Err(failure.take().unwrap()),
                    _ => panic!("unexpected scope check"),
                }
            });
            let err = batch.expect_err("no spans should reach ingest");
            assert_eq!(otlp_ingest_error_code(&err), code);
        }

        // A policy denial still rejects just the affected span.
        let (accepted, rejected, _) = select_otlp_partial_batch(parse_otlp_protobuf(&body)?, |sp| {
            if sp.span_id.0[0] == 2 {
                return Err(DbError::PermissionDenied("outside scope".into()));
            }
            Ok(())
        })?;
        assert_eq!(rejected, 2, "zero ID and scope denial");
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[0].span_id.0, [1; 8]);
        assert_eq!(accepted[1].span_id.0, [3; 8]);
        Ok(())
    }

    #[test]
    fn test_otlp_export_retries_failed_wal_commit() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("trajectdb_grpc_wal_{}", now_unix_nanos()));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec![OTLP_API_KEY.into()];
        cfg.wal_max_segment_bytes = 64 * 1024;
        let db = TrajectDb::open(cfg)?;

        // Fill the current segment, then block creation of the next file during rotation.
        db.ingest_spans(vec![Span {
            name: "x".repeat(64 * 1024),
            ..Span::default()
        }])?;
        let wal_dir = dir.join("wal");
        let segments = crate::storage::wal::list_wal_segments(&wal_dir)?;
        let next = segments.last().unwrap().0 + 1;
        let blocked = wal_dir.join(format!("wal_{next:08}.log"));
        std::fs::create_dir(&blocked)?;

        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))?;
        let body = otlp_request("wal-retry", &[1]);
        let export = || send_h2_unary_grpc(&srv.addr, OTLP_EXPORT, &body, Some(OTLP_API_KEY)).0;
        let count = "SELECT count(*) FROM spans WHERE name='wal-retry'";
        assert_eq!(export(), 14);
        assert_eq!(
            db.inner.read().unwrap().wal_errors_total.load(Ordering::Relaxed),
            1
        );
        std::fs::remove_dir(blocked)?;
        assert_eq!(db.query(count)?.rows[0][0].as_i64(), Some(0));
        assert_eq!(export(), 0);
        assert_eq!(db.query(count)?.rows[0][0].as_i64(), Some(1));
        srv.stop();
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[test]
    fn test_otlp_export_retries_failed_segment_puts() -> Result<()> {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use crate::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

        #[derive(Default)]
        struct TestStore {
            inner: InMemoryObjectStore,
            fail_segment_puts: AtomicBool,
            failed_puts: AtomicUsize,
        }

        impl ObjectStore for TestStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                if key.ends_with(".tseg") && self.fail_segment_puts.load(Ordering::SeqCst) {
                    self.failed_puts.fetch_add(1, Ordering::SeqCst);
                    return Err(DbError::Storage("segment PUT failed".into()));
                }
                self.inner.put(key, data)
            }

            fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
                self.inner.put_if_none_match(key, data)
            }

            fn get(&self, key: &str) -> Result<Vec<u8>> {
                self.inner.get(key)
            }

            fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
                self.inner.get_range(key, start, end_inclusive)
            }

            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }

            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }

            fn list(&self, prefix: &str) -> Result<Vec<String>> {
                self.inner.list(prefix)
            }
        }

        let valid = otlp_request("retry-check", &[1]);
        let mixed = otlp_request("mixed", &[0, 2]);
        for durability in [StatelessDurability::Sync, StatelessDurability::Async] {
            let dir =
                std::env::temp_dir().join(format!("trajectdb_grpc_retry_{}", now_unix_nanos()));
            let store = Arc::new(TestStore::default());
            let mut s3 =
                StatelessS3Config::new("grpc", dir.join("cache")).with_durability(durability);
            if durability == StatelessDurability::Async {
                // Without retry space a failed PUT returns ResourceExhausted instead of
                // accepting the spans for a background flush.
                s3.max_retry_bytes = 0;
            }
            let mut cfg = DbConfig::new(&dir).with_stateless_s3(store.clone(), s3);
            cfg.api_keys = vec![OTLP_API_KEY.into()];
            let db = TrajectDb::open(cfg)?;
            let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))?;
            let export = |body: &[u8]| {
                send_h2_unary_grpc(&srv.addr, OTLP_EXPORT, body, Some(OTLP_API_KEY))
            };

            store.fail_segment_puts.store(true, Ordering::SeqCst);
            let statuses = (export(&valid).0, export(&mixed).0);
            assert_eq!(store.failed_puts.load(Ordering::SeqCst), 2);
            assert_eq!(statuses, (14, 14), "{durability:?}: valid and mixed batches");
            assert_eq!(export(&[0x0a, 0x01]).0, 3, "truncated protobuf");

            store.fail_segment_puts.store(false, Ordering::SeqCst);
            assert_eq!(export(&valid).0, 0);
            let (status, messages) = export(&mixed);
            assert_eq!(status, 0);
            assert_eq!(messages.len(), 1);
            let partial = pb_find_bytes_field(&messages[0], 1)?;
            let mut reader = ProtoReader::new(&partial);
            assert_eq!(reader.read_tag()?, Some((1, WireType::Varint)));
            assert_eq!(reader.read_varint()?, 1, "only the zero span ID was rejected");
            let count = db.query("SELECT count(*) FROM spans WHERE name='retry-check'")?;
            assert_eq!(count.rows[0][0].as_i64(), Some(1));

            srv.stop();
            drop(db);
            let _ = std::fs::remove_dir_all(dir);
        }
        Ok(())
    }

    #[test]
    fn flight_qualified_bulk_ingest_and_prepared_schema() {
        let dir = std::env::temp_dir().join(format!("flight_namespace_{}", now_unix_nanos()));
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        db.query("CREATE DATABASE analytics").expect("create database");
        db.query("CREATE TABLE analytics.events (id Int64) ENGINE = MergeTree ORDER BY id")
            .expect("create table");
        let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
        let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(Int64Array::from(vec![7]))])
            .expect("one event");
        let insert = |target: &str| ingest_arrow_batches_into_table(
            &db, target, &schema, std::slice::from_ref(&batch), None, None,
        );
        assert!(matches!(insert("default.events"), Err(DbError::NotFound(_))));
        assert!(matches!(insert("analytics.spans"), Err(DbError::NotFound(_))));
        assert!(insert("a.b.events").is_err());
        let mut cmd = ProtoWriter::new();
        cmd.write_string(2, "events");
        cmd.write_string(3, "analytics");
        cmd.write_string(4, "trajectdb");
        let (target, _) = parse_cmd_statement_ingest(&cmd.into_bytes()).expect("command");
        assert_eq!(target, "analytics.events");
        assert_eq!(insert(&target).expect("insert"), 1);
        assert_eq!(db.query("SELECT id FROM analytics.events").expect("read").rows.len(), 1);
        for source in ["analytics.events", "public.events", "trajectdb.public.events"] {
            let sql = format!("SELECT id FROM {source}");
            let mut stmt = parse_and_validate_prepared_sql(&sql, 0).expect("parse");
            let (ipc, _) = infer_prepared_schemas(&db, &mut stmt, &sql, 0, None, true, None, None)
                .expect("qualified schema");
            let expected = Schema::new(vec![Field::new("id", DataType::Int64, true)]);
            assert_eq!(ipc, encode_arrow_ipc_schema(&expected).expect("schema"));
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    // In stateless S3 mode an Arrow Flight bulk ingest into a custom table that no view reads
    // is acknowledged only after a published catalog bundle holds its rows, so a replacement
    // node opened on the same prefix with an empty disk, after the first is dropped with no
    // FLUSH, holds them. This calls the ingest handler, not the gRPC listener.
    #[test]
    fn stateless_flight_bulk_ingest_into_a_custom_table_survives_node_replacement() {
        use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use crate::storage::stateless_ingest::StatelessS3Config;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let base = std::env::temp_dir().join(format!("flight_stateless_ct_{}", now_unix_nanos()));
        let open = |dir: &str| {
            TrajectDb::open_stateless_s3(
                Arc::clone(&store),
                StatelessS3Config::new("flight-ct", base.join(dir)).with_manifest_poll_ttl_ms(0),
                None,
            )
            .expect("open stateless node")
        };
        {
            let db = open("first");
            db.query("CREATE TABLE events (id Int64) ENGINE = MergeTree ORDER BY id")
                .expect("create table");
            let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
            let batch =
                RecordBatch::try_new(schema.clone(), vec![Arc::new(Int64Array::from(vec![1, 2, 3]))])
                    .expect("three events");
            let ingested = ingest_arrow_batches_into_table(
                &db, "events", &schema, std::slice::from_ref(&batch), None, None,
            )
            .expect("bulk ingest");
            assert_eq!(ingested, 3);
            // Dropped with no FLUSH, as when a pod is replaced.
        }
        let db = open("next");
        let count = db.query("SELECT count() FROM events").expect("count");
        assert_eq!(count.rows[0][0].as_i64(), Some(3));
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn table_write_grants_on_otlp_export_and_flight_doput() {
        let dir = std::env::temp_dir().join(format!("grpc_table_acl_{}", now_unix_nanos()));
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open test database");
        for sql in [
            "CREATE ROLE mixed API_KEY 'mixed_key'",
            "GRANT SELECT ON spans TO mixed",
            "GRANT WRITE ON scores TO mixed",
        ] {
            db.query(sql).expect("set up mixed grants");
        }
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))
            .expect("start gRPC listener");
        let mut span = ProtoWriter::new();
        span.write_bytes(1, &[1; 16]);
        span.write_bytes(2, &[2; 8]);
        span.write_string(5, "test_span");
        span.write_fixed64(7, 1_700_000_000_000_000_000);
        span.write_fixed64(8, 1_700_000_000_001_000_000);
        let mut scope = ProtoWriter::new();
        scope.write_message(2, &span.into_bytes());
        let mut resource = ProtoWriter::new();
        resource.write_message(2, &scope.into_bytes());
        let mut export = ProtoWriter::new();
        export.write_message(1, &resource.into_bytes());
        let export = export.into_bytes();

        let mut update = ProtoWriter::new();
        update.write_string(1, "DELETE FROM spans WHERE 1=1");
        let cmd = encode_pb_any(
            "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementUpdate",
            &update.into_bytes(),
        );
        let mut descriptor = ProtoWriter::new();
        descriptor.write_varint(1, 2);
        descriptor.write_bytes(2, &cmd);
        let mut data = ProtoWriter::new();
        data.write_message(1, &descriptor.into_bytes());
        let data = data.into_bytes();
        let otlp = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";
        let put = "/arrow.flight.protocol.FlightService/DoPut";
        let call = |path: &str, body: &[u8]| {
            send_h2_unary_grpc(&srv.addr, path, body, Some("mixed_key")).0
        };
        assert_eq!(call(otlp, &export), GRPC_PERMISSION_DENIED);
        db.query("GRANT WRITE ON spans TO mixed").expect("grant spans");
        assert_eq!(call(otlp, &export), GRPC_OK);
        db.query("REVOKE WRITE ON spans FROM mixed").expect("revoke spans");
        assert_eq!(call(put, &data), GRPC_PERMISSION_DENIED);
        assert_eq!(db.query("SELECT name FROM spans").expect("read spans").rows.len(), 1);
        db.query("GRANT WRITE ON spans TO mixed").expect("re-grant spans");
        assert_eq!(call(put, &data), GRPC_OK);
        assert!(db.query("SELECT name FROM spans").expect("read spans").rows.is_empty());
        srv.stop();
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_native_grpc_otlp_flight_and_health_e2e() {
        let dir = std::env::temp_dir().join(format!("trajectdb_grpc_e2e_{}", now_unix_nanos()));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["sk-grpc-secret".into()];
        let db = TrajectDb::open(cfg).unwrap();
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        // 1. gRPC Health Check (no auth required) -> SERVING (1)
        let (st_h, msgs_h) = send_h2_unary_grpc(&srv.addr, "/grpc.health.v1.Health/Check", &[], None);
        assert_eq!(st_h, GRPC_OK);
        assert!(!msgs_h.is_empty());

        // 2. Unauthenticated OTLP/gRPC Export -> GRPC_UNAUTHENTICATED (16)
        let (st_unauth, _) = send_h2_unary_grpc(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &[],
            None,
        );
        assert_eq!(st_unauth, GRPC_UNAUTHENTICATED);

        // 3. Authenticated OTLP/gRPC Export with real binary Protobuf ExportTraceServiceRequest!
        let mut span_pw = ProtoWriter::new();
        span_pw.write_bytes(1, &[0xAB; 16]); // trace_id
        span_pw.write_bytes(2, &[0xCD; 8]); // span_id
        span_pw.write_string(5, "grpc_agent_step"); // name
        span_pw.write_fixed64(7, 1_700_000_000_000_000_000); // start_time_unix_nano
        span_pw.write_fixed64(8, 1_700_000_000_050_000_000); // end_time_unix_nano
        let mut scope_pw = ProtoWriter::new();
        scope_pw.write_message(2, &span_pw.into_bytes());
        let mut res_pw = ProtoWriter::new();
        res_pw.write_message(2, &scope_pw.into_bytes());
        let mut exp_pw = ProtoWriter::new();
        exp_pw.write_message(1, &res_pw.into_bytes());

        let (st_otlp, _) = send_h2_unary_grpc(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &exp_pw.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_otlp, GRPC_OK);
        let qr = db.query("SELECT name FROM spans").unwrap();
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0].as_str(), Some("grpc_agent_step"));

        // 4. Native Arrow Flight gRPC: GetFlightInfo + DoGet streaming real Arrow IPC RecordBatch!
        for source in ["public.spans", "trajectdb.public.spans"] {
            let mut desc = ProtoWriter::new();
            desc.write_string(2, &format!("SELECT name FROM {source}"));
            let (status, _) = send_h2_unary_grpc(
                &srv.addr,
                "/arrow.flight.protocol.FlightService/GetFlightInfo",
                &desc.into_bytes(),
                Some("sk-grpc-secret"),
            );
            assert_eq!(status, GRPC_OK, "advertised schema: {source}");
        }
        let sql = "SELECT COUNT(*) AS cnt FROM spans";
        let mut fdesc = ProtoWriter::new();
        fdesc.write_bytes(2, sql.as_bytes());
        let (st_fi, msgs_fi) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &fdesc.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_fi, GRPC_OK);
        assert_eq!(msgs_fi.len(), 1);

        let mut ticket = ProtoWriter::new();
        ticket.write_bytes(1, sql.as_bytes());
        let (st_dg, msgs_dg) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &ticket.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_dg, GRPC_OK);
        assert!(!msgs_dg.is_empty(), "Arrow Flight DoGet must stream FlightData chunks");

        // 5. Arrow Flight DoGet rejects mutating SQL!
        let mut bad_ticket = ProtoWriter::new();
        bad_ticket.write_bytes(1, b"CREATE TABLE evil (id INT)");
        let (st_bad, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &bad_ticket.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_bad, GRPC_INVALID_ARGUMENT);

        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flight_stream_batches_over_64_mib_do_not_accumulate() {
        let text = "a".repeat(1024);
        let values = StringArray::from_iter_values(std::iter::repeat_n(text.as_str(), 1024));
        let batch = RecordBatch::try_from_iter([("text", Arc::new(values) as ArrayRef)]).unwrap();
        let mut messages = 0;
        let mut total = 0usize;
        let mut largest = 0usize;
        stream_flight_data(&batch.schema(), &vec![batch; 65], |frame| {
            let len = u32::from_be_bytes(frame[1..5].try_into().unwrap()) as usize;
            assert_eq!(frame.len(), len + 5);
            assert_eq!(frame[0], 0);
            messages += 1;
            total += len;
            largest = largest.max(len);
            Ok(())
        })
        .unwrap();
        eprintln!("FlightData messages={messages} total={total} largest={largest}");
        assert_eq!(messages, 66);
        assert!(total > 64 * 1024 * 1024);
        assert!(largest < 2 * 1024 * 1024);
    }

    #[test]
    fn flight_stream_preserves_batches_and_honors_early_stop() {
        let batches = [10, 20, 30].map(|n| {
            let col = Arc::new(Int64Array::from(vec![n, n + 1])) as ArrayRef;
            RecordBatch::try_from_iter([("id", col)]).unwrap()
        });
        let schema = batches[0].schema();
        let mut wire = Vec::new();
        stream_flight_data(&schema, &batches, |frame| {
            wire.push(frame[5..].to_vec());
            Ok(())
        })
        .unwrap();
        let (decoded_schema, decoded) = decode_flight_data_batches(&wire);
        assert_eq!(decoded_schema, schema);
        assert_eq!(decoded.as_slice(), &batches);
        let session = FlightSqlSessionState::new([0; 32]);
        let key = cancelled_ticket_key("reader", "example", b"cursor");
        let mut delivered = 0;
        let result = stream_flight_data(&schema, &batches, |_| {
            if session.is_ticket_cancelled(&key) {
                return Err(FlightSendError::Cancelled);
            }
            delivered += 1;
            if delivered == 2 {
                session.mark_ticket_cancelled("reader", "example", b"cursor");
            }
            Ok(())
        });
        assert!(matches!(result, Err(FlightSendError::Cancelled)));
        assert_eq!(delivered, 2);
    }

    #[test]
    fn flight_stream_preserves_empty_schema_and_batch_metadata() {
        let field = Field::new("id", DataType::Int64, false);
        let metadata = HashMap::from([
            ("tdb_batch_kind".into(), "grpo_rlvr".into()),
            ("cursor_token".into(), "next".into()),
            ("batch_seq".into(), "1".into()),
        ]);
        let schema = Arc::new(Schema::new_with_metadata(vec![field], metadata));
        let mut wire = Vec::new();
        stream_flight_data(&schema, &[], |frame| {
            wire.push(frame[5..].to_vec());
            Ok(())
        })
        .unwrap();
        let (decoded_schema, decoded) = decode_flight_data_batches(&wire);
        assert_eq!(decoded_schema, schema);
        assert!(decoded.is_empty());

        let batch =
            RecordBatch::try_new(schema.clone(), vec![Arc::new(Int64Array::from(vec![1]))]).unwrap();
        wire.clear();
        stream_flight_data(&schema, &[batch], |frame| {
            wire.push(frame[5..].to_vec());
            Ok(())
        })
        .unwrap();
        let meta = pb_find_bytes_field(&wire[1], 3).unwrap();
        assert_eq!(meta, br#"{"batch_seq":"1","cursor_token":"next"}"#);
    }

    fn decode_flight_data_batches(flight_msgs: &[Vec<u8>]) -> (Arc<Schema>, Vec<RecordBatch>) {
        use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
        use arrow_ipc::writer::EncodedData;
        use std::io::Cursor;

        let opts = IpcWriteOptions::default();
        let mut ipc_stream = Vec::new();
        for msg in flight_msgs {
            let mut r = ProtoReader::new(msg);
            let mut data_header = Vec::new();
            let mut data_body = Vec::new();
            while let Some((field, wire)) = r.read_tag().unwrap() {
                match (field, wire) {
                    (2, WireType::LengthDelimited) => data_header = r.read_bytes().unwrap().to_vec(),
                    (1000, WireType::LengthDelimited) => data_body = r.read_bytes().unwrap().to_vec(),
                    _ => r.skip(wire).unwrap(),
                }
            }
            assert!(!data_header.is_empty());
            write_message(
                &mut ipc_stream,
                EncodedData {
                    ipc_message: data_header,
                    arrow_data: data_body,
                },
                &opts,
            )
            .unwrap();
        }
        ipc_stream.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None).unwrap();
        let schema = reader.schema();
        let batches = reader.map(|b| b.unwrap()).collect();
        (schema, batches)
    }

    fn extract_flight_info_ticket_and_count(info_msg: &[u8]) -> (Vec<u8>, i64) {
        let mut r = ProtoReader::new(info_msg);
        let mut ticket = Vec::new();
        let mut total_records = -1i64;
        while let Some((field, wire)) = r.read_tag().unwrap() {
            match (field, wire) {
                (3, WireType::LengthDelimited) => {
                    let ep_bytes = r.read_bytes().unwrap();
                    let mut er = ProtoReader::new(ep_bytes);
                    while let Some((ef, ew)) = er.read_tag().unwrap() {
                        if ef == 1 && ew == WireType::LengthDelimited {
                            let t_bytes = er.read_bytes().unwrap();
                            let mut tr = ProtoReader::new(t_bytes);
                            while let Some((tf, tw)) = tr.read_tag().unwrap() {
                                if tf == 1 && tw == WireType::LengthDelimited {
                                    ticket = tr.read_bytes().unwrap().to_vec();
                                } else {
                                    tr.skip(tw).unwrap();
                                }
                            }
                        } else {
                            er.skip(ew).unwrap();
                        }
                    }
                }
                (4, WireType::Varint) => total_records = r.read_varint().unwrap() as i64,
                _ => r.skip(wire).unwrap(),
            }
        }
        (ticket, total_records)
    }

    #[test]
    fn test_flight_rl_rollout_forest_streaming_and_rls_tenant_isolation() {
        use arrow_array::{Float64Array, StringArray, UInt64Array};
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::rl::RlSignal;
        use crate::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
        use crate::security::{RlsPolicy, RoleDef};
        use std::collections::HashSet;

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_grpc_rl_forest_{}",
            now_unix_nanos()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["sk-admin-root".into()];
        let db = TrajectDb::open(cfg).unwrap();

        // Create tenant_alpha (RLS: project_id = alpha), tenant_beta (RLS: project_id = beta),
        // and no_spans_role (denied SELECT on spans).
        let alpha_role = RoleDef {
            role_name: "tenant_alpha".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        };
        db.create_role(alpha_role).unwrap();
        db.set_role_api_key("tenant_alpha", Some("sk-alpha")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "rls_alpha_spans".into(),
            role_name: "tenant_alpha".into(),
            table_name: "spans".into(),
            filter_column: "project_id".into(),
            filter_value: "alpha".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        let beta_role = RoleDef {
            role_name: "tenant_beta".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        };
        db.create_role(beta_role).unwrap();
        db.set_role_api_key("tenant_beta", Some("sk-beta")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "rls_beta_spans".into(),
            role_name: "tenant_beta".into(),
            table_name: "spans".into(),
            filter_column: "project_id".into(),
            filter_value: "beta".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        let nospan_role = RoleDef {
            role_name: "no_spans_role".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["scores".to_string()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        };
        db.create_role(nospan_role).unwrap();
        db.set_role_api_key("no_spans_role", Some("sk-nospans")).unwrap();

        // Ingest two rollouts for tenant alpha (rewards 1.0 & 0.0 -> mean 0.5)
        // and two rollouts for tenant beta (rewards 0.9 & 0.1 -> mean 0.5) under the SAME prompt_group!
        let ingest_rollout = |project: &str, sys_msg: &str, action_msg: &str, reward: f64| {
            let tid = TraceId::new_random();
            let mut sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "rollout_step".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                rollout_group_id: "math-1".into(),
                start_ns: now_unix_nanos(),
                end_ns: now_unix_nanos() + 1_000,
                input_messages: vec![
                    ChatMessage::new("system", sys_msg),
                    ChatMessage::new("assistant", action_msg),
                ],
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String(project.into()));
            db.ingest_span(sp).unwrap();
            db.put_rl_signal(RlSignal {
                trace_id: tid,
                rollout_group_id: "math-1".into(),
                outcome_reward: Some(reward),
                ..RlSignal::default()
            })
            .unwrap();
            db.get_trace_spans(&tid).unwrap()[0]
                .context_dag_head
                .unwrap()
                .to_hex()
        };

        let alpha_win_head = ingest_rollout("alpha", "ALPHA_SYS_PROMPT", "ALPHA_WIN_BRANCH", 1.0);
        let alpha_lose_head = ingest_rollout("alpha", "ALPHA_SYS_PROMPT", "ALPHA_LOSE_BRANCH", 0.0);
        let beta_win_head = ingest_rollout("beta", "BETA_SYS_PROMPT", "BETA_WIN_BRANCH", 0.9);
        let beta_lose_head = ingest_rollout("beta", "BETA_SYS_PROMPT", "BETA_LOSE_BRANCH", 0.1);

        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        // 1. Unauthenticated request -> GRPC_UNAUTHENTICATED
        let mut desc_unauth = ProtoWriter::new();
        desc_unauth.write_bytes(2, b"rl_rollout_forest:{\"prompt_group\":\"math-1\",\"method\":\"grpo\"}");
        let (st_unauth, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &desc_unauth.into_bytes(),
            None,
        );
        assert_eq!(st_unauth, GRPC_UNAUTHENTICATED);

        // 2. GetSchema for rl_rollout_forest returns canonical 14-column Arrow schema
        let cmd_alpha_json =
            r#"rl_rollout_forest:{"prompt_group":"math-1","method":"grpo","gamma":0.99,"limit":100}"#;
        let mut fdesc = ProtoWriter::new();
        fdesc.write_bytes(2, cmd_alpha_json.as_bytes());
        let fdesc_bytes = fdesc.into_bytes();
        let (st_gs, msgs_gs) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetSchema",
            &fdesc_bytes,
            Some("sk-alpha"),
        );
        assert_eq!(st_gs, GRPC_OK);
        assert_eq!(msgs_gs.len(), 1);

        // 3. GetFlightInfo + DoGet as tenant_alpha -> strictly isolated to alpha's 3 DAG nodes!
        let (st_fi, msgs_fi) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &fdesc_bytes,
            Some("sk-alpha"),
        );
        assert_eq!(st_fi, GRPC_OK);
        let (signed_alpha_ticket, total_records) = extract_flight_info_ticket_and_count(&msgs_fi[0]);
        assert_eq!(total_records, 3, "alpha tree has 1 shared root + 2 branch leaves = 3 nodes");
        assert!(!signed_alpha_ticket.is_empty());

        let mut ticket_pb = ProtoWriter::new();
        ticket_pb.write_bytes(1, &signed_alpha_ticket);
        let ticket_pb_bytes = ticket_pb.into_bytes();
        let (st_dg, msgs_dg) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &ticket_pb_bytes,
            Some("sk-alpha"),
        );
        assert_eq!(st_dg, GRPC_OK);
        let (schema, batches) = decode_flight_data_batches(&msgs_dg);
        assert_eq!(schema.fields().len(), 14);
        assert_eq!(batches.len(), 1);
        let b = &batches[0];
        assert_eq!(b.num_rows(), 3);
        let hashes: HashSet<String> = b
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
            .iter()
            .map(|s| s.unwrap().to_string())
            .collect();
        assert!(hashes.contains(&alpha_win_head));
        assert!(hashes.contains(&alpha_lose_head));
        assert!(!hashes.contains(&beta_win_head), "tenant_alpha MUST NEVER see tenant_beta nodes");
        assert!(!hashes.contains(&beta_lose_head), "tenant_alpha MUST NEVER see tenant_beta nodes");
        let methods = b.column(12).as_any().downcast_ref::<StringArray>().unwrap();
        assert_eq!(methods.value(0), "grpo");

        // 4. Cross-role signed ticket replay: tenant_beta replaying tenant_alpha's ticket -> PERMISSION_DENIED!
        let (st_replay, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &ticket_pb_bytes,
            Some("sk-beta"),
        );
        assert_eq!(st_replay, GRPC_PERMISSION_DENIED);

        // 5. Cross-tenant probe: tenant_alpha explicitly asks for project_id=beta -> 0 rows!
        let mut probe_ticket = ProtoWriter::new();
        probe_ticket.write_bytes(
            1,
            b"rl_rollout_forest:prompt_group=math-1&project_id=beta&method=rloo",
        );
        let (st_probe, msgs_probe) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &probe_ticket.into_bytes(),
            Some("sk-alpha"),
        );
        assert_eq!(st_probe, GRPC_OK);
        let (_, probe_batches) = decode_flight_data_batches(&msgs_probe);
        let probe_rows: usize = probe_batches.iter().map(|rb| rb.num_rows()).sum();
        assert_eq!(probe_rows, 0, "tenant_alpha MUST get 0 rows when probing project_id=beta");

        // 6. Direct query-string DoGet as tenant_beta with RLOO method -> ONLY beta nodes & exact RLOO!
        let mut beta_ticket = ProtoWriter::new();
        beta_ticket.write_bytes(1, b"rl_rollout_forest:prompt_group=math-1&method=rloo");
        let beta_ticket_bytes = beta_ticket.into_bytes();
        let (st_beta, msgs_beta) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &beta_ticket_bytes,
            Some("sk-beta"),
        );
        assert_eq!(st_beta, GRPC_OK);
        let (_, beta_batches) = decode_flight_data_batches(&msgs_beta);
        assert_eq!(beta_batches.len(), 1);
        let bb = &beta_batches[0];
        assert_eq!(bb.num_rows(), 3);
        let b_hashes = bb.column(0).as_any().downcast_ref::<StringArray>().unwrap();
        let b_cnts = bb.column(3).as_any().downcast_ref::<UInt64Array>().unwrap();
        let b_advs = bb.column(7).as_any().downcast_ref::<Float64Array>().unwrap();
        let b_meth = bb.column(12).as_any().downcast_ref::<StringArray>().unwrap();
        let mut seen_beta = HashSet::new();
        for i in 0..bb.num_rows() {
            let h = b_hashes.value(i).to_string();
            assert_eq!(b_meth.value(i), "rloo");
            if h == beta_win_head {
                // V=0.9, other rollout V=0.1 -> RLOO adv = 0.9 - 0.1 = +0.8!
                assert!((b_advs.value(i) - 0.8).abs() < 1e-12);
                assert_eq!(b_cnts.value(i), 1);
            } else if h == beta_lose_head {
                assert!((b_advs.value(i) - (-0.8)).abs() < 1e-12);
                assert_eq!(b_cnts.value(i), 1);
            }
            seen_beta.insert(h);
        }
        assert!(seen_beta.contains(&beta_win_head));
        assert!(seen_beta.contains(&beta_lose_head));
        assert!(!seen_beta.contains(&alpha_win_head));
        assert!(!seen_beta.contains(&alpha_lose_head));

        // 7. RBAC table-grant enforcement: role lacking `spans` SELECT -> GRPC_PERMISSION_DENIED!
        let (st_nospan, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &beta_ticket_bytes,
            Some("sk-nospans"),
        );
        assert_eq!(st_nospan, GRPC_PERMISSION_DENIED);

        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_flight_rl_rollout_forest_multiturn_scores_final_heads() {
        use arrow_array::{BooleanArray, Float64Array, UInt64Array};
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::rl::RlSignal;
        use crate::model::span::{ChatMessage, Span, SpanKind, SpanStatus};

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_grpc_rl_forest_multiturn_{}",
            now_unix_nanos()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["sk-admin-tra331".into()];
        let db = TrajectDb::open(cfg).unwrap();

        let turn = |tid: TraceId, name: &str, start_ns: u64, step_index: u32, msgs: Vec<ChatMessage>| Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.to_string(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            rollout_group_id: "p".to_string(),
            step_index,
            start_ns,
            end_ns: start_ns + 500,
            input_messages: msgs,
            ..Span::default()
        };
        let ta = TraceId::new_random();
        let tb = TraceId::new_random();
        db.ingest_spans(vec![
            turn(
                ta,
                "a2",
                2000,
                1,
                vec![ChatMessage::new("user", "Q"), ChatMessage::new("assistant", "left")],
            ),
            turn(ta, "a1", 1000, 0, vec![ChatMessage::new("user", "Q")]),
            turn(
                tb,
                "b2",
                2000,
                1,
                vec![ChatMessage::new("user", "Q"), ChatMessage::new("assistant", "right")],
            ),
            turn(tb, "b1", 1000, 0, vec![ChatMessage::new("user", "Q")]),
        ])
        .unwrap();
        for (sig, tid, reward) in [("sA", ta, 1.0), ("sB", tb, 0.0)] {
            db.put_rl_signal(RlSignal {
                signal_id: sig.into(),
                trace_id: tid,
                rollout_group_id: "p".into(),
                outcome_reward: Some(reward),
                ..RlSignal::default()
            })
            .unwrap();
        }

        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
        let mut ticket = ProtoWriter::new();
        ticket.write_bytes(
            1,
            br#"rl_rollout_forest:{"prompt_group":"p","method":"bellman","gamma":1.0}"#,
        );
        let (st, msgs) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &ticket.into_bytes(),
            Some("sk-admin-tra331"),
        );
        assert_eq!(st, GRPC_OK);
        let (_, batches) = decode_flight_data_batches(&msgs);
        let mut rows: Vec<(u64, u64, f64, f64, bool)> = Vec::new();
        for b in &batches {
            let cnt = b.column(3).as_any().downcast_ref::<UInt64Array>().unwrap();
            let term = b.column(4).as_any().downcast_ref::<UInt64Array>().unwrap();
            let val = b.column(5).as_any().downcast_ref::<Float64Array>().unwrap();
            let adv = b.column(7).as_any().downcast_ref::<Float64Array>().unwrap();
            let fork = b.column(10).as_any().downcast_ref::<BooleanArray>().unwrap();
            for i in 0..b.num_rows() {
                rows.push((cnt.value(i), term.value(i), val.value(i), adv.value(i), fork.value(i)));
            }
        }
        assert_eq!(rows.len(), 3, "{rows:?}");
        let forks: Vec<_> = rows.iter().filter(|r| r.4).collect();
        assert_eq!(forks.len(), 1, "exactly one fork point: {rows:?}");
        assert_eq!((forks[0].0, forks[0].1), (2, 0), "{rows:?}");
        assert!((forks[0].2 - 0.5).abs() < 1e-6 && forks[0].3.abs() < 1e-6, "{rows:?}");
        let mut children: Vec<(f64, f64)> = rows.iter().filter(|r| !r.4).map(|r| (r.2, r.3)).collect();
        children.sort_by(|a, b| a.0.total_cmp(&b.0));
        for ((v, a), (ev, ea)) in children.iter().zip([(0.0, -0.5), (1.0, 0.5)]) {
            assert!((v - ev).abs() < 1e-6 && (a - ea).abs() < 1e-6, "{rows:?}");
        }

        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_flight_data_framing_uses_proto_field_1000() {
        use arrow_array::{Int64Array, StringArray};
        use arrow_schema::{DataType, Field};

        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("label", DataType::Utf8, false),
        ]));
        let batch = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![
                Arc::new(Int64Array::from(vec![1, 2, 3])),
                Arc::new(StringArray::from(vec!["a", "b", "c"])),
            ],
        )
        .unwrap();

        let mut msgs = Vec::new();
        stream_flight_data(&schema, &[batch], |framed| {
            msgs.push(framed[5..].to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(msgs.len(), 2, "expected schema + 1 record batch FlightData");

        // Verify the record batch FlightData message uses field 1000 (not 4) for data_body.
        let mut r = ProtoReader::new(&msgs[1]);
        let mut saw_header = false;
        let mut saw_field_4 = false;
        let mut saw_field_1000 = false;
        while let Some((field, wire)) = r.read_tag().unwrap() {
            match (field, wire) {
                (2, WireType::LengthDelimited) => {
                    let h = r.read_bytes().unwrap();
                    assert!(!h.is_empty());
                    saw_header = true;
                }
                (4, WireType::LengthDelimited) => {
                    let _ = r.read_bytes().unwrap();
                    saw_field_4 = true;
                }
                (1000, WireType::LengthDelimited) => {
                    let b = r.read_bytes().unwrap();
                    assert!(!b.is_empty());
                    saw_field_1000 = true;
                }
                _ => r.skip(wire).unwrap(),
            }
        }
        assert!(saw_header, "FlightData must include data_header (field 2)");
        assert!(
            saw_field_1000,
            "FlightData must encode data_body on Flight.proto field 1000"
        );
        assert!(
            !saw_field_4,
            "FlightData must not encode data_body on non-standard field 4"
        );

        // Verify parse_flight_data accepts both standard field 1000 and legacy field 4.
        let mut std_msg = ProtoWriter::new();
        std_msg.write_bytes(2, b"hdr1000");
        std_msg.write_bytes(1000, b"body1000");
        let parsed_std = parse_flight_data(&std_msg.into_bytes()).unwrap();
        assert_eq!(parsed_std.data_header, b"hdr1000");
        assert_eq!(parsed_std.data_body, b"body1000");

        let mut legacy_msg = ProtoWriter::new();
        legacy_msg.write_bytes(2, b"hdr4");
        legacy_msg.write_bytes(4, b"body4");
        let parsed_legacy = parse_flight_data(&legacy_msg.into_bytes()).unwrap();
        assert_eq!(parsed_legacy.data_header, b"hdr4");
        assert_eq!(parsed_legacy.data_body, b"body4");
    }

    #[test]
    fn test_flight_doput_timestamp_rescaling_to_nanoseconds_roundtrip() {
        let mut acc = 0usize;
        let sec_arr = TimestampSecondArray::from(vec![1_704_067_200i64]).with_timezone("UTC");
        assert_eq!(
            flight_arrow_cell_to_json(&sec_arr, 0, &mut acc, 1024, 0).unwrap(),
            JsonValue::Int(1_704_067_200_000_000_000)
        );

        let ms_arr = TimestampMillisecondArray::from(vec![1_704_067_200_123i64]).with_timezone("UTC");
        let ms_val = flight_arrow_cell_to_json(&ms_arr, 0, &mut acc, 1024, 0).unwrap();
        assert_eq!(ms_val, JsonValue::Int(1_704_067_200_123_000_000));

        let us_arr = TimestampMicrosecondArray::from(vec![1_704_067_200_123_456i64]).with_timezone("UTC");
        assert_eq!(
            flight_arrow_cell_to_json(&us_arr, 0, &mut acc, 1024, 0).unwrap(),
            JsonValue::Int(1_704_067_200_123_456_000)
        );

        // Overflowing Timestamp(Millisecond) must fail cleanly instead of wrapping!
        let ovf_arr = TimestampMillisecondArray::from(vec![i64::MAX]);
        assert!(
            flight_arrow_cell_to_json(&ovf_arr, 0, &mut acc, 1024, 0).is_err(),
            "overflowing Timestamp(Millisecond) must return InvalidArgument"
        );

        // End-to-end round-trip: store rescaled ms_val into DateTime64(3) and export back to Arrow IPC
        let dir = std::env::temp_dir().join(format!(
            "tdb_grpc_ts_rt_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE dt_doput_rt (id Int64, ts DateTime64(3)) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        let mut row = BTreeMap::new();
        row.insert("id".into(), JsonValue::Int(1));
        row.insert("ts".into(), ms_val);
        db.insert_custom_rows("dt_doput_rt", vec![row]).unwrap();

        let res = db.query("SELECT id, ts FROM dt_doput_rt").unwrap();
        let hints = vec![Some("Int64".to_string()), Some("DateTime64(3)".to_string())];
        let ipc = crate::codec::arrow_parquet::encode_arrow_ipc_stream_with_types(
            &res.columns,
            &hints,
            &res.rows,
        )
        .unwrap();
        let mut reader =
            arrow_ipc::reader::StreamReader::try_new(std::io::Cursor::new(ipc), None).unwrap();
        let batch = reader.next().unwrap().unwrap();
        let ts_col = batch
            .column(1)
            .as_any()
            .downcast_ref::<TimestampMillisecondArray>()
            .expect("DateTime64(3) Arrow export must be TimestampMillisecondArray");
        assert_eq!(ts_col.value(0), 1_704_067_200_123);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drain_answers_prefetched_stream_with_unavailable() {
        use std::io::Read;

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_grpc_drain_prefetch_{}_{}",
            std::process::id(),
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = TrajectDb::open_path(&dir).unwrap();

        let mut rx_leftover = Vec::new();
        let mut blk = Vec::new();
        hpack_encode_literal(&mut blk, ":method", "POST");
        hpack_encode_literal(&mut blk, ":scheme", "http");
        hpack_encode_literal(
            &mut blk,
            ":path",
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        );
        hpack_encode_literal(&mut blk, ":authority", "127.0.0.1");
        hpack_encode_literal(&mut blk, "content-type", "application/grpc");
        hpack_encode_literal(&mut blk, "te", "trailers");
        append_h2_frame(&mut rx_leftover, FRAME_HEADERS, FLAG_END_HEADERS, 1, &blk);
        let msg = [0u8, 0, 0, 0, 0];
        append_h2_frame(&mut rx_leftover, FRAME_DATA, FLAG_END_STREAM, 1, &msg);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (server, _) = listener.accept().unwrap();

        let meta = PreAuthHandoffMeta {
            rx_leftover,
            peer_max_frame_size: 16 * 1024,
            peer_initial_window_size: 65_535,
            conn_send_window: 65_535,
            pings_without_rpc: 0,
            zero_progress_control_frames: 0,
            pre_authenticated: true,
        };
        let handle = thread::spawn(move || {
            let shutdown = AtomicBool::new(false);
            let draining = AtomicBool::new(true);
            let requests_total = AtomicU64::new(0);
            let flight_state = FlightSqlSessionState::new([0u8; 32]);
            handle_h2_connection(
                MaybeTlsStream::Plain(server),
                &db,
                &shutdown,
                &draining,
                &requests_total,
                &flight_state,
                Duration::from_secs(5),
                Duration::from_secs(5),
                Some(meta),
                None,
            );
        });

        let mut dyn_table = Vec::new();
        let mut grpc_status: Option<String> = None;
        let mut goaway_codes = Vec::new();
        let mut hdr = [0u8; 9];
        while client.read_exact(&mut hdr).is_ok() {
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let ftype = hdr[3];
            let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
            let mut payload = vec![0u8; len];
            if len > 0 && client.read_exact(&mut payload).is_err() {
                break;
            }
            if ftype == FRAME_GOAWAY && payload.len() >= 8 {
                goaway_codes.push(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
            } else if ftype == FRAME_HEADERS && sid == 1 {
                let mut hdrs = HashMap::new();
                decode_hpack_block(&payload, &mut dyn_table, &mut hdrs);
                if let Some(st) = hdrs.remove("grpc-status") {
                    grpc_status = Some(st);
                    break;
                }
            }
        }
        handle.join().unwrap();
        assert!(!goaway_codes.contains(&H2_ERR_ENHANCE_YOUR_CALM));
        assert_eq!(
            grpc_status.as_deref(),
            Some("14"),
            "prefetched stream during drain must receive UNAVAILABLE (14), goaway={goaway_codes:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn flight_arrow_cell_bounds_large_lists_and_nesting_depth() {
        use arrow_array::builder::{LargeListBuilder, ListBuilder, NullBuilder};
        use arrow_array::NullArray;

        // 1. Large List(Null), LargeList(Null), and FixedSizeList(Null) with 1_000_000 elements
        // must be rejected against the cell byte budget before pre-allocating an unbounded Vec.
        let mut lb = ListBuilder::new(NullBuilder::new());
        lb.values().append_nulls(1_000_000);
        lb.append(true);
        let list_arr = lb.finish();
        let mut acc = 0usize;
        let err = flight_arrow_cell_to_json(&list_arr, 0, &mut acc, 64 * 1024, 0)
            .expect_err("oversized List(Null) should exceed cell byte budget");
        assert!(
            matches!(err, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted for oversized List(Null), got {err:?}"
        );

        let mut llb = LargeListBuilder::new(NullBuilder::new());
        llb.values().append_nulls(1_000_000);
        llb.append(true);
        let large_list_arr = llb.finish();
        let mut acc = 0usize;
        let err = flight_arrow_cell_to_json(&large_list_arr, 0, &mut acc, 64 * 1024, 0)
            .expect_err("oversized LargeList(Null) should exceed cell byte budget");
        assert!(
            matches!(err, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted for oversized LargeList(Null), got {err:?}"
        );

        let fsl_arr = FixedSizeListArray::new(
            Arc::new(Field::new("item", DataType::Null, true)),
            1_000_000,
            Arc::new(NullArray::new(1_000_000)),
            None,
        );
        let mut acc = 0usize;
        let err = flight_arrow_cell_to_json(&fsl_arr, 0, &mut acc, 64 * 1024, 0)
            .expect_err("oversized FixedSizeList(Null) should exceed cell byte budget");
        assert!(
            matches!(err, DbError::ResourceExhausted(_)),
            "expected ResourceExhausted for oversized FixedSizeList(Null), got {err:?}"
        );

        // 2. Deeply nested (>32 levels) List/FixedSizeList and Struct cells return InvalidArgument.
        let mut nested_list: ArrayRef = Arc::new(Int64Array::from(vec![7]));
        for _ in 0..=MAX_FLIGHT_CELL_DEPTH {
            let field = Arc::new(Field::new("item", nested_list.data_type().clone(), true));
            nested_list = Arc::new(FixedSizeListArray::new(field, 1, nested_list, None));
        }
        let mut acc = 0usize;
        let err = flight_arrow_cell_to_json(nested_list.as_ref(), 0, &mut acc, 64 * 1024, 0)
            .expect_err("deeply nested list should exceed maximum depth");
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for deeply nested list, got {err:?}"
        );

        let mut nested_struct: ArrayRef = Arc::new(Int64Array::from(vec![7]));
        for _ in 0..=MAX_FLIGHT_CELL_DEPTH {
            let fields = Fields::from(vec![Field::new(
                "inner",
                nested_struct.data_type().clone(),
                true,
            )]);
            nested_struct = Arc::new(StructArray::new(fields, vec![nested_struct], None));
        }
        let mut acc = 0usize;
        let err = flight_arrow_cell_to_json(nested_struct.as_ref(), 0, &mut acc, 64 * 1024, 0)
            .expect_err("deeply nested struct should exceed maximum depth");
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for deeply nested struct, got {err:?}"
        );

        // 3. Moderate nesting within depth and budget decodes normally.
        let mut shallow: ArrayRef = Arc::new(Int64Array::from(vec![42]));
        for _ in 0..3 {
            let field = Arc::new(Field::new("item", shallow.data_type().clone(), true));
            shallow = Arc::new(FixedSizeListArray::new(field, 1, shallow, None));
        }
        let mut acc = 0usize;
        let val = flight_arrow_cell_to_json(shallow.as_ref(), 0, &mut acc, 64 * 1024, 0)
            .expect("shallow nested list should decode");
        assert_eq!(
            val,
            JsonValue::Array(vec![JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::Int(42)
            ])])])
        );
    }

    #[test]
    fn policy_bound_admin_role_enforces_flight_rollout_and_rlvr_scope() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
        use crate::model::span::{Span, SpanKind, SpanStatus};
        use crate::security::{RlsPolicy, RoleDef};
        use std::collections::{BTreeMap, HashSet};

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_grpc_scoped_admin_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["su-grpc-key-0123456789".into()];
        let db = TrajectDb::open(cfg).unwrap();

        let mk_role = |name: &str, can_admin: bool, tables: HashSet<String>| RoleDef {
            role_name: name.into(),
            is_superuser: false,
            can_write: true,
            can_admin,
            allowed_tables: tables,
            api_key: None,
            created_ns: now_unix_nanos(),
        };
        db.create_role(mk_role(
            "tadmin_a",
            true,
            HashSet::from(["*".into()]),
        ))
        .unwrap();
        db.set_role_api_key("tadmin_a", Some("tadmin-a-grpc-key-012345"))
            .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_tadmin_a".into(),
            table_name: "spans".into(),
            role_name: "tadmin_a".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        // Policy-bound admin role lacking `spans`/`rl_signals` SELECT grant and only scoped on `scores`.
        db.create_role(mk_role(
            "tadmin_scores_only",
            true,
            HashSet::from(["scores".into()]),
        ))
        .unwrap();
        db.set_role_api_key("tadmin_scores_only", Some("tadmin-sc-grpc-key-012345"))
            .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_tadmin_sc".into(),
            table_name: "scores".into(),
            role_name: "tadmin_scores_only".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        // Unscoped admin role with zero RLS policies.
        db.create_role(mk_role(
            "uadmin",
            true,
            HashSet::from(["*".into()]),
        ))
        .unwrap();
        db.set_role_api_key("uadmin", Some("uadmin-grpc-key-012345"))
            .unwrap();

        let mk_span = |tid: TraceId, project: &str, name: &str| {
            let mut attrs = BTreeMap::new();
            attrs.insert("project_id".into(), JsonValue::String(project.into()));
            Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                parent_span_id: None,
                name: name.into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: now_unix_nanos(),
                end_ns: now_unix_nanos() + 1_000_000,
                input_messages: vec![crate::model::span::ChatMessage::new(
                    "user",
                    format!("prompt for {project}"),
                )],
                output_text: format!("answer for {project}"),
                attributes: attrs,
                ..Span::default()
            }
        };
        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        db.ingest_spans(vec![
            mk_span(tid_a, "proj_a", "span-a"),
            mk_span(tid_b, "proj_b", "span-b"),
        ])
        .unwrap();
        let score_a = crate::codec::json::parse(&format!(
            r#"{{"trace_id":"{}","name":"reward","value":1.0}}"#,
            tid_a.to_hex()
        ))
        .unwrap();
        let score_b = crate::codec::json::parse(&format!(
            r#"{{"trace_id":"{}","name":"reward","value":0.5}}"#,
            tid_b.to_hex()
        ))
        .unwrap();
        db.ingest_score_json_as_role(&[score_a, score_b], None)
            .unwrap();

        // 1. Flight rollout forest scopes policy-bound admin `tadmin_a` to `proj_a` only,
        //    refuses `tadmin_scores_only` (lacks spans grant), and allows unscoped `uadmin` both.
        let q = crate::rl::forest_io::RolloutForestQuery::default();
        let (_, _, count_tadmin) =
            execute_rl_rollout_forest_flight(&db, &q, Some("tadmin_a"), true).unwrap();
        assert_eq!(
            count_tadmin, 1,
            "policy-bound admin must only observe its own tenant's rollout forest rows"
        );
        let (_, _, count_uadmin) =
            execute_rl_rollout_forest_flight(&db, &q, Some("uadmin"), true).unwrap();
        assert_eq!(
            count_uadmin, 2,
            "unscoped admin retains visibility across all rollout forest rows"
        );
        assert!(
            execute_rl_rollout_forest_flight(&db, &q, Some("tadmin_scores_only"), true).is_err(),
            "policy-bound admin without spans grant must be refused on rollout forest"
        );

        // 2. `resolve_grpc_tenant_required` confines `tadmin_a` to `proj_a` and rejects `proj_b`.
        let p_tadmin_a = db
            .authenticate_http_bearer(Some("tadmin-a-grpc-key-012345"))
            .unwrap();
        assert_eq!(
            resolve_grpc_tenant_required(&db, &p_tadmin_a, None).unwrap(),
            "proj_a"
        );
        assert!(
            resolve_grpc_tenant_required(&db, &p_tadmin_a, Some("proj_b")).is_err(),
            "policy-bound admin must not select another tenant via gRPC tenant scope"
        );

        // 3. `check_grpc_rlvr_read_rbac` enforces RLVR table grants for policy-bound admins.
        let p_scores_only = db
            .authenticate_http_bearer(Some("tadmin-sc-grpc-key-012345"))
            .unwrap();
        let flight_state = FlightSqlSessionState::new([0u8; 32]);
        let ctx_denied = FlightExecCtx {
            db: &db,
            state: &flight_state,
            principal: &p_scores_only,
            resolved_role: p_scores_only.resolved_role.as_deref(),
            is_admin: p_scores_only.is_admin,
            caller_tenant: Some("proj_a"),
            owner_role: "tadmin_scores_only",
            owner_tenant: "proj_a",
            ticket_nonce: None,
        };
        assert!(
            check_grpc_rlvr_read_rbac(&ctx_denied).is_err(),
            "policy-bound admin lacking spans/rl_signals SELECT must be refused on RLVR read"
        );
        let p_uadmin = db
            .authenticate_http_bearer(Some("uadmin-grpc-key-012345"))
            .unwrap();
        let ctx_uadmin = FlightExecCtx {
            db: &db,
            state: &flight_state,
            principal: &p_uadmin,
            resolved_role: p_uadmin.resolved_role.as_deref(),
            is_admin: p_uadmin.is_admin,
            caller_tenant: None,
            owner_role: "uadmin",
            owner_tenant: "",
            ticket_nonce: None,
        };
        assert!(
            check_grpc_rlvr_read_rbac(&ctx_uadmin).is_ok(),
            "unscoped admin retains RLVR read access"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resolve_tx_session_rolls_back_expired_flight_transactions() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_flight_tx_expire_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(crate::engine::DbConfig::new(&dir)).unwrap();

        let state = FlightSqlSessionState::new([0x11u8; 32]);
        let tx_id = state.alloc_id();
        let session_id = format!("flight-tx-{tx_id}");
        db.begin_tx_in_with_ttl(&session_id, false, FLIGHT_TRANSACTION_TTL)
            .unwrap();
        assert!(db.in_transaction_in(&session_id));

        {
            let mut guard = state.transactions.lock().unwrap();
            guard.insert(
                tx_id,
                FlightTxEntry {
                    session_id: session_id.clone(),
                    owner_role: String::new(),
                    owner_tenant: "*".into(),
                    created_at: Instant::now() - FLIGHT_TRANSACTION_TTL - Duration::from_secs(1),
                },
            );
        }
        let handle = sign_flight_handle(&state.ticket_secret, HANDLE_KIND_TRANSACTION, "", "*", tx_id);
        let err = state.resolve_tx_session(&db, &handle, "", "*");
        assert!(
            err.is_err(),
            "expired Flight transaction handle must be rejected"
        );
        assert!(
            !db.in_transaction_in(&session_id),
            "resolve_tx_session must expire Flight transactions in TrajectDb"
        );
        // Subsequent writes and COMMIT on the expired Flight session must fail explicitly instead
        // of silently falling through to autocommit or reporting COMMIT OK.
        db.query("CREATE TABLE flight_exp_t (id INT PRIMARY KEY, v TEXT)")
            .unwrap();
        assert!(
            db.query_in_session(
                "INSERT INTO flight_exp_t VALUES (1, 'after_expire')",
                None,
                &session_id,
            )
            .is_err(),
            "INSERT on expired Flight tx session must fail instead of autocommitting"
        );
        assert!(
            db.commit_tx_in(&session_id).is_err(),
            "COMMIT on expired Flight tx session must fail instead of returning Ok(0)"
        );
        // A write on an unknown/inactive `flight-tx-` session must also be refused.
        assert!(
            db.query_in_session(
                "INSERT INTO flight_exp_t VALUES (2, 'no_tx')",
                None,
                "flight-tx-999999",
            )
            .is_err(),
            "write on inactive flight-tx-* session must be refused"
        );
        assert_eq!(
            db.query("SELECT count() FROM flight_exp_t").unwrap().rows[0][0].as_i64(),
            Some(0),
            "no row may have been autocommitted to flight_exp_t"
        );
        // Explicit ROLLBACK clears the expired tombstone.
        db.rollback_tx_in(&session_id).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
