//! Reference-aware reclamation. Only addresses reached from purged records are
//! candidates: an older store can contain independently uploaded blobs which
//! have never had a span, media row or ACL. Recheck liveness at sweep time.

use super::*;
use crate::storage::custom_tables::atomic_write_bytes;

const PENDING: &str = "purge.pending";
const STANDALONE: &str = "standalone.refs";
const REPACKED: &str = "repacked";
/// Sibling journals stored next to `chunks/` (outside the Merkle directory, like
/// `edge_chunk_owners.refs` and tape inventories) so earlier builds ignore them on rollback.
const RECLAIM_PENDING: &str = "lww_reclaim.pending";
const LWW_REPACKED: &str = "lww_reclaim.repacked";
const LWW_EPOCH: &str = "lww_reclaim.epoch";
const LWW_SEAL: &str = "lww_reclaim.seal";
const LWW_ERASED: &str = "lww_reclaim.erased";
const LEGACY_UPLOADS: &str = "legacy_uploads.refs";
const LEGACY_UPLOADS_MIGRATED: &str = "legacy_uploads.migrated";
const LWW_EPOCH_LEN: usize = 20;
const LWW_SEAL_MAGIC: &[u8; 4] = b"LWS2";
const LWW_SEAL_LEN: usize = 144;
const LWW_FP_SAMPLE_BYTES: usize = 4096;
/// Hard entry cap on the append-only GDPR-erased exclusion journal (`lww_reclaim.erased`, ~4.5 MiB
/// at 36 B/record). If a store ever exceeds this cap, publishing the GDPR sweep writes and seals
/// a new `lww_reclaim.epoch` before clearing the journal (fail-closed against pre-cap backups
/// while bounding disk size).
const MAX_LWW_ERASED_JOURNAL_ENTRIES: usize = 131_072;

fn known_chunk_file(name: &str) -> bool {
    matches!(name, "dag_nodes.log" | "compaction_edges.log" | PENDING | STANDALONE | REPACKED)
        || name.strip_prefix("pack_").and_then(|s| s.split_once('.'))
            .is_some_and(|(id, ext)| id.parse::<u32>().is_ok() && matches!(ext, "pak" | "idx" | "idx.tmp"))
}

/// Extract all Merkle chunk, DAG head, and FastCDC attribute manifest root hashes referenced by `sp`.
pub(crate) fn span_merkle_refs(sp: &crate::model::span::Span) -> Vec<Hash256> {
    let mut out = Vec::new();
    for h in [
        sp.context_dag_head,
        sp.output_blob_ref,
        sp.tool_args_ref,
        sp.tool_result_ref,
    ]
    .into_iter()
    .flatten()
    {
        if h != Hash256::ZERO {
            out.push(h);
        }
    }
    for value in sp.attributes.values() {
        let Some(s) = value.as_str() else { continue };
        let Some(hex) = s
            .strip_prefix(crate::engine::ATTR_CDC_STR_PREFIX)
            .or_else(|| s.strip_prefix(crate::engine::ATTR_CDC_JSON_PREFIX))
        else {
            continue;
        };
        if let Ok(h) = Hash256::from_hex(hex.trim())
            && h != Hash256::ZERO
        {
            out.push(h);
        }
    }
    out
}

#[derive(Default)]
pub(super) struct ReclaimState {
    pending: Arc<HashSet<Hash256>>,
    // Direct references committed since capture take precedence over a lazy
    // snapshot. Installing a snapshot never rolls back a concurrent dedup hit.
    erased: HashSet<Hash256>,
    shared: Option<HashSet<Hash256>>,
    revision: u64,
    // Root hashes of superseded LWW span versions awaiting routine VACUUM reclamation.
    // Unlike `pending` / `erased`, these are NEVER hidden from reads or PITR/WAL-pull
    // while still referenced by retained WAL, `wal_archive`, `pitr_base`, backups, or ACLs.
    reclaim_pending: HashSet<Hash256>,
    new_reclaim_pending: Vec<u8>,
    // Exact candidate set dropped by an in-flight off-lock routine LWW repack. Installed
    // briefly between the off-lock delta scan and publication so concurrent writes that
    // reuse a dropped hash are rescued in O(1) without scanning eval-LSM under the write lock.
    reclaim_watch: Option<Arc<HashSet<Hash256>>>,
    reclaim_rescued: HashSet<Hash256>,
    // Append-only journal of hashes physically reclaimed by GDPR sweeps (`dropped_purge`)
    // within the current `lww_reclaim.epoch`. Populated only at sweep publish time (never in
    // `queue_purge`, while `chunks/purge.pending` blocks BASE merging) and pruned ONLY after
    // actual chunk or DAG bytes are durably written and synced to disk (never on a dangling
    // reference or unsynced buffer), so content-shared and durably re-created hashes remain
    // recoverable via `RESTORE PITR ... BASE` while unreferenced GDPR drops stay excluded.
    erased_journal: HashSet<Hash256>,
    // Candidate hashes from `erased_journal` whose actual bytes were written to `active_pack`
    // or `pending_dag_buf` and are awaiting `sync_data()` before pruning `lww_reclaim.erased`.
    pub(super) pending_erased_unmarks: HashSet<Hash256>,
    // Pre-existing unreferenced ("orphan") independent uploads captured on first writable open
    // of an older store. Stored outside `chunks/` so routine LWW sweeps never delete them even
    // if a later span deduplicates against the same bytes, while explicit GDPR erasures stay
    // unaffected.
    legacy_uploads: HashSet<Hash256>,
    standalone: HashSet<Hash256>,
    new_pins: Vec<u8>,
    // Chunks pushed through edge sync by an attributed user: one record per
    // (owner digest, hash), with the local WAL position of the push. Like a
    // standalone pin, an owned hash is never erased; erasing the owner drops
    // its records.
    edge_refs: HashMap<([u8; 32], Hash256), u64>,
    edge_owned: HashMap<Hash256, usize>,
    edge_generation: u64,
}

/// Edge-sync chunk ownership journal. It sits next to the Merkle directory,
/// like tape inventories, so a repack never copies or rejects it and earlier
/// builds ignore it.
const EDGE_OWNERS: &str = "edge_chunk_owners.refs";
/// Owner digest (32), chunk hash (32), local WAL LSN at the push (8), CRC32C (4).
const EDGE_RECORD_LEN: usize = 76;

fn edge_record(owner: &[u8; 32], hash: &Hash256, lsn: u64) -> [u8; EDGE_RECORD_LEN] {
    let mut rec = [0; EDGE_RECORD_LEN];
    rec[..32].copy_from_slice(owner);
    rec[32..64].copy_from_slice(&hash.0);
    rec[64..72].copy_from_slice(&lsn.to_le_bytes());
    let crc = crc32c(&rec[..72]);
    rec[72..].copy_from_slice(&crc.to_le_bytes());
    rec
}

/// Whether the record of `record_owner` written at `record_lsn` belongs to an
/// erasure of `owner`; with `before_lsn`, only records written before it.
fn edge_record_released(
    record_owner: &[u8; 32],
    record_lsn: u64,
    owner: &[u8; 32],
    before_lsn: Option<u64>,
) -> bool {
    record_owner == owner && before_lsn.is_none_or(|lsn| record_lsn < lsn)
}

fn edge_record_valid(rec: &[u8; EDGE_RECORD_LEN]) -> bool {
    crc32c(&rec[..72]).to_le_bytes() == rec[72..]
}

// Append-only like the standalone pin log: drop a torn final record, keep the
// rest strict, and truncate only when opened by a writer. Several records for
// one (owner, hash) keep the latest WAL position, so a WAL replay of an
// erasure between them still protects the chunk.
fn read_edge_refs(path: &Path, repair: bool) -> Result<HashMap<([u8; 32], Hash256), u64>> {
    if !path.try_exists()? {
        return Ok(HashMap::new());
    }
    let bytes = fs::read(path)?;
    let (records, remainder) = bytes.as_chunks::<EDGE_RECORD_LEN>();
    let mut end = bytes.len() - remainder.len();
    let mut complete = records.len();
    if remainder.is_empty() && records.last().is_some_and(|last| !edge_record_valid(last)) {
        end -= EDGE_RECORD_LEN;
        complete -= 1;
    }
    let mut refs: HashMap<([u8; 32], Hash256), u64> = HashMap::with_capacity(complete);
    for rec in &records[..complete] {
        if !edge_record_valid(rec) {
            return Err(DbError::Corruption(format!("bad edge reference checksum in {path:?}")));
        }
        let mut owner = [0; 32];
        owner.copy_from_slice(&rec[..32]);
        let mut hash = [0; 32];
        hash.copy_from_slice(&rec[32..64]);
        let mut lsn = [0; 8];
        lsn.copy_from_slice(&rec[64..72]);
        let lsn = u64::from_le_bytes(lsn);
        let kept = refs.entry((owner, Hash256(hash))).or_insert(lsn);
        *kept = (*kept).max(lsn);
    }
    if repair && end != bytes.len() {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(end as u64)?;
        file.sync_data()?;
    }
    Ok(refs)
}

fn read_hashes(path: &Path) -> Result<HashSet<Hash256>> {
    if !path.try_exists()? {
        return Ok(HashSet::new());
    }
    decode_hashes(path, &fs::read(path)?)
}

// Only the standalone pin log is append-only, so only it can end in a torn,
// uncommitted record. Validate the whole preceding prefix, then drop a short
// final record or a final record with a failed checksum. Only a writer
// truncates the file: a read-only opener can race a live append and ignores
// the same tail. The purge journal (atomic replacement) and tape inventories
// stay strict.
fn read_pins(path: &Path, repair: bool) -> Result<HashSet<Hash256>> {
    if !path.try_exists()? {
        return Ok(HashSet::new());
    }
    let bytes = fs::read(path)?;
    let (records, remainder) = bytes.as_chunks::<36>();
    let mut end = bytes.len() - remainder.len();
    if remainder.is_empty()
        && let Some(last) = records.last()
        && crc32c(&last[..32]).to_le_bytes() != last[32..]
    {
        end -= 36;
    }
    let pins = decode_hashes(path, &bytes[..end])?;
    if repair && end != bytes.len() {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(end as u64)?;
        file.sync_data()?;
    }
    Ok(pins)
}

fn decode_hashes(path: &Path, bytes: &[u8]) -> Result<HashSet<Hash256>> {
    let mut hashes = HashSet::new();
    let (records, remainder) = bytes.as_chunks::<36>();
    for rec in records {
        if crc32c(&rec[..32]).to_le_bytes() != rec[32..] {
            return Err(DbError::Corruption(format!("bad reference checksum in {path:?}")));
        }
        let mut h = [0; 32];
        h.copy_from_slice(&rec[..32]);
        hashes.insert(Hash256(h));
    }
    // `read_pins` strips the pin log's torn tail before decoding.
    if !remainder.is_empty() {
        return Err(DbError::Corruption(format!("truncated references in {path:?}")));
    }
    Ok(hashes)
}

fn hash_record(h: Hash256) -> [u8; 36] {
    let mut record = [0; 36];
    record[..32].copy_from_slice(&h.0);
    record[32..].copy_from_slice(&crc32c(&h.0).to_le_bytes());
    record
}

impl ReclaimState {
    pub(super) fn load(dir: &Path, repair_pins: bool) -> Result<Self> {
        let pending = read_hashes(&dir.join(PENDING))?;
        let edge_refs = read_edge_refs(&dir.with_file_name(EDGE_OWNERS), repair_pins)?;
        let mut edge_owned: HashMap<Hash256, usize> = HashMap::new();
        for (_, hash) in edge_refs.keys() {
            *edge_owned.entry(*hash).or_default() += 1;
        }
        Ok(Self {
            erased: pending.clone(),
            pending: Arc::new(pending),
            reclaim_pending: read_pins(&dir.with_file_name(RECLAIM_PENDING), repair_pins)?,
            erased_journal: read_pins(&dir.with_file_name(LWW_ERASED), repair_pins)?,
            legacy_uploads: read_pins(&dir.with_file_name(LEGACY_UPLOADS), repair_pins)?,
            standalone: read_pins(&dir.join(STANDALONE), repair_pins)?,
            edge_refs,
            edge_owned,
            ..Self::default()
        })
    }
}

#[derive(Default)]
pub(crate) struct MerkleRoots {
    pub heads: HashSet<Hash256>,
    pub manifests: HashSet<Hash256>,
    pub chunks: HashSet<Hash256>,
}

impl MerkleRoots {
    fn compaction(&mut self, idx: &CompactionEdgeIndex, include: impl Fn(&str) -> bool) {
        for (trace, &head) in &idx.trace_heads {
            if include(trace) {
                self.heads.insert(Hash256(head));
            }
        }
        for edge in idx.edges_by_id.values().filter(|e| include(&e.trace_id)) {
            self.heads.insert(Hash256(edge.pre_compaction_head));
            self.heads.insert(Hash256(edge.summary_node_hash));
            self.heads.extend(edge.post_compaction_first_hash.map(Hash256));
            self.heads.extend(edge.compacted_turn_hashes.iter().copied().map(Hash256));
        }
    }

    fn expand(self, store: &MerkleDagStore) -> Result<HashSet<Hash256>> {
        self.expand_with(&store.read_handle())
    }

    pub(crate) fn expand_with(mut self, handle: &MerkleReadHandle) -> Result<HashSet<Hash256>> {
        let mut visited = HashSet::new();
        for head in self.heads {
            let mut next = Some(head);
            while let Some(h) = next {
                if !visited.insert(h) {
                    break;
                }
                // Compaction clients may record opaque hashes that aren't local DAG nodes.
                let Some(node) = handle.resolve_dag_node(h)? else { break };
                self.chunks.insert(h);
                self.chunks.insert(node.chunk_hash);
                next = node.parent_hash;
            }
        }
        for hash in self.manifests {
            if let Some(raw) = handle.read_blob_optional(hash)? {
                mark_manifest(&raw, &mut self.chunks)?;
                self.chunks.insert(hash);
            }
        }
        Ok(self.chunks)
    }
}

fn mark_manifest(raw: &[u8], marked: &mut HashSet<Hash256>) -> Result<()> {
    if raw.len() < 16 || !raw.starts_with(FASTCDC_MANIFEST_MAGIC) {
        return Err(DbError::Corruption("invalid FastCDC root during reclaim".into()));
    }
    let mut count = [0; 4];
    count.copy_from_slice(&raw[12..16]);
    let (hashes, remainder) = raw[16..].as_chunks::<32>();
    if !remainder.is_empty() || hashes.len() != u32::from_le_bytes(count) as usize {
        return Err(DbError::Corruption("invalid FastCDC manifest size during reclaim".into()));
    }
    for &hash in hashes {
        marked.insert(Hash256(hash));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_inode_generation(path: &Path) -> u32 {
    use std::ffi::{c_int, c_long};
    use std::os::unix::io::AsRawFd;
    #[cfg(target_env = "musl")]
    type IoctlReq = c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlReq = std::ffi::c_ulong;
    // Linux `_IOR('v', 1, long)` (`FS_IOC_GETVERSION`), which returns the filesystem
    // inode generation (`i_generation`) incremented on every freed-inode reuse on ext4/xfs/btrfs.
    const FS_IOC_GETVERSION: IoctlReq = ((2usize << 30)
        | (std::mem::size_of::<c_long>() << 16)
        | ((b'v' as usize) << 8)
        | 1) as IoctlReq;
    unsafe extern "C" {
        fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    }
    let Ok(f) = File::open(path) else {
        return 0;
    };
    let mut gen_num: c_long = 0;
    // SAFETY: `FS_IOC_GETVERSION` writes one `c_long` inode generation number into
    // `&mut gen_num` for the valid open file descriptor `f`.
    if unsafe { ioctl(f.as_raw_fd(), FS_IOC_GETVERSION, &raw mut gen_num) } == 0 {
        gen_num as u32
    } else {
        0
    }
}

#[cfg(unix)]
fn path_file_identity(path: &Path) -> std::io::Result<[u8; 24]> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path)?;
    let mut id = [0u8; 24];
    id[0..8].copy_from_slice(&m.dev().to_le_bytes());
    id[8..16].copy_from_slice(&m.ino().to_le_bytes());
    // Disambiguate freed-inode reuse (e.g. deleting a directory/workspace and immediately
    // unpacking or restoring a fresh copy in the same parent) using immutable creation metadata:
    // birth time (`stx_btime`/`st_birthtimespec`) and, on Linux, `FS_IOC_GETVERSION`
    // (`i_generation`, which increments even on same-jiffy inode reuse).
    let btime_ns = m
        .created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    #[cfg(target_os = "linux")]
    let gen_num = linux_inode_generation(path);
    #[cfg(not(target_os = "linux"))]
    let gen_num = 0u32;
    if btime_ns != 0 || gen_num != 0 {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-unix-id-gen-v1\0");
        h.update(&btime_ns.to_le_bytes());
        h.update(&gen_num.to_le_bytes());
        let dig = h.finalize();
        id[16..24].copy_from_slice(&dig[..8]);
    }
    Ok(id)
}

#[cfg(windows)]
fn path_file_identity(path: &Path) -> std::io::Result<[u8; 24]> {
    use std::ffi::c_void;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ID_INFO_CLASS: i32 = 18;

    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(file: *mut c_void, info: *mut u32) -> i32;
        fn GetFileInformationByHandleEx(
            file: *mut c_void,
            class: i32,
            info: *mut c_void,
            size: u32,
        ) -> i32;
    }

    // `FILE_FLAG_BACKUP_SEMANTICS` allows opening both directories and regular files read-only.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut info = FileIdInfo {
        volume_serial_number: 0,
        file_id: [0; 16],
    };
    // SAFETY: `file` keeps the handle open for the call, and `info` is a writable `FileIdInfo`
    // whose exact byte length is passed as the buffer size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_ID_INFO_CLASS,
            (&raw mut info).cast::<c_void>(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    let mut id = [0u8; 24];
    if ok != 0 && info.file_id != [0; 16] {
        id[0..8].copy_from_slice(&info.volume_serial_number.to_le_bytes());
        id[8..24].copy_from_slice(&info.file_id);
        return Ok(id);
    }
    let mut by_handle = [0u32; 13];
    // SAFETY: `file` keeps the handle open for the call, and `by_handle` is a writable, 4-byte
    // aligned buffer matching `BY_HANDLE_FILE_INFORMATION` (13 DWORDs).
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), by_handle.as_mut_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file_index = (u64::from(by_handle[11]) << 32) | u64::from(by_handle[12]);
    id[0..8].copy_from_slice(&u64::from(by_handle[7]).to_le_bytes());
    id[8..16].copy_from_slice(&file_index.to_le_bytes());
    Ok(id)
}

#[cfg(not(any(unix, windows)))]
fn path_file_identity(_path: &Path) -> std::io::Result<[u8; 24]> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "file identity is unsupported on this platform",
    ))
}

/// Fast O(1) prefix fingerprint over `[0..prefix_len]` of an append-only file (first, middle,
/// and last 4 KiB slices ending at `prefix_len`). Normal appends at offsets `>= prefix_len`
/// never alter this digest, whereas a repack that omits bytes changes either the file length
/// or the sampled prefix.
fn file_prefix_fingerprint(path: &Path, prefix_len: u64) -> Result<Option<[u8; 32]>> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let actual_len = file.metadata()?.len();
    if actual_len < prefix_len {
        return Ok(None);
    }
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-lww-prefix-fp-v1\0");
    h.update(&prefix_len.to_le_bytes());
    if prefix_len > 0 {
        let mut buf = vec![0u8; LWW_FP_SAMPLE_BYTES];
        let mut hash_slice = |offset: u64, len: usize| -> Result<()> {
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut buf[..len])?;
            h.update(&offset.to_le_bytes());
            h.update(&buf[..len]);
            Ok(())
        };
        if prefix_len <= (LWW_FP_SAMPLE_BYTES as u64) * 3 {
            let mut rem = prefix_len as usize;
            let mut off = 0u64;
            while rem > 0 {
                let take = rem.min(LWW_FP_SAMPLE_BYTES);
                hash_slice(off, take)?;
                off += take as u64;
                rem -= take;
            }
        } else {
            let s = LWW_FP_SAMPLE_BYTES as u64;
            hash_slice(0, LWW_FP_SAMPLE_BYTES)?;
            hash_slice((prefix_len - s) / 2, LWW_FP_SAMPLE_BYTES)?;
            hash_slice(prefix_len - s, LWW_FP_SAMPLE_BYTES)?;
        }
    }
    Ok(Some(h.finalize()))
}

fn read_lww_epoch(epoch_path: &Path) -> Result<Option<[u8; 16]>> {
    let raw = match fs::read(epoch_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if raw.len() != LWW_EPOCH_LEN || crc32c(&raw[..16]).to_le_bytes() != raw[16..20] {
        return Ok(None);
    }
    let mut epoch = [0u8; 16];
    epoch.copy_from_slice(&raw[..16]);
    Ok(Some(epoch))
}

fn new_lww_epoch() -> [u8; 16] {
    TraceId::new_random().0
}

pub(super) fn write_lww_epoch_seal(chunks_dir: &Path) -> Result<()> {
    let epoch_path = chunks_dir.with_file_name(LWW_EPOCH);
    let seal_path = chunks_dir.with_file_name(LWW_SEAL);
    if !epoch_path.try_exists()? {
        if seal_path.try_exists()? {
            fs::remove_file(&seal_path)?;
        }
        return Ok(());
    }
    let chunks_id = match path_file_identity(chunks_dir) {
        Ok(id) => id,
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            if seal_path.try_exists()? {
                fs::remove_file(&seal_path)?;
            }
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let epoch_id = path_file_identity(&epoch_path)?;
    let had_repacked = u8::from(chunks_dir.join(REPACKED).try_exists()?);
    let mut anchor_present = 0u8;
    let mut anchor_pack_id = 0u32;
    let mut anchor_pack_len = 0u64;
    let mut anchor_pack_fp = [0u8; 32];
    let mut pack_ids = list_pack_ids(chunks_dir)?;
    pack_ids.sort_unstable();
    if let Some(&id) = pack_ids.last() {
        let p = pack_path(chunks_dir, id);
        let len = fs::metadata(&p)?.len();
        if let Some(fp) = file_prefix_fingerprint(&p, len)? {
            anchor_present |= 1;
            anchor_pack_id = id;
            anchor_pack_len = len;
            anchor_pack_fp = fp;
        }
    }
    let mut dag_len = 0u64;
    let mut dag_fp = [0u8; 32];
    let dag_path = chunks_dir.join("dag_nodes.log");
    if dag_path.try_exists()? {
        let len = fs::metadata(&dag_path)?.len();
        if let Some(fp) = file_prefix_fingerprint(&dag_path, len)? {
            anchor_present |= 2;
            dag_len = len;
            dag_fp = fp;
        }
    }
    let mut rec = [0u8; LWW_SEAL_LEN];
    rec[0..4].copy_from_slice(LWW_SEAL_MAGIC);
    rec[4] = had_repacked;
    rec[5] = anchor_present;
    rec[8..32].copy_from_slice(&chunks_id);
    rec[32..56].copy_from_slice(&epoch_id);
    rec[56..60].copy_from_slice(&anchor_pack_id.to_le_bytes());
    rec[60..68].copy_from_slice(&anchor_pack_len.to_le_bytes());
    rec[68..100].copy_from_slice(&anchor_pack_fp);
    rec[100..108].copy_from_slice(&dag_len.to_le_bytes());
    rec[108..140].copy_from_slice(&dag_fp);
    let crc = crc32c(&rec[..140]);
    rec[140..144].copy_from_slice(&crc.to_le_bytes());
    atomic_write_bytes(&seal_path, &rec)?;
    if let Some(parent) = seal_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::storage::kernel_io::sync_dir(parent)?;
    }
    Ok(())
}

fn write_lww_epoch_and_seal(chunks_dir: &Path, epoch: [u8; 16]) -> Result<()> {
    let epoch_path = chunks_dir.with_file_name(LWW_EPOCH);
    let mut rec = [0u8; LWW_EPOCH_LEN];
    rec[..16].copy_from_slice(&epoch);
    let crc = crc32c(&epoch);
    rec[16..20].copy_from_slice(&crc.to_le_bytes());
    atomic_write_bytes(&epoch_path, &rec)?;
    write_lww_epoch_seal(chunks_dir)
}

fn fresh_distinct_lww_epoch(chunks_dir: &Path) -> Result<[u8; 16]> {
    let prev = read_lww_epoch(&chunks_dir.with_file_name(LWW_EPOCH))?;
    let mut next_epoch = new_lww_epoch();
    while prev == Some(next_epoch) {
        next_epoch = new_lww_epoch();
    }
    Ok(next_epoch)
}

/// Returns `true` when `lww_reclaim.epoch` is present and sealed to `chunks/`.
///
/// Enforces three independent checks on both Unix and Windows (and fails closed on platforms
/// without stable file IDs):
/// 1. OS file identity (`(dev, ino)` on Unix; `FILE_ID_INFO` / `GetFileInformationByHandle` on
///    Windows) detects an in-place replacement of `chunks/` by an earlier build while
///    `lww_reclaim.epoch` stays at its original identity, while allowing full-directory copies
///    (`cp -r` / `robocopy` / `RESTORE PITR`) where both `chunks/` and `lww_reclaim.epoch` get
///    new identities.
/// 2. `chunks/repacked` presence must not transition from absent to present without re-sealing.
/// 3. The sampled prefix fingerprint of the anchor pack and `dag_nodes.log` must remain intact
///    (invariant under normal appends and copies, invalidated by an earlier build's repack even
///    after a full-directory copy).
pub(super) fn lww_epoch_seal_valid(chunks_dir: &Path) -> Result<bool> {
    let epoch_path = chunks_dir.with_file_name(LWW_EPOCH);
    if read_lww_epoch(&epoch_path)?.is_none() {
        return Ok(false);
    }
    let seal_path = chunks_dir.with_file_name(LWW_SEAL);
    let raw = match fs::read(&seal_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if raw.len() != LWW_SEAL_LEN
        || &raw[0..4] != LWW_SEAL_MAGIC
        || crc32c(&raw[..140]).to_le_bytes() != raw[140..144]
    {
        return Ok(false);
    }
    let had_repacked = raw[4] != 0;
    let anchor_present = raw[5];
    let seal_chunks_id = &raw[8..32];
    let seal_epoch_id = &raw[32..56];
    let anchor_pack_id = u32::from_le_bytes(raw[56..60].try_into().unwrap());
    let anchor_pack_len = u64::from_le_bytes(raw[60..68].try_into().unwrap());
    let anchor_pack_fp = &raw[68..100];
    let dag_len = u64::from_le_bytes(raw[100..108].try_into().unwrap());
    let dag_fp = &raw[108..140];

    let chunks_id = match path_file_identity(chunks_dir) {
        Ok(id) => id,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::Unsupported
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    };
    let epoch_id = match path_file_identity(&epoch_path) {
        Ok(id) => id,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::Unsupported
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    };
    // In-place replacement of `chunks/` leaves `epoch_id == seal_epoch_id` while changing
    // `chunks_id`. A full directory copy changes both IDs.
    let id_ok = if chunks_id == seal_chunks_id {
        epoch_id == seal_epoch_id
    } else {
        epoch_id != seal_epoch_id
    };
    if !id_ok {
        return Ok(false);
    }
    // A GDPR repack on an earlier build creates `chunks/repacked` without updating the seal.
    if !had_repacked && chunks_dir.join(REPACKED).try_exists()? {
        return Ok(false);
    }
    if anchor_present & 1 != 0 {
        let p = pack_path(chunks_dir, anchor_pack_id);
        match file_prefix_fingerprint(&p, anchor_pack_len)? {
            Some(fp) if fp == anchor_pack_fp => {}
            _ => return Ok(false),
        }
    }
    if anchor_present & 2 != 0 {
        let dag_path = chunks_dir.join("dag_nodes.log");
        match file_prefix_fingerprint(&dag_path, dag_len)? {
            Some(fp) if fp == dag_fp => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

impl MerkleDagStore {
    /// Standalone API calls have no parent row. Record the independent reference
    /// even on a dedup hit against a span or asset. Never called by span ingest.
    pub(crate) fn pin_standalone(&mut self, hash: Hash256) -> Result<()> {
        self.reference_payload(&hash);
        if self.reclaim.standalone.insert(hash) {
            self.reclaim.new_pins.extend_from_slice(&hash_record(hash));
        }
        if self.reclaim.new_pins.len() >= 36 * 1024 {
            self.flush_pins()?;
        }
        Ok(())
    }

    /// Record root hashes of superseded LWW span versions for routine VACUUM reclamation.
    /// Does not hide payloads from reads, PITR, or lagging WAL-pull followers.
    pub(crate) fn queue_reclaim_hashes(
        &mut self,
        hashes: impl IntoIterator<Item = Hash256>,
    ) -> Result<()> {
        for hash in hashes {
            if hash == Hash256::ZERO {
                continue;
            }
            if self.reclaim.reclaim_pending.insert(hash) {
                self.reclaim
                    .new_reclaim_pending
                    .extend_from_slice(&hash_record(hash));
            }
        }
        if self.reclaim.new_reclaim_pending.len() >= 36 * 1024 {
            self.flush_pins()?;
        }
        Ok(())
    }

    pub(super) fn flush_pins(&mut self) -> Result<()> {
        let standalone_path = self.dir.join(STANDALONE);
        Self::append_pin_records_path(&standalone_path, &mut self.reclaim.new_pins)?;
        let reclaim_path = self.dir.with_file_name(RECLAIM_PENDING);
        Self::append_pin_records_path(&reclaim_path, &mut self.reclaim.new_reclaim_pending)
    }

    /// Queue a hash for pruning from `erased_journal` after actual chunk or DAG bytes have been
    /// written to `active_pack` / `pending_dag_buf`. Never removes from `erased_journal` or
    /// rewrites `lww_reclaim.erased` until `commit_durable_erased_unmarks` runs after `sync_data()`.
    pub(super) fn queue_erased_journal_unmark(&mut self, hash: &Hash256) {
        if self.reclaim.erased_journal.contains(hash) {
            self.reclaim.pending_erased_unmarks.insert(*hash);
        }
    }

    /// Commit queued `pending_erased_unmarks` into `lww_reclaim.erased` ONLY after the
    /// underlying packfile and DAG log bytes have been durably synced (`sync_data()`), and only
    /// for hashes physically verified present in the store (`contains_chunk` / `contains_node`).
    pub(super) fn commit_durable_erased_unmarks(&mut self) -> Result<()> {
        if self.reclaim.pending_erased_unmarks.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.reclaim.pending_erased_unmarks);
        let mut changed = false;
        for h in pending {
            if (self.contains_chunk(&h)? || self.contains_node(&h)?)
                && self.reclaim.erased_journal.remove(&h)
            {
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        let erased_path = self.dir.with_file_name(LWW_ERASED);
        if self.reclaim.erased_journal.is_empty() {
            if erased_path.try_exists()? {
                fs::remove_file(&erased_path)?;
                if let Some(parent) = erased_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    crate::storage::kernel_io::sync_dir(parent)?;
                }
            }
        } else {
            let bytes: Vec<u8> = self
                .reclaim
                .erased_journal
                .iter()
                .copied()
                .flat_map(hash_record)
                .collect();
            atomic_write_bytes(&erased_path, &bytes)?;
            if let Some(parent) = erased_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                crate::storage::kernel_io::sync_dir(parent)?;
            }
        }
        Ok(())
    }

    fn append_pin_records_path(path: &Path, buf: &mut Vec<u8>) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        let disk_len = f.metadata()?.len();
        let len = disk_len - disk_len % 36;
        if len != disk_len {
            f.set_len(len)?;
        }
        if let Err(e) = f.write_all(buf) {
            f.set_len(len)?;
            return Err(e.into());
        }
        f.sync_data()?;
        if len == 0
            && let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        {
            crate::storage::kernel_io::sync_dir(parent)?;
        }
        buf.clear();
        Ok(())
    }

    /// Fast path on writable open: if this store holds no chunks yet, write
    /// `legacy_uploads.migrated` immediately without scanning WAL/segments.
    pub(crate) fn record_legacy_uploads_if_empty(&mut self) -> Result<bool> {
        let marker = self.dir.with_file_name(LEGACY_UPLOADS_MIGRATED);
        if marker.try_exists()? {
            return Ok(true);
        }
        if self.stats.unique_chunks == 0 && self.active_pack_len == 0 && self.active_pack_id == 0 {
            atomic_write_bytes(&marker, b"1")?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// Snapshot captured under a brief write lock for running the one-time legacy upload migration
/// completely off-lock (zero pack/segment/WAL/eval scans while holding `DbInner::write()`).
pub(crate) struct LegacyMigrationSnapshot {
    pub(crate) handle: MerkleReadHandle,
    pub(crate) packs: Vec<(u32, u64)>,
    pub(crate) dag_len: u64,
    pub(crate) pending: HashSet<Hash256>,
    pub(crate) store_roots: MerkleRoots,
}

/// Off-lock classification output committed under a brief final write lock.
pub(crate) struct LegacyMigrationPlan {
    to_queue_reclaim: HashSet<Hash256>,
    legacy_uploads: Vec<Hash256>,
}

impl MerkleDagStore {
    pub(crate) fn snapshot_for_legacy_migration(&mut self) -> Result<LegacyMigrationSnapshot> {
        self.sync_local_only()?;
        let mut store_roots = MerkleRoots::default();
        self.mark_store_roots(&mut store_roots)?;
        let mut packs = Vec::new();
        for id in list_pack_ids(&self.dir)? {
            let len = fs::metadata(pack_path(&self.dir, id))?.len();
            if len > 0 {
                packs.push((id, len));
            }
        }
        packs.sort_unstable();
        let dag_path = self.dir.join("dag_nodes.log");
        let dag_len = if dag_path.is_file() {
            fs::metadata(&dag_path)?.len()
        } else {
            0
        };
        Ok(LegacyMigrationSnapshot {
            handle: self.read_handle(),
            packs,
            dag_len,
            pending: (*self.reclaim.pending).clone(),
            store_roots,
        })
    }

    /// Classify pre-upgrade chunks and unreachable DAG nodes completely off-lock against the
    /// immutable snapshot prefix `(packs, dag_len)`.
    pub(crate) fn plan_legacy_upload_migration_offlock(
        snap: LegacyMigrationSnapshot,
        mut live_roots: MerkleRoots,
        historical_roots: MerkleRoots,
        media_acl_hashes: &HashSet<Hash256>,
    ) -> Result<LegacyMigrationPlan> {
        live_roots.heads.extend(snap.store_roots.heads);
        live_roots.manifests.extend(snap.store_roots.manifests);
        live_roots.chunks.extend(snap.store_roots.chunks);
        live_roots.chunks.extend(media_acl_hashes.iter().copied());
        let handle = &snap.handle;
        let expand_with_deps = |roots: MerkleRoots| -> Result<HashSet<Hash256>> {
            let mut expanded = roots.expand_with(handle)?;
            let mut queue: Vec<Hash256> = expanded.iter().copied().collect();
            while let Some(hash) = queue.pop() {
                if let Some(raw) = handle.read_blob_optional(hash)? {
                    let mut deps = HashSet::new();
                    LocalRepack::protect_dependencies(hash, &raw, &mut deps)?;
                    for dep in deps {
                        if dep != Hash256::ZERO && expanded.insert(dep) {
                            queue.push(dep);
                        }
                    }
                }
            }
            Ok(expanded)
        };
        let live_expanded = expand_with_deps(live_roots)?;
        let historical_expanded = expand_with_deps(historical_roots)?;

        let mut unreachable_dag_nodes = HashSet::new();
        let mut unreachable_dag_chunks = HashSet::new();
        let dag_path = handle.dir.join("dag_nodes.log");
        if snap.dag_len >= 109 && dag_path.is_file() {
            let complete = snap.dag_len / 109;
            let file = File::open(&dag_path)?;
            let mut reader = std::io::BufReader::new(file);
            let mut rec = [0u8; 109];
            for _ in 0..complete {
                reader.read_exact(&mut rec)?;
                if let Ok(node) = decode_remote_dag_record_any(&rec)
                    && !live_expanded.contains(&node.node_hash)
                    && !snap.pending.contains(&node.node_hash)
                {
                    unreachable_dag_nodes.insert(node.node_hash);
                    if node.chunk_hash != Hash256::ZERO
                        && !live_expanded.contains(&node.chunk_hash)
                        && !snap.pending.contains(&node.chunk_hash)
                    {
                        unreachable_dag_chunks.insert(node.chunk_hash);
                    }
                }
            }
        }

        let mut legacy_seen = HashSet::new();
        let mut legacy_uploads = Vec::new();
        let mut to_queue_reclaim: HashSet<Hash256> = unreachable_dag_nodes;
        let mut classify_chunk = |hash: Hash256| {
            if hash == Hash256::ZERO
                || live_expanded.contains(&hash)
                || snap.pending.contains(&hash)
            {
                return;
            }
            if historical_expanded.contains(&hash) || unreachable_dag_chunks.contains(&hash) {
                to_queue_reclaim.insert(hash);
            } else if legacy_seen.insert(hash) {
                legacy_uploads.push(hash);
            }
        };
        for &(id, len) in &snap.packs {
            let path = pack_path(&handle.dir, id);
            if !path.is_file() {
                continue;
            }
            let file = File::open(&path)?;
            let mut blocks = Vec::new();
            let mut chunks = Vec::new();
            read_raw_pack_records(file.take(len), &mut blocks, &mut chunks)?;
            for block in blocks {
                for (hash, _, _) in block.toc_entries {
                    classify_chunk(hash);
                }
            }
            for (hash, _) in chunks {
                classify_chunk(hash);
            }
        }
        Ok(LegacyMigrationPlan {
            to_queue_reclaim,
            legacy_uploads,
        })
    }

    pub(crate) fn commit_legacy_upload_migration(
        &mut self,
        plan: LegacyMigrationPlan,
    ) -> Result<()> {
        let marker = self.dir.with_file_name(LEGACY_UPLOADS_MIGRATED);
        if marker.try_exists()? {
            return Ok(());
        }
        let mut to_queue = HashSet::new();
        for h in plan.to_queue_reclaim {
            if !self.reclaim.pending.contains(&h) {
                to_queue.insert(h);
            }
        }
        let mut legacy_buf = Vec::new();
        for h in plan.legacy_uploads {
            if !self.reclaim.pending.contains(&h)
                && !self.reclaim.standalone.contains(&h)
                && !self.reclaim.edge_owned.contains_key(&h)
                && self.reclaim.legacy_uploads.insert(h)
            {
                legacy_buf.extend_from_slice(&hash_record(h));
            }
        }
        if !to_queue.is_empty() {
            self.queue_reclaim_hashes(to_queue)?;
            self.flush_pins()?;
        }
        if !legacy_buf.is_empty() {
            let legacy_path = self.dir.with_file_name(LEGACY_UPLOADS);
            Self::append_pin_records_path(&legacy_path, &mut legacy_buf)?;
        }
        atomic_write_bytes(&marker, b"1")?;
        Ok(())
    }

    /// Rotate `lww_reclaim.epoch` to a fresh 128-bit value, durably seal it to `self.dir`,
    /// clear the in-memory `erased_journal` and `pending_erased_unmarks` immediately after the
    /// new epoch + seal succeed on disk, and only AFTER that unlink `lww_reclaim.erased` and
    /// fsync the parent directory.
    ///
    /// Clearing in-memory state immediately after `write_lww_epoch_and_seal` succeeds (before
    /// the fallible unlink and post-unlink `sync_dir`) ensures that even if unlink or post-unlink
    /// `sync_dir` fails (including when `TrajectDb::open` logs the error as non-fatal), the new
    /// epoch is already durably sealed (mismatching all pre-rotation backups) and subsequent GDPR
    /// sweeps in the new epoch will never skip journaling a re-dropped hash due to a stale
    /// in-memory entry.
    fn rotate_lww_epoch_and_clear_erased_with(
        &mut self,
        after_epoch_seal: impl FnOnce() -> Result<()>,
        after_unlink_sync: impl FnOnce() -> Result<()>,
    ) -> Result<[u8; 16]> {
        let next_epoch = fresh_distinct_lww_epoch(&self.dir)?;
        write_lww_epoch_and_seal(&self.dir, next_epoch)?;
        self.reclaim.erased_journal.clear();
        self.reclaim.pending_erased_unmarks.clear();
        after_epoch_seal()?;
        let erased_path = self.dir.with_file_name(LWW_ERASED);
        if erased_path.try_exists()? {
            fs::remove_file(&erased_path)?;
            if let Some(parent) = erased_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                crate::storage::kernel_io::sync_dir(parent)?;
            }
            after_unlink_sync()?;
        }
        Ok(next_epoch)
    }

    fn rotate_lww_epoch_and_clear_erased(&mut self) -> Result<[u8; 16]> {
        self.rotate_lww_epoch_and_clear_erased_with(|| Ok(()), || Ok(()))
    }

    /// Append physically dropped GDPR hashes to the sibling exclusion journal `lww_reclaim.erased`
    /// without rewriting the existing file or rotating `lww_reclaim.epoch`, so unrelated
    /// LWW-reclaimed chunks can still merge from pre-erasure `BASE` backups while physically
    /// erased chunks stay strictly excluded. If the journal would exceed
    /// `MAX_LWW_ERASED_JOURNAL_ENTRIES`, writes and durably seals a fresh `lww_reclaim.epoch`
    /// FIRST, clears in-memory state, and only then removes `lww_reclaim.erased`.
    fn append_erased_journal_or_rotate(
        &mut self,
        hashes: impl IntoIterator<Item = Hash256>,
    ) -> Result<Option<[u8; 16]>> {
        self.append_erased_journal_or_rotate_with(
            hashes,
            MAX_LWW_ERASED_JOURNAL_ENTRIES,
            || Ok(()),
        )
    }

    fn append_erased_journal_or_rotate_with(
        &mut self,
        hashes: impl IntoIterator<Item = Hash256>,
        cap: usize,
        after_epoch_seal: impl FnOnce() -> Result<()>,
    ) -> Result<Option<[u8; 16]>> {
        if !self.reclaim.pending_erased_unmarks.is_empty() {
            self.sync_local_only()?;
        }
        let mut newly = Vec::new();
        let mut seen = HashSet::new();
        for h in hashes {
            if h != Hash256::ZERO
                && !self.reclaim.standalone.contains(&h)
                && !self.reclaim.edge_owned.contains_key(&h)
                && !self.reclaim.erased_journal.contains(&h)
                && seen.insert(h)
            {
                newly.push(h);
            }
        }
        if newly.is_empty() {
            return Ok(None);
        }
        if self.reclaim.erased_journal.len().saturating_add(newly.len()) > cap {
            let next_epoch =
                self.rotate_lww_epoch_and_clear_erased_with(after_epoch_seal, || Ok(()))?;
            return Ok(Some(next_epoch));
        }
        let mut buf = Vec::with_capacity(newly.len() * 36);
        for h in &newly {
            buf.extend_from_slice(&hash_record(*h));
        }
        let erased_path = self.dir.with_file_name(LWW_ERASED);
        Self::append_pin_records_path(&erased_path, &mut buf)?;
        for h in newly {
            self.reclaim.erased_journal.insert(h);
        }
        Ok(None)
    }

    pub(crate) fn read_lww_erased_exclusions(src: &Path) -> Result<HashSet<Hash256>> {
        read_hashes(&src.join(LWW_ERASED))
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn migrate_legacy_uploads_if_needed(
        &mut self,
        live_roots: MerkleRoots,
        historical_roots: MerkleRoots,
        media_acl_hashes: &HashSet<Hash256>,
    ) -> Result<()> {
        let marker = self.dir.with_file_name(LEGACY_UPLOADS_MIGRATED);
        if marker.try_exists()? {
            return Ok(());
        }
        if self.record_legacy_uploads_if_empty()? {
            return Ok(());
        }
        let snap = self.snapshot_for_legacy_migration()?;
        let plan = Self::plan_legacy_upload_migration_offlock(
            snap,
            live_roots,
            historical_roots,
            media_acl_hashes,
        )?;
        self.commit_legacy_upload_migration(plan)
    }

    pub(crate) fn legacy_uploads(&self) -> &HashSet<Hash256> {
        &self.reclaim.legacy_uploads
    }

    pub(crate) fn lww_repacked(&self) -> Result<bool> {
        Ok(self.dir.with_file_name(LWW_REPACKED).try_exists()?)
    }

    /// Initialize or validate `lww_reclaim.epoch` + `lww_reclaim.seal` on writable open.
    /// If the existing seal is invalid (e.g., `chunks/` was replaced in place during a rollback
    /// to an earlier build), rotates to a fresh 128-bit GDPR epoch (failing closed against any
    /// backup taken prior to the replacement), seals it to the current `chunks/`, removes
    /// `lww_reclaim.erased`, and clears the in-memory `erased_journal` + `pending_erased_unmarks`
    /// so subsequent GDPR sweeps in the new epoch always journal newly dropped hashes.
    pub(crate) fn sync_lww_epoch_on_open(&mut self) -> Result<()> {
        if !self.dir.is_dir() {
            return Ok(());
        }
        if lww_epoch_seal_valid(&self.dir)? {
            return Ok(());
        }
        self.rotate_lww_epoch_and_clear_erased()?;
        Ok(())
    }

    /// Copy routine LWW reclamation and legacy-upload journals from `src` to a staged PITR
    /// directory and refresh `lww_reclaim.seal` for `stage/chunks`. Drops `lww_reclaim.epoch`,
    /// `lww_reclaim.seal`, and `lww_reclaim.erased` if the source journal is unsealed or corrupt
    /// (fail closed).
    pub(crate) fn stage_lww_reclaim_journals(src: &Path, stage: &Path) -> Result<()> {
        for name in [LWW_REPACKED, LEGACY_UPLOADS, LEGACY_UPLOADS_MIGRATED] {
            let from = src.join(name);
            let to = stage.join(name);
            if from.try_exists()? {
                fs::copy(&from, &to)?;
                crate::storage::kernel_io::open_file_for_sync(&to)?.sync_all()?;
            } else if to.try_exists()? {
                fs::remove_file(&to)?;
            }
        }
        let src_epoch = src.join(LWW_EPOCH);
        let stage_epoch = stage.join(LWW_EPOCH);
        let stage_seal = stage.join(LWW_SEAL);
        let src_erased = src.join(LWW_ERASED);
        let stage_erased = stage.join(LWW_ERASED);
        let erased_ok = Self::read_lww_erased_exclusions(src).is_ok();
        if src_epoch.try_exists()? && lww_epoch_seal_valid(&src.join("chunks"))? && erased_ok {
            fs::copy(&src_epoch, &stage_epoch)?;
            crate::storage::kernel_io::open_file_for_sync(&stage_epoch)?.sync_all()?;
            if src_erased.try_exists()? {
                fs::copy(&src_erased, &stage_erased)?;
                crate::storage::kernel_io::open_file_for_sync(&stage_erased)?.sync_all()?;
            } else if stage_erased.try_exists()? {
                fs::remove_file(&stage_erased)?;
            }
            write_lww_epoch_seal(&stage.join("chunks"))?;
        } else {
            for p in [stage_epoch, stage_seal, stage_erased] {
                if p.try_exists()? {
                    fs::remove_file(&p)?;
                }
            }
        }
        Ok(())
    }

    /// Decide whether `RESTORE PITR ... BASE` may merge missing chunks and DAG nodes from
    /// `backup` into `stage/chunks`.
    ///
    /// Returns `true` ONLY when:
    /// 1. `src` has run a routine LWW sweep (`lww_reclaim.repacked` is present),
    /// 2. `src` has no pending GDPR purge (`chunks/purge.pending`),
    /// 3. `src`'s `lww_reclaim.epoch` is sealed to `src/chunks` (valid OS file identity,
    ///    `chunks/repacked` consistency, and anchor pack/DAG prefix fingerprints) and
    ///    `src/lww_reclaim.erased` (if present) passes full CRC validation, and
    /// 4. Either `backup/lww_reclaim.epoch` matches `src/lww_reclaim.epoch` (so
    ///    `merge_missing_from_excluding` excludes every hash in `src/lww_reclaim.erased`, which
    ///    records all physically dropped GDPR hashes in this epoch without excluding
    ///    content-shared hashes that were kept live from any `backup/chunks/purge.pending`),
    ///    OR `backup` predates this release (no `backup/lww_reclaim.epoch`) and neither `src`
    ///    nor `backup` has ever run a GDPR repack (`chunks/repacked` absent on both, and
    ///    `backup/chunks/purge.pending` absent).
    pub(crate) fn can_merge_base_backup_chunks(src: &Path, backup: &Path) -> Result<bool> {
        if !src.join(LWW_REPACKED).try_exists()? {
            return Ok(false);
        }
        let src_chunks = src.join("chunks");
        let bak_chunks = backup.join("chunks");
        if src_chunks.join(PENDING).try_exists()? {
            return Ok(false);
        }
        if !lww_epoch_seal_valid(&src_chunks)? {
            return Ok(false);
        }
        if Self::read_lww_erased_exclusions(src).is_err() {
            return Ok(false);
        }
        let Some(src_epoch) = read_lww_epoch(&src.join(LWW_EPOCH))? else {
            return Ok(false);
        };
        match read_lww_epoch(&backup.join(LWW_EPOCH))? {
            Some(bak_epoch) => Ok(bak_epoch == src_epoch),
            None => Ok(!src_chunks.join(REPACKED).try_exists()?
                && !bak_chunks.join(REPACKED).try_exists()?
                && !bak_chunks.join(PENDING).try_exists()?),
        }
    }

    /// Merge any chunks and DAG nodes present in `other_dir` that are missing from this store.
    /// Used by purge-free tape restore when live packs were repacked by routine LWW reclamation.
    pub(crate) fn merge_missing_from(&mut self, other_dir: &Path) -> Result<usize> {
        self.merge_missing_from_excluding(other_dir, &HashSet::new())
    }

    /// Merge chunks and DAG nodes present in `other_dir` that are missing from this store,
    /// never merging any hash present in `excluded`.
    ///
    /// Intentionally does NOT read `other_dir/purge.pending`: `queue_purge` writes the erased
    /// user's full expanded closure (including content-shared hashes still live for other users)
    /// into `chunks/purge.pending`. For same-epoch `RESTORE PITR ... BASE`,
    /// `can_merge_base_backup_chunks` already fails closed while `src/chunks/purge.pending`
    /// exists, and once the GDPR sweep publishes, every hash actually physically dropped in this
    /// epoch is recorded in `src/lww_reclaim.erased` (`excluded`), while content-shared hashes
    /// kept live for other users remain mergeable. For pre-release backups without
    /// `lww_reclaim.epoch`, `can_merge_base_backup_chunks` requires `backup/chunks/purge.pending`
    /// to be absent.
    pub(crate) fn merge_missing_from_excluding(
        &mut self,
        other_dir: &Path,
        excluded: &HashSet<Hash256>,
    ) -> Result<usize> {
        if !other_dir.is_dir() {
            return Ok(0);
        }
        let other = Self::open_with_pin_recovery(
            other_dir,
            self.key_ring.clone(),
            self.max_ram_index_entries,
            false,
        )?;
        let other_handle = other.read_handle();
        let mut added = 0usize;
        self.begin_solid_batch();
        for id in list_pack_ids(other_dir)? {
            let path = pack_path(other_dir, id);
            let len = fs::metadata(&path)?.len();
            if len == 0 {
                continue;
            }
            let file = File::open(&path)?;
            let mut blocks = Vec::new();
            let mut chunks = Vec::new();
            read_raw_pack_records(file.take(len), &mut blocks, &mut chunks)?;
            for block in blocks {
                for (hash, _, _) in block.toc_entries {
                    if excluded.contains(&hash) {
                        continue;
                    }
                    if !self.contains_chunk(&hash)? {
                        let raw = other_handle.read_blob(hash)?;
                        self.copy_repacked_chunk(hash, &raw)?;
                        added += 1;
                    }
                }
            }
            for (hash, record) in chunks {
                if excluded.contains(&hash) {
                    continue;
                }
                if !self.contains_chunk(&hash)? {
                    let raw = other_handle.decode_remote_chunk_record(hash, &record)?;
                    self.copy_repacked_chunk(hash, &raw)?;
                    added += 1;
                }
            }
        }
        self.end_solid_batch()?;
        let dag_path = other_dir.join("dag_nodes.log");
        if dag_path.is_file() {
            let dag_len = fs::metadata(&dag_path)?.len();
            if dag_len.checked_rem(109) != Some(0) {
                return Err(DbError::Corruption("truncated DAG log during merge".into()));
            }
            let file = File::open(&dag_path)?;
            let mut reader = std::io::BufReader::new(file);
            let mut rec = [0u8; 109];
            let mut batch = Vec::new();
            for _ in 0..dag_len / 109 {
                reader.read_exact(&mut rec)?;
                let node = decode_remote_dag_record_any(&rec)?;
                if excluded.contains(&node.node_hash) || excluded.contains(&node.chunk_hash) {
                    continue;
                }
                if !self.contains_node(&node.node_hash)? {
                    batch.push(node);
                    added += 1;
                    if batch.len() == 8192 {
                        self.commit_prepared_dag_nodes(std::mem::take(&mut batch))?;
                        self.flush_local_batch(false)?;
                    }
                }
            }
            self.commit_prepared_dag_nodes(batch)?;
        }
        if added > 0 {
            if self.disk_index_entries() > 0 {
                self.spill_ram_index_to_disk()?;
            } else {
                self.flush_local_batch(true)?;
            }
        }
        Ok(added)
    }

    /// Digest that identifies a user in the edge-sync ownership journal, so the
    /// journal stores no user identifier.
    pub(crate) fn edge_owner_digest(user_id: &str) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-edge-chunk-owner-v1\0");
        h.update(user_id.as_bytes());
        h.finalize()
    }

    fn edge_refs_path(&self) -> PathBuf {
        self.dir.with_file_name(EDGE_OWNERS)
    }

    /// Record chunks pushed through edge sync on behalf of `owner` (see
    /// [`Self::edge_owner_digest`]). Like a standalone pin, an owned chunk is never
    /// erased; erasing the owner drops its records, after which the chunk is erased
    /// unless another owner, a standalone pin or a live row still references it.
    /// `lsn` is the local WAL position at the push, so a WAL replay of an earlier
    /// erasure never drops records written after it. Durable before returning.
    ///
    /// A chunk already recorded for `owner` appends nothing, so repeated pushes do
    /// not grow the journal. The kept record was written after the owner's last
    /// completed erasure (a crash during an erasure is finished by the WAL replay at
    /// open, before any push), so it protects the chunk until the owner's next
    /// erasure, as a new record would.
    pub(crate) fn pin_edge_owned(
        &mut self,
        hashes: impl IntoIterator<Item = Hash256>,
        owner: &[u8; 32],
        lsn: u64,
    ) -> Result<()> {
        let mut added = HashSet::new();
        let mut bytes = Vec::new();
        for hash in hashes {
            self.reference_payload(&hash);
            if !self.reclaim.edge_refs.contains_key(&(*owner, hash)) && added.insert(hash) {
                bytes.extend_from_slice(&edge_record(owner, &hash, lsn));
            }
        }
        if added.is_empty() {
            return Ok(());
        }
        let path = self.edge_refs_path();
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        let disk_len = f.metadata()?.len();
        let len = disk_len - disk_len % EDGE_RECORD_LEN as u64;
        if len != disk_len {
            f.set_len(len)?;
        }
        if let Err(e) = f.write_all(&bytes) {
            f.set_len(len)?;
            return Err(e.into());
        }
        f.sync_data()?;
        if len == 0
            && let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        {
            crate::storage::kernel_io::sync_dir(parent)?;
        }
        for hash in added {
            *self.reclaim.edge_owned.entry(hash).or_default() += 1;
            self.reclaim.edge_refs.insert((*owner, hash), lsn);
        }
        self.reclaim.edge_generation = self.reclaim.edge_generation.wrapping_add(1);
        Ok(())
    }

    /// Chunks recorded for `owner` by edge sync. With `before_lsn`, only records
    /// written before that WAL position (a WAL replay of an erasure).
    pub(crate) fn edge_owner_hashes(
        &self,
        owner: &[u8; 32],
        before_lsn: Option<u64>,
    ) -> HashSet<Hash256> {
        self.reclaim
            .edge_refs
            .iter()
            .filter(|(key, lsn)| edge_record_released(&key.0, **lsn, owner, before_lsn))
            .map(|(key, _)| key.1)
            .collect()
    }

    /// Drop `owner`'s edge-sync records after their hashes were journaled by
    /// [`Self::queue_purge`]. A hash no other owner or standalone pin protects
    /// becomes erased now, as it does after a reopen.
    pub(crate) fn release_edge_owner(
        &mut self,
        owner: &[u8; 32],
        before_lsn: Option<u64>,
    ) -> Result<()> {
        let released: Vec<Hash256> = self
            .reclaim
            .edge_refs
            .iter()
            .filter(|(key, lsn)| edge_record_released(&key.0, **lsn, owner, before_lsn))
            .map(|(key, _)| key.1)
            .collect();
        if released.is_empty() {
            return Ok(());
        }
        // The rewrite also drops any duplicate records of one (owner, hash).
        let bytes: Vec<u8> = self
            .reclaim
            .edge_refs
            .iter()
            .filter(|(key, lsn)| !edge_record_released(&key.0, **lsn, owner, before_lsn))
            .flat_map(|(key, lsn)| edge_record(&key.0, &key.1, *lsn))
            .collect();
        atomic_write_bytes(&self.edge_refs_path(), &bytes)?;
        for hash in &released {
            self.reclaim.edge_refs.remove(&(*owner, *hash));
            let gone = match self.reclaim.edge_owned.get_mut(hash) {
                Some(count) => {
                    *count = count.saturating_sub(1);
                    *count == 0
                }
                None => false,
            };
            if gone {
                self.reclaim.edge_owned.remove(hash);
            }
        }
        self.reclaim.edge_generation = self.reclaim.edge_generation.wrapping_add(1);
        self.invalidate_visibility();
        for hash in released {
            if self.reclaim.pending.contains(&hash)
                && !self.reclaim.standalone.contains(&hash)
                && !self.reclaim.edge_owned.contains_key(&hash)
            {
                self.reclaim.erased.insert(hash);
            }
        }
        Ok(())
    }

    pub(crate) fn requires_segment_only_restore(&self) -> Result<bool> {
        Ok(self.purge_pending() || self.dir.join(REPACKED).try_exists()?)
    }

    fn tape_refs(&self, sid: u64) -> PathBuf {
        self.dir.with_file_name(format!("tape_{sid}.refs"))
    }

    fn tape_digest(&self, sid: u64) -> PathBuf {
        self.dir.with_file_name(format!("tape_{sid}.digest"))
    }

    pub(crate) fn save_tape_roots(&self, sid: u64, digest: Hash256, roots: MerkleRoots) -> Result<()> {
        let hashes = roots.expand(self)?;
        // The digest file ties the inventory to the exact segment, so an
        // inventory moved together with its digest cannot silently unpin the
        // wrong archived payloads. An inventory moved without it is not
        // detected. The digest has its own file because earlier builds read
        // the inventory as a count and records only, and ignore the digest
        // file. Write the digest first, so a new inventory is never visible
        // without it.
        atomic_write_bytes(&self.tape_digest(sid), &digest.0)?;
        let mut bytes = Vec::with_capacity(8 + hashes.len() * 36);
        bytes.extend_from_slice(&(hashes.len() as u64).to_le_bytes());
        bytes.extend(hashes.into_iter().flat_map(hash_record));
        atomic_write_bytes(&self.tape_refs(sid), &bytes)
    }

    pub(crate) fn mark_tape_roots(
        &self, sid: u64, digest: &Hash256, roots: &mut MerkleRoots,
    ) -> Result<bool> {
        let path = self.tape_refs(sid);
        if !path.try_exists()? {
            return Ok(false);
        }
        let bytes = fs::read(&path)?;
        let sized = |header: usize| {
            bytes.len() >= header
                && (bytes.len() - header) as u64
                    == u64::from_le_bytes(bytes[header - 8..header].try_into().unwrap()).saturating_mul(36)
        };
        let mismatch = || {
            DbError::Corruption(format!("tape roots in {path:?} belong to a different segment"))
        };
        // Inventories are 8 + 36n bytes. One that starts with the segment
        // digest is 40 + 36n, so the length alone tells the layouts apart.
        let records = if sized(40) {
            if bytes[..32] != digest.0 {
                return Err(mismatch());
            }
            &bytes[40..]
        } else if sized(8) {
            &bytes[8..]
        } else {
            return Err(DbError::Corruption(format!("invalid tape roots in {path:?}")));
        };
        // Inventories written by earlier builds have no digest file and stay
        // usable without the check.
        match fs::read(self.tape_digest(sid)) {
            Ok(stored) if stored != digest.0 => return Err(mismatch()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        roots.chunks.extend(decode_hashes(&path, records)?);
        Ok(true)
    }

    pub(crate) fn release_tape_roots(&self, sid: u64) {
        // Remove the digest first, so an interrupted release never leaves a digest
        // without its inventory. An earlier build's restore removes only the inventory,
        // so a digest can still be left behind after a rollback; the tape recovery docs
        // say to delete it.
        let _ = fs::remove_file(self.tape_digest(sid));
        let _ = fs::remove_file(self.tape_refs(sid));
    }

    pub(crate) fn purge_pending(&self) -> bool {
        !self.reclaim.pending.is_empty()
    }

    pub(crate) fn reclaim_pending(&self) -> bool {
        !self.reclaim.reclaim_pending.is_empty()
    }

    pub(crate) fn needs_reclaim(&self) -> bool {
        self.purge_pending() || self.reclaim_pending()
    }

    fn purge_candidate(&self, hash: &Hash256) -> bool {
        self.reclaim.pending.contains(hash)
            && !self.reclaim.standalone.contains(hash)
            && !self.reclaim.edge_owned.contains_key(hash)
    }

    pub(crate) fn invalidate_visibility(&mut self) {
        self.reclaim.shared = None;
        self.reclaim.revision = self.reclaim.revision.wrapping_add(1);
    }

    pub(crate) fn needs_visibility(&self) -> bool {
        self.has_erased_payloads() && self.reclaim.shared.is_none()
    }

    pub(crate) fn visibility_revision(&self) -> u64 {
        self.reclaim.revision
    }

    pub(crate) fn install_visibility(
        &mut self, handle: &MerkleReadHandle, revision: u64, shared: HashSet<Hash256>,
    ) {
        if revision == self.reclaim.revision && Arc::ptr_eq(&handle.index, &self.index) {
            self.reclaim.shared = Some(shared);
        }
    }

    pub(crate) fn payload_erased(&self, hash: &Hash256) -> bool {
        self.reclaim.erased.contains(hash)
            && !self.reclaim.shared.as_ref().is_some_and(|s| s.contains(hash))
    }

    pub(crate) fn reference_payload(&mut self, hash: &Hash256) {
        self.reclaim.erased.remove(hash);
        if let Some(watch) = &self.reclaim.reclaim_watch
            && watch.contains(hash)
        {
            self.reclaim.reclaim_rescued.insert(*hash);
        }
    }

    pub(crate) fn set_reclaim_watch(&mut self, watch: Arc<HashSet<Hash256>>) {
        self.reclaim.reclaim_rescued.clear();
        self.reclaim.reclaim_watch = (!watch.is_empty()).then_some(watch);
    }

    pub(crate) fn clear_reclaim_watch(&mut self) {
        self.reclaim.reclaim_watch = None;
        self.reclaim.reclaim_rescued.clear();
    }

    pub(crate) fn reclaim_watch(&self) -> Option<Arc<HashSet<Hash256>>> {
        self.reclaim.reclaim_watch.as_ref().map(Arc::clone)
    }

    pub(crate) fn take_reclaim_rescued_roots(&mut self) -> Option<MerkleRoots> {
        if self.reclaim.reclaim_rescued.is_empty() {
            return None;
        }
        let rescued = std::mem::take(&mut self.reclaim.reclaim_rescued);
        Some(MerkleRoots {
            chunks: rescued,
            ..Default::default()
        })
    }

    pub(crate) fn has_reclaim_watch(&self) -> bool {
        self.reclaim.reclaim_watch.is_some()
    }

    pub(crate) fn needs_reference_tracking(&self) -> bool {
        self.has_erased_payloads() || self.has_reclaim_watch()
    }

    pub(crate) fn has_erased_payloads(&self) -> bool {
        !self.reclaim.erased.is_empty()
    }

    pub(crate) fn pending_references(&self) -> Option<Arc<HashSet<Hash256>>> {
        self.has_erased_payloads().then(|| Arc::clone(&self.reclaim.pending))
    }

    pub(crate) fn compaction_targets(
        &self,
        traces: Option<&HashSet<TraceId>>,
    ) -> Result<HashSet<TraceId>> {
        let idx = self
            .compaction_edges
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx
            .trace_owner_tenant
            .keys()
            .map(|t| TraceId::parse_lossless(t).0)
            .filter(|t| traces.is_none_or(|ids| ids.contains(t)))
            .collect())
    }

    /// Journal the closure before removing the only references to it. WAL replay
    /// is idempotent, including when the candidate was already swept.
    pub(crate) fn queue_purge(
        &mut self,
        mut roots: MerkleRoots,
        traces: &HashSet<TraceId>,
        mut deleted: HashMap<TraceId, HashSet<Hash256>>,
        shared: HashMap<TraceId, HashSet<Hash256>>,
    ) -> Result<()> {
        self.flush_pins()?;
        let affected = |trace: &str| traces.contains(&TraceId::parse_lossless(trace).0);
        // Content ownership is global, but the association between a trace and a
        // recorded compaction belongs to that trace alone.
        let mut exclusive = HashMap::new();
        for (trace, heads) in shared {
            // Inline stateless heads do not have local DAG entries, but still
            // determine which compaction associations can be kept.
            let removed = deleted.remove(&trace).unwrap_or_default();
            let mut gone = MerkleRoots {
                chunks: removed.clone(),
                heads: removed,
                ..Default::default()
            }
            .expand(self)?;
            let live = MerkleRoots {
                chunks: heads.clone(),
                heads,
                ..Default::default()
            }
            .expand(self)?;
            gone.retain(|h| !live.contains(h));
            exclusive.insert(trace, gone);
        }
        let mut retained_edges = Vec::new();
        let mut retained_heads = Vec::new();
        let remove = {
            let idx = self.compaction_edges.read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            roots.compaction(&idx, affected);
            for trace in idx.trace_owner_tenant.keys().filter(|t| affected(t.as_ref())) {
                let Some(gone) = exclusive.get(&TraceId::parse_lossless(trace).0) else {
                    continue;
                };
                let drop_ref = |h: &[u8; 32]| gone.contains(&Hash256(*h));
                if let Some(head) = idx.trace_heads.get(trace)
                    && !drop_ref(head)
                {
                    retained_heads.push((
                        trace.to_string(),
                        idx.trace_owner_tenant[trace].to_string(),
                        *head,
                    ));
                }
                for id in idx.by_trace.get(trace).into_iter().flatten() {
                    let e = &idx.edges_by_id[id];
                    if !drop_ref(&e.pre_compaction_head)
                        && !drop_ref(&e.summary_node_hash)
                        && !e.post_compaction_first_hash.as_ref().is_some_and(drop_ref)
                        && !e.compacted_turn_hashes.iter().any(drop_ref)
                    {
                        retained_edges.push(e.clone());
                    }
                }
            }
            idx.trace_owner_tenant
                .keys()
                .filter(|t| affected(t.as_ref()))
                .map(|t| t.to_string())
                .collect::<HashSet<_>>()
        };
        let mut hashes = roots.expand(self)?;
        hashes.remove(&Hash256::ZERO);
        // Deny newly captured addresses until the engine has applied the row
        // removals and marked surviving references, even on partial failure.
        self.invalidate_visibility();
        self.reclaim.erased.extend(hashes.iter().copied().filter(|h| {
            !self.reclaim.standalone.contains(h) && !self.reclaim.edge_owned.contains_key(h)
        }));
        if !hashes.is_subset(&self.reclaim.pending) {
            hashes.extend(self.reclaim.pending.iter().copied());
            let bytes: Vec<u8> = hashes.iter().copied().flat_map(hash_record).collect();
            atomic_write_bytes(&self.dir.join(PENDING), &bytes)?;
            self.reclaim.pending = Arc::new(hashes);
        }
        let mut created_repacked = false;
        let mut seal_valid_before_repacked = false;
        if !remove.is_empty() {
            // Even a trace with only opaque compaction hashes can retire a log
            // prefix without adding a physical pack candidate.
            if !self.dir.join(REPACKED).try_exists()? {
                seal_valid_before_repacked = lww_epoch_seal_valid(&self.dir)?;
                File::create(self.dir.join(REPACKED))?.sync_all()?;
                crate::storage::kernel_io::sync_dir(&self.dir)?;
                created_repacked = true;
            }
            {
                let mut idx = self.compaction_edges.write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                idx.edges_by_id.retain(|_, e| !remove.contains(&e.trace_id));
                idx.by_trace.retain(|t, _| !remove.contains(t.as_ref()));
                idx.trace_owner_tenant
                    .retain(|t, _| !remove.contains(t.as_ref()));
                idx.trace_heads.retain(|t, _| !remove.contains(t.as_ref()));
                idx.by_trace_summary
                    .retain(|t, _| !remove.contains(t.as_ref()));
                idx.compacted_by_edge
                    .retain(|t, _| !remove.contains(t.as_ref()));
                idx.by_trace_referenced
                    .retain(|t, _| !remove.contains(t.as_ref()));
                idx.summary_depth
                    .retain(|t, _| !remove.contains(t.as_ref()));
                idx.recompute_approx_mem_bytes();
                for edge in retained_edges {
                    idx.validate_and_insert_edge_with_limits(edge, false, false)?;
                }
                for (trace, tenant, head) in retained_heads {
                    idx.set_trace_head_with_limits(&trace, &tenant, head, false, false)?;
                }
            }
            self.rewrite_compaction_edges_log_atomic()?;
        }
        // Do NOT append to `lww_reclaim.erased` here: `chunks/purge.pending` already blocks
        // `RESTORE PITR ... BASE` merging until the GDPR sweep publishes, and journaling only
        // `dropped_purge` at publish time avoids permanently excluding content-shared hashes
        // that remain live for other users. If creating `chunks/repacked` above changed the
        // seal input, refresh the seal only when the prior seal was valid; otherwise rotate
        // fail-closed (epoch + seal written before clearing any stale journal).
        if created_repacked {
            if seal_valid_before_repacked {
                write_lww_epoch_seal(&self.dir)?;
            } else {
                self.rotate_lww_epoch_and_clear_erased()?;
            }
        }
        Ok(())
    }

    pub(crate) fn mark_store_roots(&self, roots: &mut MerkleRoots) -> Result<()> {
        let idx = self.compaction_edges.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        roots.compaction(&idx, |_| true);
        roots.chunks.extend(&self.reclaim.standalone);
        roots.chunks.extend(self.reclaim.edge_owned.keys().copied());
        Ok(())
    }

    /// Called only for the database-owned `chunks` directory, under the data-dir
    /// writer lock. A crash between the two renames rolls back; after publication
    /// the old generation is disposable. Never open an empty replacement store.
    pub(crate) fn recover_repack(dir: &Path) -> Result<()> {
        let work = dir.with_file_name(".chunks-repack");
        if work.try_exists()? {
            if work.is_symlink() || !work.join("repack-v1").is_file() {
                // Only an empty directory can precede creation of the marker.
                // Never recursively remove an unrelated directory on startup.
                fs::remove_dir(&work)?;
                return Ok(());
            }
            let old = work.join("old");
            if old.try_exists()? && !dir.try_exists()? {
                fs::rename(&old, dir)?;
            }
            if !dir.try_exists()? {
                return Err(DbError::Corruption("missing Merkle generation during recovery".into()));
            }
            crate::storage::kernel_io::sync_dir(dir.join(".."))?;
            for path in [old, work.join("new")] {
                if path.try_exists()? {
                    fs::remove_dir_all(path)?;
                }
            }
            crate::storage::kernel_io::sync_dir(&work)?;
            fs::remove_file(work.join("repack-v1"))?;
            fs::remove_dir(work)?;
        }
        Ok(())
    }

    fn copy_repacked_chunk(&mut self, hash: Hash256, raw: &[u8]) -> Result<()> {
        // Match parallel ingest: large passthrough values must not be staged
        // into a single solid block beyond its decompression limit. Images
        // are already encoded: keep keyframes and deltas standalone, like the
        // original image writer, so later sweeps can see each FD01 base.
        if raw.starts_with(IMAGE_MAGIC)
            || raw.starts_with(IMAGE_DELTA_ENVELOPE_MAGIC)
            || (self.use_solid_blocks() && raw.len() >= self.solid_block_target_bytes())
        {
            self.write_chunk_raw_passthrough(hash, raw)?;
            return Ok(());
        }
        self.write_chunk(hash, raw)
    }

}

/// The active pack and DAG log are append-only. Freeze their lengths, not
/// their writers. Publication rechecks both the DB and Merkle generations.
pub(crate) struct LocalRepack {
    handle: MerkleReadHandle,
    packs: Vec<(u32, u64)>,
    dag_len: u64,
    // The compaction log is copied at snapshot time. Even additions that
    // preserve visibility must prevent publishing a stale copy.
    compaction_len: u64,
    standalone_count: usize,
    edge_generation: u64,
    revision: u64,
    erased_count: usize,
    active_kid: Option<u32>,
    candidates: HashSet<Hash256>,
    reclaim_roots: HashSet<Hash256>,
    // GDPR purge hashes omitted during this sweep (triggers GDPR epoch rotation at publish).
    dropped_purge: HashSet<Hash256>,
    // Non-GDPR hashes omitted during routine LWW reclamation (disjoint from `candidates`).
    dropped_reclaim: HashSet<Hash256>,
    // Superseded LWW hashes still pinned by transient WAL/archive/pitr_base/backup retention.
    retained_reclaim: HashSet<Hash256>,
    has_purge_pending: bool,
    max_ram: usize,
    profile: CompressionProfile,
}

impl LocalRepack {
    pub(crate) fn has_reclaim_roots(&self) -> bool {
        !self.reclaim_roots.is_empty()
    }

    pub(crate) fn has_purge_pending(&self) -> bool {
        self.has_purge_pending
    }

    pub(crate) fn clear_reclaim_roots(&mut self) {
        self.reclaim_roots.clear();
    }

    pub(crate) fn dropped_reclaim_set(&self) -> &HashSet<Hash256> {
        &self.dropped_reclaim
    }

    /// Expand `roots` off-lock using the repack snapshot handle and return only the hashes
    /// that overlap `dropped_reclaim`, so the publish write lock never expands unrelated roots.
    pub(crate) fn expand_dropped_reclaim_intersect(
        &self,
        roots: MerkleRoots,
    ) -> Result<HashSet<Hash256>> {
        if self.dropped_reclaim.is_empty() {
            return Ok(HashSet::new());
        }
        let expanded = roots.expand_with(&self.handle)?;
        Ok(expanded
            .into_iter()
            .filter(|h| self.dropped_reclaim.contains(h))
            .collect())
    }

    fn visit_dag(&self, mut visit: impl FnMut(DagNode) -> Result<()>) -> Result<()> {
        if self.dag_len.checked_rem(109) != Some(0) {
            return Err(DbError::Corruption("truncated DAG log during reclaim".into()));
        }
        let file = File::open(self.handle.dir.join("dag_nodes.log"))?;
        let mut reader = std::io::BufReader::new(file);
        let mut rec = [0; 109];
        for _ in 0..self.dag_len / 109 {
            reader.read_exact(&mut rec)?;
            visit(decode_remote_dag_record_any(&rec)?)?;
        }
        Ok(())
    }

    fn purge_candidate(&self, hash: &Hash256) -> bool {
        self.candidates.contains(hash)
    }

    fn expand_reclaim_roots(&self) -> Result<HashSet<Hash256>> {
        let mut expanded = HashSet::new();
        let mut visited_dag = HashSet::new();
        for &root in &self.reclaim_roots {
            if root == Hash256::ZERO || self.purge_candidate(&root) {
                continue;
            }
            if let Some(first_node) = self.handle.resolve_dag_node(root)? {
                let mut cur = Some((root, first_node));
                while let Some((h, node)) = cur {
                    if !visited_dag.insert(h) {
                        break;
                    }
                    if !self.purge_candidate(&h) {
                        expanded.insert(h);
                    }
                    if node.chunk_hash != Hash256::ZERO && !self.purge_candidate(&node.chunk_hash) {
                        expanded.insert(node.chunk_hash);
                    }
                    cur = match node.parent_hash {
                        Some(p) => self.handle.resolve_dag_node(p)?.map(|n| (p, n)),
                        None => None,
                    };
                }
            } else if self.handle.contains_chunk_fast(&root)? {
                expanded.insert(root);
                if let Some(raw) = self.handle.read_blob_optional(root)?
                    && raw.starts_with(FASTCDC_MANIFEST_MAGIC)
                {
                    let mut deps = HashSet::new();
                    Self::protect_dependencies(root, &raw, &mut deps)?;
                    for dep in deps {
                        if dep != Hash256::ZERO && !self.purge_candidate(&dep) {
                            expanded.insert(dep);
                        }
                    }
                }
            }
        }
        Ok(expanded)
    }

    fn protect_dependencies(hash: Hash256, raw: &[u8], live: &mut HashSet<Hash256>) -> Result<()> {
        // Do not interpret plain domain-0 blobs as manifests based on magic alone.
        if raw.starts_with(FASTCDC_MANIFEST_MAGIC) || raw.starts_with(IMAGE_DELTA_ENVELOPE_MAGIC) {
            let mut h = Blake3Hasher::new();
            h.update(&[0]);
            h.update(raw);
            if h.finalize() != hash.0 {
                if raw.starts_with(FASTCDC_MANIFEST_MAGIC) {
                    mark_manifest(raw, live)?;
                } else if raw.len() >= IMAGE_DELTA_ENVELOPE_HEADER_LEN {
                    let mut base = [0; 32];
                    base.copy_from_slice(&raw[4..36]);
                    live.insert(Hash256(base));
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn build(&mut self, roots: MerkleRoots) -> Result<bool> {
        self.build_with_retention(roots, MerkleRoots::default(), MerkleRoots::default())
    }

    pub(crate) fn build_with_retention(
        &mut self,
        roots: MerkleRoots,
        permanent_upload_roots: MerkleRoots,
        transient_retention_roots: MerkleRoots,
    ) -> Result<bool> {
        self.dropped_reclaim.clear();
        self.retained_reclaim.clear();
        let handle = &self.handle;
        let dir = &handle.dir;
        let work = dir.with_file_name(".chunks-repack");
        let dest = work.join("new");
        let mut live = roots.expand_with(handle)?;
        // Erased hashes a live root still reaches are exactly the ones a
        // visibility scan reports as shared. Only the rest need the journal.
        let visible: HashSet<Hash256> = live
            .iter()
            .copied()
            .filter(|h| self.purge_candidate(h))
            .collect();
        let mut permanent_live = if self.reclaim_roots.is_empty() {
            HashSet::new()
        } else {
            permanent_upload_roots.expand_with(handle)?
        };
        let mut retention_live = if self.reclaim_roots.is_empty() {
            HashSet::new()
        } else {
            transient_retention_roots.expand_with(handle)?
        };
        let reclaim_candidates = self.expand_reclaim_roots()?;
        // Retained nodes can share a parent or message with an erased or superseded chain.
        // Nodes kept solely by upload/retention roots extend only `permanent_live`/`retention_live`,
        // never weakening GDPR erasure of `purge_candidate` hashes.
        self.visit_dag(|node| {
            let is_purge = self.purge_candidate(&node.node_hash);
            let is_reclaim = reclaim_candidates.contains(&node.node_hash);
            let kept_live = (!is_purge && !is_reclaim) || live.contains(&node.node_hash);
            let kept_perm = !kept_live && is_reclaim && permanent_live.contains(&node.node_hash);
            let kept_retention =
                !kept_live && !kept_perm && is_reclaim && retention_live.contains(&node.node_hash);
            if kept_live {
                if self.purge_candidate(&node.chunk_hash)
                    || reclaim_candidates.contains(&node.chunk_hash)
                {
                    live.insert(node.chunk_hash);
                }
                let mut parent = node.parent_hash;
                while let Some(h) = parent {
                    let parent_is_cand =
                        self.purge_candidate(&h) || reclaim_candidates.contains(&h);
                    if !parent_is_cand || !live.insert(h) {
                        break;
                    }
                    let Some(p) = handle.get_dag_node(h)? else {
                        return Err(DbError::Corruption("missing shared DAG prefix".into()));
                    };
                    live.insert(p.chunk_hash);
                    parent = p.parent_hash;
                }
            } else if kept_perm || kept_retention {
                let target_set = if kept_perm {
                    &mut permanent_live
                } else {
                    &mut retention_live
                };
                if reclaim_candidates.contains(&node.chunk_hash) {
                    target_set.insert(node.chunk_hash);
                }
                let mut parent = node.parent_hash;
                while let Some(h) = parent {
                    if !reclaim_candidates.contains(&h) || !target_set.insert(h) {
                        break;
                    }
                    let Some(p) = handle.get_dag_node(h)? else {
                        return Err(DbError::Corruption("missing shared DAG prefix".into()));
                    };
                    if reclaim_candidates.contains(&p.chunk_hash) {
                        target_set.insert(p.chunk_hash);
                    }
                    parent = p.parent_hash;
                }
            }
            Ok(())
        })?;
        // When there is no pending erasure journal and every superseded LWW candidate is still
        // pinned by live data, legacy/ACL uploads, or WAL/PITR retention, skip staging a repack.
        let any_reclaim_droppable = reclaim_candidates.iter().any(|h| {
            !live.contains(h) && !permanent_live.contains(h) && !retention_live.contains(h)
        });
        if !self.has_purge_pending && !any_reclaim_droppable {
            return Ok(false);
        }
        if dir.is_symlink() {
            return Err(DbError::Storage(
                "cannot replace symlinked Merkle directory".into(),
            ));
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let kind = entry.file_type()?;
            let pid_seq = |s: &str| {
                s.split_once('.')
                    .is_some_and(|(pid, seq)| pid.parse::<u32>().is_ok() && seq.parse::<u64>().is_ok())
            };
            let known = if kind.is_dir() {
                name == "merkle_idx"
                    || name
                        .strip_prefix("merkle_idx.restore_bak.")
                        .is_some_and(|pid| pid.parse::<u32>().is_ok())
            } else {
                kind.is_file()
                    && (known_chunk_file(&name)
                        || name
                            .strip_suffix(".tmp")
                            .and_then(|s| s.rsplit_once(".restore."))
                            .is_some_and(|(base, suffix)| known_chunk_file(base) && pid_seq(suffix))
                        || name.strip_prefix(".purge.pending.tmp.").is_some_and(pid_seq)
                        || name
                            .strip_prefix(".tmp.compaction_edges.")
                            .and_then(|s| s.strip_suffix(".log"))
                            .is_some_and(pid_seq))
            };
            if !known {
                return Err(DbError::Storage(format!(
                    "unexpected Merkle entry during reclaim: {name}"
                )));
            }
        }
        MerkleDagStore::recover_repack(dir)?;
        fs::create_dir(&work)?;
        File::create(work.join("repack-v1"))?.sync_all()?;
        let work_dir = crate::storage::kernel_io::DirSync::open(&work)?;
        work_dir.sync_all()?;
        fs::create_dir(&dest)?;
        // Only write the GDPR repack marker when a purge journal is being swept or was
        // already set by an earlier purge; routine LWW sweeps record `lww_reclaim.repacked`
        // outside `chunks/` so both offloaded and non-offloaded tape restores merge safely.
        if self.has_purge_pending || dir.join(REPACKED).try_exists()? {
            File::create(dest.join(REPACKED))?.sync_all()?;
        }
        for name in ["compaction_edges.log", STANDALONE] {
            let src = dir.join(name);
            if src.try_exists()? {
                fs::copy(src, dest.join(name))?;
                crate::storage::kernel_io::open_file_for_sync(dest.join(name))?.sync_all()?;
            }
        }
        let mut out = MerkleDagStore::open_with_max_ram_index_entries(
            &dest, handle.key_ring.clone(), self.max_ram,
        )?.with_profile(self.profile);
        let mut deferred = HashSet::new();
        out.begin_solid_batch();
        let should_drop = |hash: &Hash256,
                           live: &HashSet<Hash256>,
                           permanent_live: &HashSet<Hash256>,
                           retention_live: &HashSet<Hash256>| {
            (self.purge_candidate(hash) && !live.contains(hash))
                || (reclaim_candidates.contains(hash)
                    && !live.contains(hash)
                    && !permanent_live.contains(hash)
                    && !retention_live.contains(hash))
        };
        // Validate one bounded pack at a time. A partial parse must never be
        // published: the upload reader deliberately tolerates a torn tail.
        for &(id, len) in &self.packs {
            let mut blocks = Vec::new();
            let mut chunks = Vec::new();
            let file = File::open(pack_path(&handle.dir, id))?;
            read_raw_pack_records(file.take(len), &mut blocks, &mut chunks)?;
            let parsed = blocks.iter().map(|b| b.record_bytes.len() as u64).sum::<u64>()
                + chunks.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
            if parsed != len {
                return Err(DbError::Corruption(format!("incomplete Merkle pack {id}")));
            }
            for block in blocks {
                // Re-encode encrypted stores through the current key ring; a
                // block may predate an upgrade or key rotation.
                let mixed = handle.key_ring.is_some()
                    || block
                        .toc_entries
                        .iter()
                        .any(|(h, _, _)| should_drop(h, &live, &permanent_live, &retention_live));
                for &(hash, _, size) in &block.toc_entries {
                    if should_drop(&hash, &live, &permanent_live, &retention_live) {
                        deferred.insert(hash);
                        continue;
                    }
                    // FM01-sized entries can hide independent manifest
                    // references in solid blocks. Older repacks could also
                    // put a rescued FD01 delta in a solid block, so check any
                    // entry long enough for an envelope even when the
                    // unencrypted block itself is copied unchanged.
                    if mixed
                        || size % 32 == 16
                        || size as usize >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                    {
                        let raw = handle.read_blob(hash)?;
                        let perm_only = reclaim_candidates.contains(&hash)
                            && !live.contains(&hash)
                            && permanent_live.contains(&hash);
                        let retention_only = reclaim_candidates.contains(&hash)
                            && !live.contains(&hash)
                            && !perm_only
                            && retention_live.contains(&hash);
                        if perm_only {
                            Self::protect_dependencies(hash, &raw, &mut permanent_live)?;
                        } else if retention_only {
                            Self::protect_dependencies(hash, &raw, &mut retention_live)?;
                        } else {
                            Self::protect_dependencies(hash, &raw, &mut live)?;
                        }
                        if mixed && !out.contains_chunk(&hash)? {
                            out.copy_repacked_chunk(hash, &raw)?;
                        }
                    }
                }
                if !mixed {
                    let pre = PrecompressedSolidBlock {
                        toc_entries: block.toc_entries,
                        raw_len: block.block_raw_len,
                        record_bytes: block.record_bytes,
                    };
                    out.write_solid_block_record(&pre, None, false)?;
                }
            }
            for (hash, record) in chunks {
                if should_drop(&hash, &live, &permanent_live, &retention_live) {
                    deferred.insert(hash);
                    continue;
                }
                let raw = handle.decode_remote_chunk_record(hash, &record)?;
                let perm_only = reclaim_candidates.contains(&hash)
                    && !live.contains(&hash)
                    && permanent_live.contains(&hash);
                let retention_only = reclaim_candidates.contains(&hash)
                    && !live.contains(&hash)
                    && !perm_only
                    && retention_live.contains(&hash);
                if perm_only {
                    Self::protect_dependencies(hash, &raw, &mut permanent_live)?;
                } else if retention_only {
                    Self::protect_dependencies(hash, &raw, &mut retention_live)?;
                } else {
                    Self::protect_dependencies(hash, &raw, &mut live)?;
                }
                if !out.contains_chunk(&hash)? {
                    let compressed = match &handle.key_ring {
                        Some(ring) => ring.decrypt(&hash.0, &record[44..])?,
                        None => record[44..].to_vec(),
                    };
                    out.write_chunk_compressed(hash, &raw, compressed)?;
                }
            }
        }
        // A rescued delta or manifest can make another deferred candidate
        // live, which in turn needs its own base. Queue each newly live
        // candidate exactly once, independent of pack order and chain depth.
        // Dependencies of live roots join `live` so the purge journal below keeps
        // erased bases hidden; dependencies of upload/retention-only chunks stay in their tier.
        let mut rescue: Vec<Hash256> = deferred
            .iter()
            .copied()
            .filter(|h| !should_drop(h, &live, &permanent_live, &retention_live))
            .collect();
        let mut rescued = HashSet::new();
        while let Some(hash) = rescue.pop() {
            if !rescued.insert(hash) {
                continue;
            }
            let raw = handle.read_blob(hash)?;
            let mut deps = HashSet::new();
            Self::protect_dependencies(hash, &raw, &mut deps)?;
            let perm_only = reclaim_candidates.contains(&hash)
                && !live.contains(&hash)
                && permanent_live.contains(&hash);
            let retention_only = reclaim_candidates.contains(&hash)
                && !live.contains(&hash)
                && !perm_only
                && retention_live.contains(&hash);
            for child in deps {
                let inserted = if perm_only {
                    permanent_live.insert(child)
                } else if retention_only {
                    retention_live.insert(child)
                } else {
                    live.insert(child)
                };
                if inserted
                    && deferred.contains(&child)
                    && !should_drop(&child, &live, &permanent_live, &retention_live)
                {
                    rescue.push(child);
                }
            }
            if !out.contains_chunk(&hash)? {
                out.copy_repacked_chunk(hash, &raw)?;
            }
        }
        out.end_solid_batch()?;
        let mut batch = Vec::new();
        let mut dropped_nodes = HashSet::new();
        self.visit_dag(|node| {
            if !should_drop(&node.node_hash, &live, &permanent_live, &retention_live) {
                batch.push(node);
                if batch.len() == 8192 {
                    out.commit_prepared_dag_nodes(std::mem::take(&mut batch))?;
                    out.flush_local_batch(false)?;
                }
            } else {
                dropped_nodes.insert(node.node_hash);
            }
            Ok(())
        })?;
        out.commit_prepared_dag_nodes(batch)?;
        let mut dropped_reclaim = HashSet::new();
        let mut dropped_purge = HashSet::new();
        for h in deferred {
            if should_drop(&h, &live, &permanent_live, &retention_live) {
                if self.purge_candidate(&h) {
                    dropped_purge.insert(h);
                } else {
                    dropped_reclaim.insert(h);
                }
            }
        }
        for h in dropped_nodes {
            if self.purge_candidate(&h) {
                dropped_purge.insert(h);
            } else {
                dropped_reclaim.insert(h);
            }
        }
        let has_dropped_reclaim = !dropped_reclaim.is_empty();
        if !self.has_purge_pending && !has_dropped_reclaim {
            drop(out);
            MerkleDagStore::recover_repack(dir)?;
            return Ok(false);
        }
        // Only spill the RAM index to `merkle_idx/` if live entries actually
        // exceeded `max_ram_index_entries` during the repack; otherwise flushing
        // local pack/DAG files avoids inflating `chunks/` with an unneeded disk index.
        if out.disk_index_entries() > 0 {
            out.spill_ram_index_to_disk()?;
        } else {
            out.flush_local_batch(true)?;
        }
        drop(out);
        // The purge journal is not copied into the new generation. Rebuild it
        // from the erased hashes whose bytes stay behind only as a dependency
        // of a surviving FD01 delta, manifest or DAG node, so they remain
        // hidden after publication and reopen. A sweep that keeps no such
        // bytes publishes without a journal.
        let retained: Vec<u8> = live
            .iter()
            .copied()
            .filter(|h| self.purge_candidate(h) && !visible.contains(h))
            .flat_map(hash_record)
            .collect();
        if !retained.is_empty() {
            atomic_write_bytes(&dest.join(PENDING), &retained)?;
        }
        // Keep only those superseded LWW candidates pinned solely by transient
        // WAL / wal_archive / pitr_base / local backup retention (not permanent ACL/legacy
        // uploads) so a later VACUUM sweeps them once WAL/PITR retention rotates out.
        let retained_reclaim: HashSet<Hash256> = reclaim_candidates
            .iter()
            .copied()
            .filter(|h| {
                !self.purge_candidate(h)
                    && !live.contains(h)
                    && !permanent_live.contains(h)
                    && retention_live.contains(h)
            })
            .collect();
        crate::storage::kernel_io::sync_dir(dest)?;
        self.dropped_purge = dropped_purge;
        self.dropped_reclaim = dropped_reclaim;
        self.retained_reclaim = retained_reclaim;
        Ok(true)
    }

    // The snapshot prefix is immutable. While writers are quiescent, carry
    // forward just the appended records and any snapshot addresses they reuse.
    fn catch_up(
        &mut self,
        store: &mut MerkleDagStore,
        extra_roots: Option<MerkleRoots>,
    ) -> Result<()> {
        store.sync_local_only()?;
        let extra_live = match extra_roots {
            Some(roots) => roots.expand_with(&self.handle)?,
            None => HashSet::new(),
        };
        let &(first, offset) = self.packs.last()
            .ok_or_else(|| DbError::Corruption("missing active pack at snapshot".into()))?;
        let dag_len = store.dag_log.metadata()?.len();
        if (first, offset) == (store.active_pack_id, store.active_pack_len)
            && dag_len == self.dag_len
            && self.erased_count == store.reclaim.erased.len()
            && extra_live.is_empty()
        {
            return Ok(());
        }
        let dest = store.dir.with_file_name(".chunks-repack").join("new");
        let mut out = MerkleDagStore::open_with_max_ram_index_entries(
            &dest, self.handle.key_ring.clone(), self.max_ram,
        )?.with_profile(self.profile);
        // Re-referenced GDPR purge candidates are tracked strictly via `store.reclaim.erased`;
        // `extra_live` (concurrent table/WAL/ACL roots) rescues ONLY omitted routine LWW drops
        // and never resurrects a GDPR-erased purge candidate.
        let mut needed: HashSet<_> = self
            .candidates
            .difference(&store.reclaim.erased)
            .copied()
            .collect();
        for h in extra_live {
            if self.dropped_reclaim.contains(&h) {
                needed.insert(h);
            }
        }
        out.begin_solid_batch();
        for id in first..=store.active_pack_id {
            let mut file = File::open(pack_path(&store.dir, id))?;
            let start = if id == first { offset } else { 0 };
            file.seek(SeekFrom::Start(start))?;
            let len = file.metadata()?.len();
            let mut blocks = Vec::new();
            let mut chunks = Vec::new();
            read_raw_pack_records(file, &mut blocks, &mut chunks)?;
            let parsed = blocks.iter().map(|b| b.record_bytes.len() as u64).sum::<u64>()
                + chunks.iter().map(|(_, b)| b.len() as u64).sum::<u64>();
            if start.checked_add(parsed) != Some(len) {
                return Err(DbError::Corruption(format!("incomplete Merkle pack tail {id}")));
            }
            for block in blocks {
                for &(hash, _, size) in &block.toc_entries {
                    if size % 32 == 16
                        || size as usize >= IMAGE_DELTA_ENVELOPE_HEADER_LEN
                        || self.handle.key_ring.is_some()
                    {
                        let raw = self.handle.read_blob(hash)?;
                        Self::protect_dependencies(hash, &raw, &mut needed)?;
                        if self.handle.key_ring.is_some() {
                            out.copy_repacked_chunk(hash, &raw)?;
                        }
                    }
                }
                if self.handle.key_ring.is_none() {
                    out.write_solid_block_record(&PrecompressedSolidBlock {
                        toc_entries: block.toc_entries,
                        raw_len: block.block_raw_len,
                        record_bytes: block.record_bytes,
                    }, None, false)?;
                }
            }
            for (hash, record) in chunks {
                let raw = self.handle.decode_remote_chunk_record(hash, &record)?;
                Self::protect_dependencies(hash, &raw, &mut needed)?;
                out.copy_repacked_chunk(hash, &raw)?;
            }
        }
        let mut records = Vec::new();
        read_raw_dags_from_log(&store.dir.join("dag_nodes.log"), self.dag_len, &mut records)?;
        if self.dag_len + records.len() as u64 * 109 != dag_len {
            return Err(DbError::Corruption("incomplete Merkle DAG tail".into()));
        }
        let mut nodes = Vec::with_capacity(records.len());
        for (_, record) in records {
            let node = decode_remote_dag_record_any(&record)?;
            needed.extend(node.parent_hash);
            needed.insert(node.chunk_hash);
            nodes.push(node);
        }
        // A new DAG suffix, manifest or dedup-only put may point into the
        // omitted prefix. Follow these dependencies even if no pack grew.
        let mut visited = HashSet::new();
        while !needed.is_empty() {
            for h in std::mem::take(&mut needed) {
                let was_omitted =
                    self.dropped_reclaim.contains(&h) || self.purge_candidate(&h);
                if !was_omitted || !visited.insert(h) {
                    continue;
                }
                if let Some(node) = self.handle.get_dag_node(h)? {
                    if !out.contains_node(&h)? {
                        needed.extend(node.parent_hash);
                        needed.insert(node.chunk_hash);
                        nodes.push(node);
                    }
                } else if !out.contains_chunk(&h)? {
                    let raw = self.handle.read_blob(h)?;
                    Self::protect_dependencies(h, &raw, &mut needed)?;
                    out.copy_repacked_chunk(h, &raw)?;
                }
            }
        }
        for h in visited {
            self.dropped_purge.remove(&h);
            self.dropped_reclaim.remove(&h);
        }
        out.end_solid_batch()?;
        out.commit_prepared_dag_nodes(nodes)?;
        if out.disk_index_entries() > 0 {
            out.spill_ram_index_to_disk()?;
        } else {
            out.flush_local_batch(true)?;
        }
        crate::storage::kernel_io::sync_dir(dest)?;
        Ok(())
    }

    pub(crate) fn discard(self) -> Result<()> {
        MerkleDagStore::recover_repack(&self.handle.dir)
    }
}

impl MerkleDagStore {
    #[cfg(test)]
    pub(crate) fn prepare_repack(&mut self, roots: &mut MerkleRoots) -> Result<LocalRepack> {
        self.prepare_repack_with_lww(roots, true)
    }

    pub(crate) fn prepare_repack_with_lww(
        &mut self,
        roots: &mut MerkleRoots,
        include_lww_reclaim: bool,
    ) -> Result<LocalRepack> {
        self.sync_local_only()?;
        self.mark_store_roots(roots)?;
        let dir = &self.dir;
        let mut packs = Vec::new();
        for id in list_pack_ids(dir)? {
            packs.push((id, fs::metadata(pack_path(dir, id))?.len()));
        }
        packs.sort_unstable();
        Ok(LocalRepack {
            handle: self.read_handle(),
            packs,
            dag_len: self.dag_log.metadata()?.len(),
            compaction_len: self.compaction_log.metadata()?.len(),
            standalone_count: self.reclaim.standalone.len(),
            edge_generation: self.reclaim.edge_generation,
            revision: self.reclaim.revision,
            erased_count: self.reclaim.erased.len(),
            active_kid: self.key_ring.as_ref().map(KeyRing::active_kid).transpose()?,
            candidates: self.reclaim.erased.iter().filter(|h| self.purge_candidate(h)).copied().collect(),
            reclaim_roots: if include_lww_reclaim {
                self.reclaim.reclaim_pending.clone()
            } else {
                HashSet::new()
            },
            dropped_purge: HashSet::new(),
            dropped_reclaim: HashSet::new(),
            retained_reclaim: HashSet::new(),
            has_purge_pending: self.purge_pending(),
            max_ram: self.max_ram_index_entries,
            profile: self.compression_profile,
        })
    }

    pub(crate) fn repack_current(&self, plan: &LocalRepack) -> Result<bool> {
        Ok(Arc::ptr_eq(&self.index, &plan.handle.index)
            && self.remote_store.is_none()
            && self.reclaim.standalone.len() == plan.standalone_count
            && self.reclaim.edge_generation == plan.edge_generation
            && self.key_ring.as_ref().map(KeyRing::active_kid).transpose()? == plan.active_kid
            && self.reclaim.revision == plan.revision
            && self.compaction_log.metadata()?.len() == plan.compaction_len
            && self.dag_log.metadata()?.len() >= plan.dag_len
            && plan.packs.last().is_some_and(|&p| p <= (self.active_pack_id, self.active_pack_len)))
    }

    pub(crate) fn repack_readers_active(&self) -> bool {
        // Engine, columnar handle and snapshot. Other handles still hold old offsets.
        Arc::strong_count(&self.index) > 3
    }

    #[cfg(test)]
    pub(crate) fn publish_repack(&mut self, plan: LocalRepack, read_only: &AtomicBool) -> Result<()> {
        self.publish_repack_with_extra(plan, None, read_only)
    }

    pub(crate) fn publish_repack_with_extra(
        &mut self,
        mut plan: LocalRepack,
        extra_roots: Option<MerkleRoots>,
        read_only: &AtomicBool,
    ) -> Result<()> {
        plan.catch_up(self, extra_roots)?;
        let dir = self.dir.clone();
        let work = dir.with_file_name(".chunks-repack");
        let next = work.join("new");
        let old = work.join("old");
        let parent = crate::storage::kernel_io::DirSync::open(dir.join(".."))?;
        let work_dir = crate::storage::kernel_io::DirSync::open(&work)?;
        let cache_bytes = self.index.read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?.max_solid_cache_bytes;
        let (compaction_max_bytes, compaction_per_tenant_bytes) = {
            let idx = self
                .compaction_edges
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (idx.max_mem_bytes, idx.per_tenant_max_mem_bytes)
        };
        let mark_lww_repacked = !plan.dropped_reclaim.is_empty();
        let dropped_purge = std::mem::take(&mut plan.dropped_purge);
        let mut next_reclaim = plan.retained_reclaim.clone();
        next_reclaim.extend(
            self.reclaim
                .reclaim_pending
                .difference(&plan.reclaim_roots)
                .copied(),
        );
        drop(plan);
        // Record every physically omitted GDPR purge candidate (`dropped_purge`) in
        // `lww_reclaim.erased` before swapping in the new generation and removing
        // `chunks/purge.pending`. Content-shared hashes kept live for other users are absent from
        // `dropped_purge`, so they stay eligible for `BASE` backup merging if a later LWW sweep
        // reclaims them. Preserve the sealed `lww_reclaim.epoch` across both routine LWW sweeps
        // and GDPR sweeps within the journal cap; when rotating (cap exceeded or seal invalid),
        // always write and seal the new epoch BEFORE removing `lww_reclaim.erased`.
        let seal_valid = lww_epoch_seal_valid(&dir)?;
        let clear_erased_after_seal = !seal_valid;
        let rotated_epoch = if seal_valid && !dropped_purge.is_empty() {
            self.append_erased_journal_or_rotate(dropped_purge)?
        } else {
            None
        };
        let next_epoch = if let Some(ep) = rotated_epoch {
            ep
        } else if !seal_valid {
            fresh_distinct_lww_epoch(&dir)?
        } else {
            read_lww_epoch(&dir.with_file_name(LWW_EPOCH))?.unwrap_or_else(new_lww_epoch)
        };
        if mark_lww_repacked {
            let lww_marker = dir.with_file_name(LWW_REPACKED);
            if !lww_marker.try_exists()? {
                atomic_write_bytes(&lww_marker, b"1")?;
            }
        }
        work_dir.sync_all()?;
        parent.sync_all()?;
        #[cfg(not(windows))]
        fs::rename(&dir, &old)?;
        #[cfg(windows)]
        self.rename_dir_with_handles_closed(&old, read_only)?;
        let publish = (|| -> Result<Self> {
            work_dir.sync_all()?;
            parent.sync_all()?;
            // Remove any pre-repack remote published watermark BEFORE swapping the newly numbered
            // `chunks/pack_*.pak` directory into place so a crash right after rename cannot leave
            // stale `(pack_id, offset)` positions attached to the new pack files.
            remove_remote_published_watermark(&dir);
            fs::rename(&next, &dir)?;
            write_lww_epoch_and_seal(&dir, next_epoch)?;
            if clear_erased_after_seal {
                let erased_path = dir.with_file_name(LWW_ERASED);
                if erased_path.try_exists()? {
                    fs::remove_file(&erased_path)?;
                }
            }
            let reclaim_path = dir.with_file_name(RECLAIM_PENDING);
            if next_reclaim.is_empty() {
                if reclaim_path.try_exists()? {
                    fs::remove_file(&reclaim_path)?;
                }
            } else {
                let bytes: Vec<u8> = next_reclaim.into_iter().flat_map(hash_record).collect();
                atomic_write_bytes(&reclaim_path, &bytes)?;
            }
            parent.sync_all()?;
            let mut store = Self::open_with_max_ram_index_entries(
                &dir, self.key_ring.clone(), self.max_ram_index_entries,
            )?
            .with_profile(self.compression_profile)
            .with_solid_block_cache_bytes(cache_bytes);
            store.set_compaction_index_budget(
                compaction_max_bytes,
                Some(compaction_per_tenant_bytes),
            );
            Ok(store)
        })();
        match publish {
            Ok(store) => *self = store,
            Err(e) => {
                // Never allow appends to a renamed file descriptor after an I/O failure.
                read_only.store(true, Ordering::Release);
                return Err(e);
            }
        }
        Self::recover_repack(&dir)?;
        parent.sync_all()?;
        Ok(())
    }

    /// Rename this store's directory to `to` with the store's own files closed.
    ///
    /// Windows refuses to rename a directory while any file below it is open (os error 5),
    /// whatever share mode the file was opened with. This store keeps three files in its
    /// directory open: the active pack, `dag_nodes.log` and `compaction_edges.log`. Their
    /// contents are already flushed (`catch_up` ran `sync_local_only`), so they are closed by
    /// replacing each with a read-only handle on the null device. Every write or flush through
    /// such a handle fails, so nothing can be appended before the store is replaced by the
    /// reopened generation, or latched read-only if publication fails.
    ///
    /// If the rename itself fails, the directory has not moved: the three files are reopened in
    /// place and the store stays usable, as it does on Unix. If reopening fails as well, the
    /// store is latched read-only and the rename error is returned.
    #[cfg(windows)]
    fn rename_dir_with_handles_closed(&mut self, to: &Path, read_only: &AtomicBool) -> Result<()> {
        let null = File::open(r"\\.\NUL")?;
        let (dag_null, compaction_null) = (null.try_clone()?, null.try_clone()?);
        // Each assignment drops, and so closes, the previous handle.
        self.active_pack = null;
        self.dag_log = dag_null;
        self.compaction_log = compaction_null;
        let Err(rename_error) = fs::rename(&self.dir, to) else {
            return Ok(());
        };
        if self.reopen_local_files().is_err() {
            read_only.store(true, Ordering::Release);
        }
        Err(rename_error.into())
    }

    /// Reopen the three append handles that `rename_dir_with_handles_closed` closed, at the
    /// positions they had: the active pack at `active_pack_len`, both logs in append mode.
    #[cfg(windows)]
    fn reopen_local_files(&mut self) -> Result<()> {
        let mut pack = OpenOptions::new()
            .read(true)
            .write(true)
            .open(pack_path(&self.dir, self.active_pack_id))?;
        pack.seek(SeekFrom::Start(self.active_pack_len))?;
        let log = |name: &str| OpenOptions::new().read(true).append(true).open(self.dir.join(name));
        let dag_log = log("dag_nodes.log")?;
        let compaction_log = log("compaction_edges.log")?;
        self.active_pack = pack;
        self.dag_log = dag_log;
        self.compaction_log = compaction_log;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility_snapshot_cannot_undo_a_dedup_hit_or_override_a_later_purge() {
        let root = std::env::temp_dir().join(format!("visibility_{}", SpanId::new_random()));
        let mut store = MerkleDagStore::open(root.join("chunks")).unwrap();
        let hash = store.intern_blob(b"shared").unwrap();
        let purge = |store: &mut MerkleDagStore| {
            let mut roots = MerkleRoots::default();
            roots.chunks.insert(hash);
            store
                .queue_purge(roots, &HashSet::new(), HashMap::new(), HashMap::new())
                .unwrap();
        };
        purge(&mut store);
        let handle = store.read_handle();
        let revision = store.visibility_revision();
        store.reference_payload(&hash);
        store.install_visibility(&handle, revision, HashSet::new());
        assert!(!store.payload_erased(&hash));
        purge(&mut store);
        store.install_visibility(&handle, revision, HashSet::from([hash]));
        assert!(store.payload_erased(&hash));
        assert!(store.needs_visibility());
        drop(handle);
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn publication_catches_up_appends_and_dedup_hits_after_snapshot() {
        let root = std::env::temp_dir().join(format!("repack_tail_{}", SpanId::new_random()));
        for profile in [CompressionProfile::Fast, CompressionProfile::Balanced] {
            let dir = root.join("chunks");
            let mut store = MerkleDagStore::open(&dir).unwrap().with_profile(profile);
            let erased = store.intern_blob(b"only deleted").unwrap();
            let reused = store.intern_blob(b"reused").unwrap();
            let prefix = ChatMessage::new("user", "prefix");
            let (head, _) = store.intern_messages(std::slice::from_ref(&prefix)).unwrap();
            let data = vec![18; 4096];
            let attr = store.put_blob_fastcdc_large(&data).unwrap().blob_hash;
            let mut deleted = MerkleRoots::default();
            deleted.heads.extend(head);
            deleted.manifests.insert(attr);
            deleted.chunks.extend([erased, reused]);
            store
                .queue_purge(deleted, &HashSet::new(), HashMap::new(), HashMap::new())
                .unwrap();
            let mut live = MerkleRoots::default();
            let mut plan = store.prepare_repack(&mut live).unwrap();
            plan.build(live).unwrap();

            // Interleave actual writes deterministically between build and publication.
            let appended = store.intern_blob(b"new").unwrap();
            let (suffix, _) = store.intern_messages(&[prefix, ChatMessage::new("user", "suffix")]).unwrap();
            store.reference_payload(&reused);
            store.reference_payload(&attr);
            assert!(store.repack_current(&plan).unwrap());
            store.publish_repack(plan, &AtomicBool::new(false)).unwrap();
            drop(store);
            let store = MerkleDagStore::open(&dir).unwrap();
            assert!(store.read_blob(erased).is_err());
            assert_eq!(store.read_blob(reused).unwrap(), b"reused");
            assert_eq!(store.read_blob(appended).unwrap(), b"new");
            assert_eq!(store.reconstruct_messages(suffix.unwrap()).unwrap().len(), 2);
            assert_eq!(store.get_blob_fastcdc(&attr, data.len()).unwrap().unwrap(), data);
            drop(store);
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[test]
    fn repack_rebuilds_purge_journal_for_retained_delta_base() {
        let root = std::env::temp_dir().join(format!("repack_journal_{}", SpanId::new_random()));
        let dir = root.join("chunks");
        let mut store = MerkleDagStore::open(&dir).unwrap();
        let mut rng = crate::model::ids::Rng64::from_seed(9347);
        let mut pixels: Vec<u8> = (0..2048).flat_map(|_| rng.next_u64().to_le_bytes()).collect();
        let base = store.put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, None).unwrap();
        pixels[13] ^= 0xff;
        let frame = store
            .put_raw_image_lossless(64, 64, PixelFormat::Rgba8, &pixels, Some(&base.media_hash))
            .unwrap();
        assert!(!base.is_delta && frame.is_delta);
        let shared = store.intern_blob(b"still referenced").unwrap();
        let swept = store.intern_blob(b"swept").unwrap();
        let mut deleted = MerkleRoots::default();
        deleted.chunks.extend([base.media_hash, shared, swept]);
        store
            .queue_purge(deleted, &HashSet::new(), HashMap::new(), HashMap::new())
            .unwrap();
        let mut live = MerkleRoots::default();
        live.chunks.extend([frame.media_hash, shared]);
        let mut plan = store.prepare_repack(&mut live).unwrap();
        plan.build(live).unwrap();
        assert!(store.repack_current(&plan).unwrap());
        store.publish_repack(plan, &AtomicBool::new(false)).unwrap();
        let check = |store: &MerkleDagStore| {
            // The erased base survives only as the FD01 dependency and stays
            // hidden; an erased hash a live root reaches needs no journal entry.
            assert!(store.purge_pending());
            assert!(store.payload_erased(&base.media_hash));
            assert!(!store.payload_erased(&shared));
            assert_eq!(store.read_blob(shared).unwrap(), b"still referenced");
            assert!(store.read_blob(swept).is_err());
            let image = store
                .get_raw_image_lossless(&frame.media_hash, MAX_IMAGE_PIXELS)
                .unwrap()
                .unwrap();
            assert_eq!(image.pixels, pixels);
        };
        check(&store);
        drop(store);
        let mut store = MerkleDagStore::open(&dir).unwrap();
        check(&store);

        // Once the delta is erased as well, nothing is retained and the
        // replacement generation has no journal.
        let mut deleted = MerkleRoots::default();
        deleted.chunks.insert(frame.media_hash);
        store
            .queue_purge(deleted, &HashSet::new(), HashMap::new(), HashMap::new())
            .unwrap();
        let mut live = MerkleRoots::default();
        live.chunks.insert(shared);
        let mut plan = store.prepare_repack(&mut live).unwrap();
        plan.build(live).unwrap();
        assert!(store.repack_current(&plan).unwrap());
        store.publish_repack(plan, &AtomicBool::new(false)).unwrap();
        drop(store);
        assert!(!dir.join(PENDING).exists());
        let store = MerkleDagStore::open(dir).unwrap();
        assert!(!store.purge_pending());
        assert!(store.read_blob(base.media_hash).is_err());
        assert!(store.read_blob(frame.media_hash).is_err());
        assert_eq!(store.read_blob(shared).unwrap(), b"still referenced");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn edge_owned_chunks_follow_their_owners_across_replay_and_reopen() {
        let root = std::env::temp_dir().join(format!("edge_owned_{}", SpanId::new_random()));
        let dir = root.join("chunks");
        let mut store = MerkleDagStore::open(&dir).unwrap();
        let alice = MerkleDagStore::edge_owner_digest("alice");
        let bob = MerkleDagStore::edge_owner_digest("bob");
        assert_ne!(alice, bob);
        let only_alice = store.intern_blob(b"pushed for alice only").unwrap();
        let shared = store.intern_blob(b"pushed for alice and bob").unwrap();
        let later = store.intern_blob(b"pushed for alice after the purge").unwrap();
        store.pin_edge_owned([only_alice, shared], &alice, 10).unwrap();
        store.pin_edge_owned([shared], &bob, 11).unwrap();
        store.pin_edge_owned([later], &alice, 20).unwrap();
        // An owned chunk is protected like a standalone pin.
        assert!(!store.purge_candidate(&only_alice));

        // A WAL replay of a purge at LSN 15 takes only alice's records written before it.
        let taken = store.edge_owner_hashes(&alice, Some(15));
        assert_eq!(taken, HashSet::from([only_alice, shared]));
        let mut roots = MerkleRoots::default();
        roots.chunks.extend(taken);
        store
            .queue_purge(roots, &HashSet::new(), HashMap::new(), HashMap::new())
            .unwrap();
        // Journaled but still owned: nothing is erased until the records are dropped.
        assert!(!store.payload_erased(&only_alice));
        store.release_edge_owner(&alice, Some(15)).unwrap();
        assert!(store.payload_erased(&only_alice));
        assert!(store.purge_candidate(&only_alice));
        assert!(!store.payload_erased(&shared), "bob's record still protects the shared chunk");
        assert!(!store.purge_candidate(&shared));
        assert!(!store.payload_erased(&later));
        let mut live = MerkleRoots::default();
        store.mark_store_roots(&mut live).unwrap();
        assert!(live.chunks.contains(&shared) && live.chunks.contains(&later));
        assert!(!live.chunks.contains(&only_alice));

        // Reopen after a torn final append: the complete records stay.
        drop(store);
        let mut f = OpenOptions::new().append(true).open(root.join(EDGE_OWNERS)).unwrap();
        f.write_all(&[7; EDGE_RECORD_LEN - 1]).unwrap();
        drop(f);
        let store = MerkleDagStore::open(&dir).unwrap();
        assert_eq!(store.edge_owner_hashes(&alice, None), HashSet::from([later]));
        assert_eq!(store.edge_owner_hashes(&bob, None), HashSet::from([shared]));
        assert!(store.purge_candidate(&only_alice));
        assert!(!store.purge_candidate(&shared));
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn repeated_edge_push_of_a_recorded_chunk_does_not_grow_the_journal() {
        let root = std::env::temp_dir().join(format!("edge_repeat_{}", SpanId::new_random()));
        let dir = root.join("chunks");
        let path = root.join(EDGE_OWNERS);
        let len = || fs::metadata(&path).unwrap().len();
        let one = EDGE_RECORD_LEN as u64;
        let mut store = MerkleDagStore::open(&dir).unwrap();
        let alice = MerkleDagStore::edge_owner_digest("alice");
        let chunk = store.intern_blob(b"pushed again and again").unwrap();
        store.pin_edge_owned([chunk], &alice, 10).unwrap();
        assert_eq!(len(), one);
        // Retries and repeated pushes, including duplicates within one push, append nothing.
        for lsn in 11..40 {
            store.pin_edge_owned([chunk, chunk], &alice, lsn).unwrap();
        }
        assert_eq!(len(), one);
        // The kept record predates a WAL replay of an erasure at LSN 15, so that erasure takes it.
        assert_eq!(store.edge_owner_hashes(&alice, Some(15)), HashSet::from([chunk]));
        store.release_edge_owner(&alice, None).unwrap();
        assert!(store.edge_owner_hashes(&alice, None).is_empty());
        assert_eq!(len(), 0);
        // After the erasure, a new push is recorded again.
        store.pin_edge_owned([chunk], &alice, 50).unwrap();
        assert_eq!(len(), one);
        assert!(store.edge_owner_hashes(&alice, Some(50)).is_empty());
        assert_eq!(store.edge_owner_hashes(&alice, Some(51)), HashSet::from([chunk]));
        drop(store);

        // Several records of one (owner, hash) load as the latest push, so a WAL replay of an
        // erasure between them keeps the chunk protected; the next rewrite drops the duplicate.
        let bob = MerkleDagStore::edge_owner_digest("bob");
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&edge_record(&bob, &chunk, 60)).unwrap();
        f.write_all(&edge_record(&bob, &chunk, 80)).unwrap();
        drop(f);
        let mut store = MerkleDagStore::open(&dir).unwrap();
        assert_eq!(store.edge_owner_hashes(&bob, Some(70)), HashSet::new());
        assert_eq!(store.edge_owner_hashes(&bob, Some(81)), HashSet::from([chunk]));
        store.release_edge_owner(&alice, None).unwrap();
        assert_eq!(len(), one);
        assert_eq!(store.edge_owner_hashes(&bob, None), HashSet::from([chunk]));
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn erased_journal_cap_rotation_persists_new_epoch_before_removing_journal() {
        let root = std::env::temp_dir().join(format!("erased_cap_rot_{}", SpanId::new_random()));
        let src = root.join("src");
        let bak = root.join("bak");
        let src_chunks = src.join("chunks");
        let bak_chunks = bak.join("chunks");
        fs::create_dir_all(&bak_chunks).unwrap();

        let mut store = MerkleDagStore::open(&src_chunks).unwrap();
        let h1 = store.intern_blob(b"erased-payload-1").unwrap();
        let h2 = store.intern_blob(b"erased-payload-2").unwrap();
        let h3 = store.intern_blob(b"erased-payload-3").unwrap();
        store.flush_local_batch(true).unwrap();

        store.sync_lww_epoch_on_open().unwrap();
        atomic_write_bytes(&src.join(LWW_REPACKED), b"1").unwrap();
        let ep0 = read_lww_epoch(&src.join(LWW_EPOCH)).unwrap().expect("ep0");
        assert!(lww_epoch_seal_valid(&src_chunks).unwrap());
        fs::copy(src.join(LWW_EPOCH), bak.join(LWW_EPOCH)).unwrap();
        assert!(MerkleDagStore::can_merge_base_backup_chunks(&src, &bak).unwrap());

        // Appending up to the cap keeps `ep0` and populates `lww_reclaim.erased`.
        let rotated = store
            .append_erased_journal_or_rotate_with([h1, h2], 2, || Ok(()))
            .unwrap();
        assert!(rotated.is_none());
        assert_eq!(read_lww_epoch(&src.join(LWW_EPOCH)).unwrap(), Some(ep0));
        assert_eq!(
            MerkleDagStore::read_lww_erased_exclusions(&src).unwrap(),
            HashSet::from([h1, h2])
        );
        assert!(MerkleDagStore::can_merge_base_backup_chunks(&src, &bak).unwrap());

        // Simulate a crash or I/O error AFTER writing+sealing the rotated epoch and BEFORE
        // unlinking `lww_reclaim.erased`. The new epoch must already be durably sealed on disk
        // (never leaving `ep0` sealed with an empty journal), so pre-rotation backup `bak` fails
        // closed even across reopen.
        let err = store.append_erased_journal_or_rotate_with([h3], 2, || {
            Err(DbError::Storage("simulated crash before unlink".into()))
        });
        assert!(err.is_err());
        let ep1 = read_lww_epoch(&src.join(LWW_EPOCH)).unwrap().expect("ep1");
        assert_ne!(
            ep1, ep0,
            "new epoch must be persisted BEFORE removing lww_reclaim.erased"
        );
        assert!(
            lww_epoch_seal_valid(&src_chunks).unwrap(),
            "new epoch must already be durably sealed before journal removal"
        );
        assert!(
            src.join(LWW_ERASED).is_file(),
            "journal must not be removed when failure occurs before unlink"
        );
        assert_eq!(
            MerkleDagStore::read_lww_erased_exclusions(&src).unwrap(),
            HashSet::from([h1, h2])
        );
        assert!(
            !MerkleDagStore::can_merge_base_backup_chunks(&src, &bak).unwrap(),
            "pre-rotation backup must fail closed after epoch-first rotation even if crash precedes unlink"
        );

        // Reopen: sync_lww_epoch_on_open keeps the validly sealed `ep1`, still rejecting `bak`.
        drop(store);
        let mut store = MerkleDagStore::open(&src_chunks).unwrap();
        store.sync_lww_epoch_on_open().unwrap();
        assert_eq!(read_lww_epoch(&src.join(LWW_EPOCH)).unwrap(), Some(ep1));
        assert!(!MerkleDagStore::can_merge_base_backup_chunks(&src, &bak).unwrap());

        // Normal cap rotation completes: rotates to `ep2 != ep1`, seals validly, and removes the
        // old journal file.
        let ep2 = store
            .append_erased_journal_or_rotate_with([h3], 2, || Ok(()))
            .unwrap()
            .expect("cap rotation must return new epoch");
        assert_ne!(ep2, ep1);
        assert_eq!(read_lww_epoch(&src.join(LWW_EPOCH)).unwrap(), Some(ep2));
        assert!(lww_epoch_seal_valid(&src_chunks).unwrap());
        assert!(!src.join(LWW_ERASED).exists());
        assert!(store.reclaim.erased_journal.is_empty());

        // Verify `queue_purge` invalid-seal guard: if `lww_reclaim.seal` is invalid when
        // `queue_purge` creates `chunks/repacked`, it must rotate the epoch instead of blindly
        // re-sealing the stale epoch.
        let _ = store
            .append_erased_journal_or_rotate_with([h1], 2, || Ok(()))
            .unwrap();
        assert!(src.join(LWW_ERASED).is_file());
        fs::remove_file(src.join(LWW_SEAL)).unwrap();
        assert!(!lww_epoch_seal_valid(&src_chunks).unwrap());
        let trace_id = TraceId::new_random();
        let trace_str = trace_id.to_hex();
        store
            .record_compaction_edge(CompactionEdge::new(
                trace_str,
                "default",
                0,
                h1.0,
                vec![h1.0],
                h2.0,
                Some(h3.0),
                100,
                20,
                1,
                "sliding_summary",
                BTreeMap::new(),
            ))
            .unwrap();
        store
            .queue_purge(
                MerkleRoots::default(),
                &HashSet::from([trace_id]),
                HashMap::new(),
                HashMap::new(),
            )
            .unwrap();
        let ep3 = read_lww_epoch(&src.join(LWW_EPOCH)).unwrap().expect("ep3");
        assert_ne!(
            ep3, ep2,
            "queue_purge must rotate rather than re-seal an invalid epoch when creating chunks/repacked"
        );
        assert!(lww_epoch_seal_valid(&src_chunks).unwrap());
        assert!(!src.join(LWW_ERASED).exists());
        assert!(store.reclaim.erased_journal.is_empty());

        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_time_rotation_clears_memory_journal_even_if_post_unlink_sync_fails() {
        let root = std::env::temp_dir().join(format!("erased_post_unlink_err_{}", SpanId::new_random()));
        let src = root.join("src");
        let src_chunks = src.join("chunks");

        let mut store = MerkleDagStore::open(&src_chunks).unwrap();
        let h1 = store.intern_blob(b"re-dropped-payload-1").unwrap();
        store.flush_local_batch(true).unwrap();
        store.sync_lww_epoch_on_open().unwrap();
        let ep1 = read_lww_epoch(&src.join(LWW_EPOCH)).unwrap().expect("ep1");

        // Record `h1` under epoch `ep1` and simulate a queued unmark too.
        assert!(store.append_erased_journal_or_rotate([h1]).unwrap().is_none());
        store.reclaim.pending_erased_unmarks.insert(h1);
        assert!(src.join(LWW_ERASED).is_file());
        assert!(store.reclaim.erased_journal.contains(&h1));

        // Simulate post-unlink `sync_dir` failure during rotation: `rotate_lww_epoch_and_clear_erased_with`
        // returns Err AFTER writing+sealing `ep2` and unlinking `lww_reclaim.erased`. Even if the
        // caller (e.g. `TrajectDb::open`) treats that error as non-fatal, in-memory `erased_journal`
        // and `pending_erased_unmarks` MUST already be empty so re-dropping `h1` in `ep2` writes
        // `h1` to the new on-disk `lww_reclaim.erased`!
        let err = store.rotate_lww_epoch_and_clear_erased_with(
            || Ok(()),
            || Err(DbError::Storage("simulated EMFILE on post-unlink sync_dir".into())),
        );
        assert!(err.is_err());
        let ep2 = read_lww_epoch(&src.join(LWW_EPOCH)).unwrap().expect("ep2");
        assert_ne!(ep2, ep1);
        assert!(lww_epoch_seal_valid(&src_chunks).unwrap());
        assert!(!src.join(LWW_ERASED).exists());
        assert!(
            store.reclaim.erased_journal.is_empty(),
            "in-memory erased_journal must be cleared right after epoch+seal commit, even if post-unlink sync_dir fails"
        );
        assert!(store.reclaim.pending_erased_unmarks.is_empty());

        // Re-erasing `h1` in the new epoch `ep2` MUST write `h1` to disk!
        assert!(store.append_erased_journal_or_rotate([h1]).unwrap().is_none());
        assert_eq!(
            MerkleDagStore::read_lww_erased_exclusions(&src).unwrap(),
            HashSet::from([h1])
        );

        drop(store);
        fs::remove_dir_all(root).unwrap();
    }
}
