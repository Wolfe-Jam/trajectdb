//! Durable keyed record store: a hot in-memory map in front of immutable, sorted run files.
//!
//! Rollup views keep their per-span last-write-wins records here, and the streaming alert
//! engine keeps its per-span dedup records here. Records are never dropped to bound memory.
//! A checkpoint writes the hot map to a new run, and runs are merged so that the number of
//! runs stays logarithmic in the number of records. A caller may reclaim records it no longer
//! needs, but only during a full merge, so a dropped record can never expose an older record
//! of the same key that still sits in an unmerged run.
//!
//! Run file layout (version 1):
//! - header: `"TKRS"`, version `u32`, sequence `u64`;
//! - blocks of up to 256 entries sorted by key, each `[count u32]` followed by
//!   `[key len u32][key][value len u32][value]` per entry, sealed with the key ring when one
//!   is configured, and checked with CRC32C;
//! - an index holding the entry count, a bloom filter and, per block, the first key, last key,
//!   offset, length and CRC32C, sealed and checked the same way;
//! - a 24-byte footer: index offset `u64`, index length `u64`, index CRC32C `u32`, `"TKRE"`.
//!
//! Run files are named `<store name>.<seq>.rrun`. A store name never contains a dot.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

const RUN_MAGIC: &[u8; 4] = b"TKRS";
const RUN_FOOTER_MAGIC: &[u8; 4] = b"TKRE";
const RUN_VERSION: u32 = 1;
const RUN_HEADER_LEN: u64 = 16;
const RUN_FOOTER_LEN: u64 = 24;
const RUN_BLOCK_ENTRIES: usize = 256;
/// Upper bound on one run index, so a damaged length cannot force a huge allocation.
const MAX_RUN_INDEX_BYTES: u64 = 512 * 1024 * 1024;

/// File name suffix of a run file.
pub const RUN_FILE_SUFFIX: &str = ".rrun";

/// A record kept in a [`KeyedRecordStore`].
pub trait StoreRecord: Clone + Send + Sync {
    fn encode(&self, out: &mut Vec<u8>);
    fn decode(bytes: &[u8]) -> Result<Self>;
}

/// `<name>.<seq>.rrun`.
pub fn run_file_name(name: &str, seq: u64) -> String {
    format!("{name}.{seq}{RUN_FILE_SUFFIX}")
}

/// Parse a run file name into its store name and sequence.
pub fn parse_run_file_name(fname: &str) -> Option<(&str, u64)> {
    let stem = fname.strip_suffix(RUN_FILE_SUFFIX)?;
    let (name, seq) = stem.rsplit_once('.')?;
    if name.is_empty() || name.contains('.') || seq.is_empty() {
        return None;
    }
    Some((name, seq.parse().ok()?))
}

fn block_aad(name: &str, seq: u64, blk: u32) -> Vec<u8> {
    format!("trajectdb:keyed-store:{name}:{seq}:b{blk}").into_bytes()
}

fn index_aad(name: &str, seq: u64) -> Vec<u8> {
    format!("trajectdb:keyed-store:{name}:{seq}:idx").into_bytes()
}

fn corrupt(path: &Path, what: &str) -> DbError {
    DbError::Corruption(format!("record run '{}': {what}", path.display()))
}

/// An error reading a merge input run. A run that is missing, truncated, damaged or cannot
/// be decrypted is reported as [`DbError::Corruption`], so a caller can tell a bad input
/// from a failure to write the output run. Other I/O errors are returned unchanged.
fn input_error(path: &Path, e: DbError) -> DbError {
    let other_io = matches!(
        &e,
        DbError::Io(io) if !matches!(
            io.kind(),
            std::io::ErrorKind::NotFound
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::InvalidData
        )
    );
    if other_io || matches!(e, DbError::Corruption(_)) {
        e
    } else {
        corrupt(path, &format!("cannot read merge input: {e}"))
    }
}

#[inline]
fn key_hash_pair(key: &[u8]) -> (u64, u64) {
    #[inline]
    fn mix64(mut z: u64) -> u64 {
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in key {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add((b as u64) + 1);
    }
    (mix64(h1), mix64(h2) | 1)
}

fn bloom_insert(bits: &mut [u8], num_bits: usize, key: &[u8]) {
    if num_bits == 0 || bits.is_empty() {
        return;
    }
    let (h1, h2) = key_hash_pair(key);
    let m = num_bits as u64;
    for i in 0..7u64 {
        let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
        bits[bit >> 3] |= 1u8 << (bit & 7);
    }
}

fn bloom_may_contain(bits: &[u8], num_bits: usize, key: &[u8]) -> bool {
    if num_bits == 0 || bits.is_empty() {
        return true;
    }
    let (h1, h2) = key_hash_pair(key);
    let m = num_bits as u64;
    for i in 0..7u64 {
        let bit = (h1.wrapping_add(i.wrapping_mul(h2)) % m) as usize;
        if (bits[bit >> 3] & (1u8 << (bit & 7))) == 0 {
            return false;
        }
    }
    true
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize, path: &Path) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| corrupt(path, "truncated section"))?;
    let s = &buf[*pos..end];
    *pos = end;
    Ok(s)
}

fn take_u32(buf: &[u8], pos: &mut usize, path: &Path) -> Result<u32> {
    let b = take(buf, pos, 4, path)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_u64(buf: &[u8], pos: &mut usize, path: &Path) -> Result<u64> {
    let b = take(buf, pos, 8, path)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Ok(u64::from_le_bytes(a))
}

#[derive(Debug, Clone)]
struct BlockMeta {
    first_key: Vec<u8>,
    last_key: Vec<u8>,
    offset: u64,
    len: u32,
    crc: u32,
}

/// One immutable run file.
#[derive(Debug)]
pub struct RunHandle {
    name: String,
    path: PathBuf,
    seq: u64,
    encrypted: bool,
    total_entries: u64,
    bloom_bits: Vec<u8>,
    bloom_num_bits: usize,
    blocks: Vec<BlockMeta>,
}

impl RunHandle {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn total_entries(&self) -> u64 {
        self.total_entries
    }

    /// Open run `seq` of store `name` in `dir`. With `require_encrypted`, a plaintext run is
    /// refused, so a replaced file cannot add records to an encrypted store.
    pub fn open(
        dir: &Path,
        name: &str,
        seq: u64,
        kr: Option<&KeyRing>,
        require_encrypted: bool,
    ) -> Result<Self> {
        let path = dir.join(run_file_name(name, seq));
        let mut f = fs::File::open(&path)?;
        let file_len = f.metadata()?.len();
        if file_len < RUN_HEADER_LEN + RUN_FOOTER_LEN {
            return Err(corrupt(&path, "truncated file"));
        }
        let mut hdr = [0u8; RUN_HEADER_LEN as usize];
        f.read_exact(&mut hdr)?;
        if &hdr[0..4] != RUN_MAGIC {
            return Err(corrupt(&path, "invalid magic"));
        }
        let mut pos = 4usize;
        if take_u32(&hdr, &mut pos, &path)? != RUN_VERSION {
            return Err(corrupt(&path, "unsupported version"));
        }
        if take_u64(&hdr, &mut pos, &path)? != seq {
            return Err(corrupt(&path, "sequence mismatch"));
        }
        f.seek(SeekFrom::End(-(RUN_FOOTER_LEN as i64)))?;
        let mut ftr = [0u8; RUN_FOOTER_LEN as usize];
        f.read_exact(&mut ftr)?;
        if &ftr[20..24] != RUN_FOOTER_MAGIC {
            return Err(corrupt(&path, "invalid footer magic"));
        }
        let mut pos = 0usize;
        let index_offset = take_u64(&ftr, &mut pos, &path)?;
        let index_len = take_u64(&ftr, &mut pos, &path)?;
        let index_crc = take_u32(&ftr, &mut pos, &path)?;
        let index_end = index_offset
            .checked_add(index_len)
            .ok_or_else(|| corrupt(&path, "index offset overflow"))?;
        if index_offset < RUN_HEADER_LEN
            || index_len > MAX_RUN_INDEX_BYTES
            || index_end.checked_add(RUN_FOOTER_LEN) != Some(file_len)
        {
            return Err(corrupt(&path, "index bounds invalid"));
        }
        f.seek(SeekFrom::Start(index_offset))?;
        let mut raw_index = vec![0u8; index_len as usize];
        f.read_exact(&mut raw_index)?;
        if crc32c(&raw_index) != index_crc {
            return Err(corrupt(&path, "index CRC32C mismatch"));
        }
        let encrypted = is_aead_envelope(&raw_index);
        let plain = if encrypted {
            let Some(kr) = kr else {
                return Err(corrupt(&path, "encrypted run but no key ring is configured"));
            };
            kr.decrypt(&index_aad(name, seq), &raw_index)?
        } else if require_encrypted {
            return Err(corrupt(&path, "plaintext run refused for an encrypted store"));
        } else {
            raw_index
        };

        let mut pos = 0usize;
        let total_entries = take_u64(&plain, &mut pos, &path)?;
        let bloom_num_bits = take_u64(&plain, &mut pos, &path)? as usize;
        let bloom_len = take_u32(&plain, &mut pos, &path)? as usize;
        let bloom_bits = take(&plain, &mut pos, bloom_len, &path)?.to_vec();
        if bloom_num_bits > bloom_bits.len().saturating_mul(8) {
            return Err(corrupt(&path, "bloom filter size mismatch"));
        }
        let num_blocks = take_u32(&plain, &mut pos, &path)? as usize;
        let mut blocks = Vec::with_capacity(num_blocks.min(1 << 16));
        for _ in 0..num_blocks {
            let fk_len = take_u32(&plain, &mut pos, &path)? as usize;
            let first_key = take(&plain, &mut pos, fk_len, &path)?.to_vec();
            let lk_len = take_u32(&plain, &mut pos, &path)? as usize;
            let last_key = take(&plain, &mut pos, lk_len, &path)?.to_vec();
            let offset = take_u64(&plain, &mut pos, &path)?;
            let len = take_u32(&plain, &mut pos, &path)?;
            let crc = take_u32(&plain, &mut pos, &path)?;
            if offset < RUN_HEADER_LEN || offset.saturating_add(len as u64) > index_offset {
                return Err(corrupt(&path, "block range out of bounds"));
            }
            blocks.push(BlockMeta {
                first_key,
                last_key,
                offset,
                len,
                crc,
            });
        }
        Ok(Self {
            name: name.to_string(),
            path,
            seq,
            encrypted,
            total_entries,
            bloom_bits,
            bloom_num_bits,
            blocks,
        })
    }

    fn may_contain(&self, key: &[u8]) -> bool {
        !self.blocks.is_empty() && bloom_may_contain(&self.bloom_bits, self.bloom_num_bits, key)
    }

    fn read_block(
        &self,
        file: &mut fs::File,
        idx: usize,
        kr: Option<&KeyRing>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let blk = &self.blocks[idx];
        file.seek(SeekFrom::Start(blk.offset))?;
        let mut raw = vec![0u8; blk.len as usize];
        file.read_exact(&mut raw)?;
        if crc32c(&raw) != blk.crc {
            return Err(corrupt(&self.path, "block CRC32C mismatch"));
        }
        let plain = if self.encrypted {
            let Some(kr) = kr else {
                return Err(corrupt(&self.path, "encrypted block but no key ring is configured"));
            };
            kr.decrypt(&block_aad(&self.name, self.seq, idx as u32), &raw)?
        } else {
            raw
        };
        let mut pos = 0usize;
        let count = take_u32(&plain, &mut pos, &self.path)? as usize;
        if count > RUN_BLOCK_ENTRIES {
            return Err(corrupt(&self.path, "block entry count out of range"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let klen = take_u32(&plain, &mut pos, &self.path)? as usize;
            let key = take(&plain, &mut pos, klen, &self.path)?.to_vec();
            let vlen = take_u32(&plain, &mut pos, &self.path)? as usize;
            let value = take(&plain, &mut pos, vlen, &self.path)?.to_vec();
            out.push((key, value));
        }
        Ok(out)
    }

    /// Encoded values of the `keys` this run holds.
    fn prefetch(&self, keys: &[Vec<u8>], kr: Option<&KeyRing>) -> Result<HashMap<Vec<u8>, Vec<u8>>> {
        if self.blocks.is_empty() || keys.is_empty() {
            return Ok(HashMap::new());
        }
        let mut by_block: BTreeMap<usize, Vec<&[u8]>> = BTreeMap::new();
        for key in keys {
            if !self.may_contain(key) {
                continue;
            }
            let idx = self
                .blocks
                .partition_point(|b| b.last_key.as_slice() < key.as_slice());
            if idx < self.blocks.len() && key.as_slice() >= self.blocks[idx].first_key.as_slice() {
                by_block.entry(idx).or_default().push(key.as_slice());
            }
        }
        if by_block.is_empty() {
            return Ok(HashMap::new());
        }
        let mut f = fs::File::open(&self.path)?;
        let mut out = HashMap::new();
        for (idx, wanted) in by_block {
            let entries = self.read_block(&mut f, idx, kr)?;
            for key in wanted {
                if let Ok(pos) = entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                    let (k, v) = &entries[pos];
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(out)
    }
}

struct RunIter<'a> {
    run: &'a RunHandle,
    kr: Option<&'a KeyRing>,
    file: fs::File,
    next_block: usize,
    cur: std::vec::IntoIter<(Vec<u8>, Vec<u8>)>,
}

impl<'a> RunIter<'a> {
    fn new(run: &'a RunHandle, kr: Option<&'a KeyRing>) -> Result<Self> {
        let file = fs::File::open(&run.path).map_err(|e| input_error(&run.path, DbError::Io(e)))?;
        Ok(Self {
            run,
            kr,
            file,
            next_block: 0,
            cur: Vec::new().into_iter(),
        })
    }

    fn next_entry(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        loop {
            if let Some(item) = self.cur.next() {
                return Ok(Some(item));
            }
            if self.next_block >= self.run.blocks.len() {
                return Ok(None);
            }
            let run = self.run;
            let entries = run
                .read_block(&mut self.file, self.next_block, self.kr)
                .map_err(|e| input_error(&run.path, e))?;
            self.next_block += 1;
            self.cur = entries.into_iter();
        }
    }
}

struct RunWriter<'a> {
    name: &'a str,
    seq: u64,
    kr: Option<&'a KeyRing>,
    file: fs::File,
    offset: u64,
    blocks: Vec<BlockMeta>,
    buf: Vec<(Vec<u8>, Vec<u8>)>,
}

impl RunWriter<'_> {
    fn push(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.buf.push((key, value));
        if self.buf.len() >= RUN_BLOCK_ENTRIES {
            self.flush_block()?;
        }
        Ok(())
    }

    fn flush_block(&mut self) -> Result<()> {
        let (Some(first), Some(last)) = (self.buf.first(), self.buf.last()) else {
            return Ok(());
        };
        let first_key = first.0.clone();
        let last_key = last.0.clone();
        let mut plain = Vec::with_capacity(4 + self.buf.len() * 64);
        plain.extend_from_slice(&(self.buf.len() as u32).to_le_bytes());
        for (k, v) in &self.buf {
            plain.extend_from_slice(&(k.len() as u32).to_le_bytes());
            plain.extend_from_slice(k);
            plain.extend_from_slice(&(v.len() as u32).to_le_bytes());
            plain.extend_from_slice(v);
        }
        let idx = self.blocks.len() as u32;
        let disk = match self.kr {
            Some(kr) => kr.encrypt(&block_aad(self.name, self.seq, idx), &plain)?,
            None => plain,
        };
        let len: u32 = disk
            .len()
            .try_into()
            .map_err(|_| DbError::PayloadTooLarge("record run block exceeds u32".into()))?;
        self.file.write_all(&disk)?;
        self.blocks.push(BlockMeta {
            first_key,
            last_key,
            offset: self.offset,
            len,
            crc: crc32c(&disk),
        });
        self.offset += len as u64;
        self.buf.clear();
        Ok(())
    }
}

fn create_private_file(path: &Path) -> Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

/// Merge `inputs` (oldest first) and `mem` (newest) into run `seq` of store `name`. On equal
/// keys the newest record wins. `reclaim` returns `true` for a record to leave out. Returns
/// `None` when no record remains.
fn write_run<V: StoreRecord>(
    dir: &Path,
    name: &str,
    seq: u64,
    inputs: &[Arc<RunHandle>],
    mem: &HashMap<Vec<u8>, V>,
    kr: Option<&KeyRing>,
    reclaim: Option<&dyn Fn(&V) -> bool>,
) -> Result<Option<RunHandle>> {
    fs::create_dir_all(dir)?;
    let final_path = dir.join(run_file_name(name, seq));
    let tmp_path = dir.join(format!("{}.tmp", run_file_name(name, seq)));
    let result = write_run_to(&tmp_path, name, seq, inputs, mem, kr, reclaim);
    match result {
        Ok(Some((total_entries, bloom_bits, bloom_num_bits, blocks))) => {
            if let Err(e) = fs::rename(&tmp_path, &final_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(DbError::Io(e));
            }
            let _ = crate::storage::kernel_io::sync_dir(dir);
            Ok(Some(RunHandle {
                name: name.to_string(),
                path: final_path,
                seq,
                encrypted: kr.is_some(),
                total_entries,
                bloom_bits,
                bloom_num_bits,
                blocks,
            }))
        }
        Ok(None) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(None)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

type WrittenRun = (u64, Vec<u8>, usize, Vec<BlockMeta>);

fn write_run_to<V: StoreRecord>(
    tmp_path: &Path,
    name: &str,
    seq: u64,
    inputs: &[Arc<RunHandle>],
    mem: &HashMap<Vec<u8>, V>,
    kr: Option<&KeyRing>,
    reclaim: Option<&dyn Fn(&V) -> bool>,
) -> Result<Option<WrittenRun>> {
    let mut mem_sorted: Vec<(&Vec<u8>, &V)> = mem.iter().collect();
    mem_sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let est_entries = inputs
        .iter()
        .map(|r| r.total_entries as usize)
        .sum::<usize>()
        .saturating_add(mem_sorted.len());
    let bloom_num_bits = est_entries.max(64).saturating_mul(10).next_multiple_of(8);
    let mut bloom_bits = vec![0u8; bloom_num_bits / 8];

    let mut file = create_private_file(tmp_path)?;
    let mut hdr = [0u8; RUN_HEADER_LEN as usize];
    hdr[0..4].copy_from_slice(RUN_MAGIC);
    hdr[4..8].copy_from_slice(&RUN_VERSION.to_le_bytes());
    hdr[8..16].copy_from_slice(&seq.to_le_bytes());
    file.write_all(&hdr)?;
    let mut writer = RunWriter {
        name,
        seq,
        kr,
        file,
        offset: RUN_HEADER_LEN,
        blocks: Vec::new(),
        buf: Vec::with_capacity(RUN_BLOCK_ENTRIES),
    };

    let mut readers = inputs
        .iter()
        .map(|r| RunIter::new(r, kr))
        .collect::<Result<Vec<_>>>()?;
    let mut heads = readers
        .iter_mut()
        .map(RunIter::next_entry)
        .collect::<Result<Vec<_>>>()?;
    let mut mem_it = mem_sorted.into_iter().peekable();
    let mut total_entries: u64 = 0;
    loop {
        let next_key = heads
            .iter()
            .flatten()
            .map(|(k, _)| k.as_slice())
            .chain(mem_it.peek().map(|(k, _)| k.as_slice()))
            .min()
            .map(|k: &[u8]| k.to_vec());
        let Some(key) = next_key else {
            break;
        };
        // Inputs are oldest first, so the last matching head is the newest run record.
        let mut from_runs: Option<Vec<u8>> = None;
        for (head, reader) in heads.iter_mut().zip(readers.iter_mut()) {
            if head.as_ref().is_some_and(|(k, _)| k.as_slice() == key.as_slice()) {
                from_runs = head.take().map(|(_, v)| v);
                *head = reader.next_entry()?;
            }
        }
        let from_mem = if mem_it
            .peek()
            .is_some_and(|(k, _)| k.as_slice() == key.as_slice())
        {
            mem_it.next().map(|(_, v)| v)
        } else {
            None
        };
        let value = match from_mem {
            Some(rec) => {
                if reclaim.is_some_and(|f| f(rec)) {
                    continue;
                }
                let mut b = Vec::with_capacity(64);
                rec.encode(&mut b);
                b
            }
            None => {
                let Some(b) = from_runs else {
                    return Err(DbError::Corruption(
                        "record run merge lost its minimum key".into(),
                    ));
                };
                if let Some(f) = reclaim
                    && f(&V::decode(&b)?)
                {
                    continue;
                }
                b
            }
        };
        bloom_insert(&mut bloom_bits, bloom_num_bits, &key);
        total_entries += 1;
        writer.push(key, value)?;
    }
    writer.flush_block()?;
    if total_entries == 0 {
        return Ok(None);
    }

    let index_offset = writer.offset;
    let mut plain_index = Vec::with_capacity(24 + bloom_bits.len() + writer.blocks.len() * 96);
    plain_index.extend_from_slice(&total_entries.to_le_bytes());
    plain_index.extend_from_slice(&(bloom_num_bits as u64).to_le_bytes());
    plain_index.extend_from_slice(&(bloom_bits.len() as u32).to_le_bytes());
    plain_index.extend_from_slice(&bloom_bits);
    plain_index.extend_from_slice(&(writer.blocks.len() as u32).to_le_bytes());
    for b in &writer.blocks {
        plain_index.extend_from_slice(&(b.first_key.len() as u32).to_le_bytes());
        plain_index.extend_from_slice(&b.first_key);
        plain_index.extend_from_slice(&(b.last_key.len() as u32).to_le_bytes());
        plain_index.extend_from_slice(&b.last_key);
        plain_index.extend_from_slice(&b.offset.to_le_bytes());
        plain_index.extend_from_slice(&b.len.to_le_bytes());
        plain_index.extend_from_slice(&b.crc.to_le_bytes());
    }
    let disk_index = match kr {
        Some(kr) => kr.encrypt(&index_aad(name, seq), &plain_index)?,
        None => plain_index,
    };
    let mut ftr = [0u8; RUN_FOOTER_LEN as usize];
    ftr[0..8].copy_from_slice(&index_offset.to_le_bytes());
    ftr[8..16].copy_from_slice(&(disk_index.len() as u64).to_le_bytes());
    ftr[16..20].copy_from_slice(&crc32c(&disk_index).to_le_bytes());
    ftr[20..24].copy_from_slice(RUN_FOOTER_MAGIC);
    writer.file.write_all(&disk_index)?;
    writer.file.write_all(&ftr)?;
    writer.file.sync_all()?;
    Ok(Some((total_entries, bloom_bits, bloom_num_bits, writer.blocks)))
}

/// Keys to resolve against a store's runs, taken under the caller's lock and read without it.
#[derive(Default)]
pub struct RunLookup {
    runs: Vec<Arc<RunHandle>>,
    keys: Vec<Vec<u8>>,
}

impl RunLookup {
    /// The newest run record of each key, decoded.
    pub fn read<V: StoreRecord>(mut self, kr: Option<&KeyRing>) -> Result<HashMap<Vec<u8>, V>> {
        let mut found = HashMap::new();
        for run in self.runs.iter().rev() {
            if self.keys.is_empty() {
                break;
            }
            let entries = run.prefetch(&self.keys, kr)?;
            if entries.is_empty() {
                continue;
            }
            self.keys.retain(|k| !entries.contains_key(k));
            for (k, v) in entries {
                found.insert(k, V::decode(&v)?);
            }
        }
        Ok(found)
    }
}

/// A spill taken from a store: the frozen hot records and the runs they merge with.
pub struct SpillPlan<V> {
    frozen: Arc<HashMap<Vec<u8>, V>>,
    inputs: Vec<Arc<RunHandle>>,
    keep: usize,
    seq: u64,
}

/// A written spill, ready for [`KeyedRecordStore::finish_spill`].
pub struct SpillDone {
    keep: usize,
    run: Option<Arc<RunHandle>>,
    obsolete: Vec<PathBuf>,
}

impl<V: StoreRecord> SpillPlan<V> {
    /// Whether this spill rewrites every run of the store.
    pub fn is_full_merge(&self) -> bool {
        self.keep == 0
    }

    /// Write the merged run without holding the store's lock. `reclaim` applies only to a full
    /// merge.
    pub fn write(
        &self,
        dir: &Path,
        name: &str,
        kr: Option<&KeyRing>,
        reclaim: Option<&dyn Fn(&V) -> bool>,
    ) -> Result<SpillDone> {
        let reclaim = if self.is_full_merge() { reclaim } else { None };
        let run = write_run(dir, name, self.seq, &self.inputs, &self.frozen, kr, reclaim)?;
        Ok(SpillDone {
            keep: self.keep,
            run: run.map(Arc::new),
            obsolete: self.inputs.iter().map(|r| r.path.clone()).collect(),
        })
    }
}

/// Hot in-memory records in front of immutable runs. See the module documentation.
pub struct KeyedRecordStore<V> {
    mem: HashMap<Vec<u8>, V>,
    /// Hot records being written to a run; still visible to reads until the run is installed.
    frozen: Option<Arc<HashMap<Vec<u8>, V>>>,
    /// Oldest first.
    runs: Vec<Arc<RunHandle>>,
    /// Changes whenever records move between the hot map and the runs. A caller that read
    /// runs without the store's lock compares it to decide whether its read is still current.
    epoch: u64,
    /// Sequence of the next run. Never reused, so a new run never overwrites a replaced run
    /// that a durable listing may still name. Callers persist it with their run list.
    next_seq: u64,
}

impl<V> Default for KeyedRecordStore<V> {
    fn default() -> Self {
        Self {
            mem: HashMap::new(),
            frozen: None,
            runs: Vec::new(),
            epoch: 0,
            next_seq: 1,
        }
    }
}

impl<V> fmt::Debug for KeyedRecordStore<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedRecordStore")
            .field("hot", &self.mem.len())
            .field("frozen", &self.frozen.as_ref().map_or(0, |m| m.len()))
            .field("runs", &self.runs.len())
            .finish()
    }
}

impl<V: StoreRecord> KeyedRecordStore<V> {
    pub fn new() -> Self {
        Self::default()
    }

    /// A store holding `hot` records in memory over `runs` (oldest first). The next run takes
    /// a sequence of at least `next_seq` and above every listed run.
    pub fn from_parts(hot: HashMap<Vec<u8>, V>, runs: Vec<Arc<RunHandle>>, next_seq: u64) -> Self {
        let above_runs = runs.iter().map(|r| r.seq.saturating_add(1)).max().unwrap_or(1);
        Self {
            mem: hot,
            frozen: None,
            runs,
            epoch: 0,
            next_seq: next_seq.max(above_runs).max(1),
        }
    }

    /// Sequence the next run will take.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// The in-memory record of `key`. Run records are visible only after [`Self::promote`].
    pub fn get(&self, key: &[u8]) -> Option<&V> {
        self.mem
            .get(key)
            .or_else(|| self.frozen.as_ref().and_then(|f| f.get(key)))
    }

    pub fn insert(&mut self, key: Vec<u8>, value: V) {
        self.mem.insert(key, value);
    }

    /// Remove a key from the in-memory hot map only. Only safe to hide a key completely when
    /// `!self.has_runs()` (otherwise insert a tombstone/inactive record instead).
    pub fn remove_hot(&mut self, key: &[u8]) -> Option<V> {
        self.mem.remove(key)
    }

    /// Stream every merged `(key, value)` across in-memory hot records and on-disk runs,
    /// newest record winning per key.
    pub fn for_each_merged(
        &self,
        kr: Option<&KeyRing>,
        mut f: impl FnMut(&[u8], &V),
    ) -> Result<()> {
        if self.runs.is_empty() {
            for (k, v) in self.hot_iter() {
                f(k, v);
            }
            return Ok(());
        }
        let mut mem_sorted: Vec<(&Vec<u8>, &V)> = self.hot_iter().collect();
        mem_sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let mut mem_it = mem_sorted.into_iter().peekable();
        let mut readers = self
            .runs
            .iter()
            .map(|r| RunIter::new(r, kr))
            .collect::<Result<Vec<_>>>()?;
        let mut heads = readers
            .iter_mut()
            .map(RunIter::next_entry)
            .collect::<Result<Vec<_>>>()?;
        loop {
            let next_key = heads
                .iter()
                .flatten()
                .map(|(k, _)| k.as_slice())
                .chain(mem_it.peek().map(|(k, _)| k.as_slice()))
                .min()
                .map(|k: &[u8]| k.to_vec());
            let Some(key) = next_key else {
                break;
            };
            let mut from_runs: Option<Vec<u8>> = None;
            for (head, reader) in heads.iter_mut().zip(readers.iter_mut()) {
                if head.as_ref().is_some_and(|(k, _)| k.as_slice() == key.as_slice()) {
                    from_runs = head.take().map(|(_, v)| v);
                    *head = reader.next_entry()?;
                }
            }
            let from_mem = if mem_it
                .peek()
                .is_some_and(|(k, _)| k.as_slice() == key.as_slice())
            {
                mem_it.next().map(|(_, v)| v)
            } else {
                None
            };
            if let Some(rec) = from_mem {
                f(&key, rec);
            } else if let Some(raw) = from_runs {
                let rec = V::decode(&raw)?;
                f(&key, &rec);
            }
        }
        Ok(())
    }

    /// Number of records held only in memory.
    pub fn hot_len(&self) -> usize {
        self.mem.len() + self.frozen.as_ref().map_or(0, |f| f.len())
    }

    /// Every record held in memory, newest first for a key held twice.
    pub fn hot_iter(&self) -> impl Iterator<Item = (&Vec<u8>, &V)> + '_ {
        let frozen = self
            .frozen
            .iter()
            .flat_map(|f| f.iter())
            .filter(|(k, _)| !self.mem.contains_key(k.as_slice()));
        self.mem.iter().chain(frozen)
    }

    /// Mutable iterator over currently active (non-frozen) in-memory records.
    pub fn hot_values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.mem.values_mut()
    }

    pub fn runs(&self) -> &[Arc<RunHandle>] {
        &self.runs
    }

    pub fn has_runs(&self) -> bool {
        !self.runs.is_empty()
    }

    /// Whether the store holds no record at all.
    pub fn is_empty(&self) -> bool {
        self.hot_len() == 0 && self.runs.is_empty()
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether enabling encryption left plaintext runs that the next spill must rewrite.
    pub fn needs_reencrypt(&self, kr: Option<&KeyRing>) -> bool {
        kr.is_some() && self.runs.iter().any(|r| !r.encrypted)
    }

    /// Run lookups for the `keys` not held in memory. Cheap when the store has no runs.
    pub fn lookup<I: IntoIterator<Item = Vec<u8>>>(&self, keys: I) -> RunLookup {
        if self.runs.is_empty() {
            return RunLookup::default();
        }
        let mut wanted = HashSet::new();
        for key in keys {
            if self.get(&key).is_none() {
                wanted.insert(key);
            }
        }
        RunLookup {
            runs: self.runs.clone(),
            keys: wanted.into_iter().collect(),
        }
    }

    /// Copy run records into memory, keeping any newer in-memory record of the same key.
    pub fn promote(&mut self, found: HashMap<Vec<u8>, V>) {
        for (k, v) in found {
            if self.get(&k).is_none() {
                self.mem.insert(k, v);
            }
        }
    }

    /// Freeze the hot records for a spill, or `None` when there is nothing to write. The runs
    /// it merges are the newest ones whose combined size does not exceed what is merged into
    /// them, so each record is rewritten a logarithmic number of times. `force_full` merges
    /// every run, for example to move the store to another directory.
    pub fn begin_spill(&mut self, kr: Option<&KeyRing>, force_full: bool) -> Option<SpillPlan<V>> {
        if self.frozen.is_some() {
            return None;
        }
        let reencrypt = self.needs_reencrypt(kr);
        let full = reencrypt || (force_full && !self.runs.is_empty());
        if self.mem.is_empty() && !full {
            return None;
        }
        let frozen = Arc::new(std::mem::take(&mut self.mem));
        let mut keep = self.runs.len();
        if full {
            keep = 0;
        } else {
            let mut acc = frozen.len() as u64;
            while keep > 0 && self.runs[keep - 1].total_entries <= acc {
                keep -= 1;
                acc = acc.saturating_add(self.runs[keep].total_entries);
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.frozen = Some(Arc::clone(&frozen));
        self.epoch = self.epoch.wrapping_add(1);
        Some(SpillPlan {
            frozen,
            inputs: self.runs[keep..].to_vec(),
            keep,
            seq,
        })
    }

    /// Install a written spill. Returns the replaced run files, which the caller deletes once
    /// nothing durable lists them.
    pub fn finish_spill(&mut self, done: SpillDone) -> Vec<PathBuf> {
        self.runs.truncate(done.keep);
        if let Some(run) = done.run {
            self.runs.push(run);
        }
        self.frozen = None;
        self.epoch = self.epoch.wrapping_add(1);
        done.obsolete
    }

    /// Return the frozen records to memory after a failed spill.
    pub fn abort_spill(&mut self) {
        if let Some(frozen) = self.frozen.take() {
            let frozen = Arc::try_unwrap(frozen).unwrap_or_else(|shared| (*shared).clone());
            for (k, v) in frozen {
                self.mem.entry(k).or_insert(v);
            }
            self.epoch = self.epoch.wrapping_add(1);
        }
    }

    /// Stop listing every run, for example after one proved unreadable. In-memory records
    /// stay, and run sequences are never reused. Call it only when no spill is in progress.
    /// The caller deletes the files once nothing durable lists them.
    pub fn discard_runs(&mut self) {
        debug_assert!(self.frozen.is_none(), "discard_runs during a spill");
        self.runs.clear();
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// Drop every in-memory record. Call it only when no spill is in progress.
    pub fn discard_hot(&mut self) {
        debug_assert!(self.frozen.is_none(), "discard_hot during a spill");
        self.mem.clear();
        self.epoch = self.epoch.wrapping_add(1);
    }
}

/// Delete run files and leftover temporary run files in `dir` that `keep` does not list.
pub fn remove_unlisted_runs(dir: &Path, keep: &HashSet<PathBuf>) -> Result<()> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(DbError::Io(e)),
    };
    for entry in rd {
        let path = entry?.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_run = parse_run_file_name(fname).is_some();
        let is_tmp = fname.ends_with(".rrun.tmp");
        if (is_run || is_tmp) && !keep.contains(&path) {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(DbError::Io(e)),
            }
        }
    }
    Ok(())
}

/// Sequences of every run of store `name` in `dir`, ascending.
pub fn list_run_seqs(dir: &Path, name: &str) -> Result<Vec<u64>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(DbError::Io(e)),
    };
    let mut seqs = Vec::new();
    for entry in rd {
        let fname = entry?.file_name();
        let Some(fname) = fname.to_str() else {
            continue;
        };
        if let Some((n, seq)) = parse_run_file_name(fname)
            && n == name
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    Ok(seqs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Debug, Clone, PartialEq)]
    struct Rec {
        ver: u64,
        tag: u64,
    }

    impl StoreRecord for Rec {
        fn encode(&self, out: &mut Vec<u8>) {
            out.extend_from_slice(&self.ver.to_le_bytes());
            out.extend_from_slice(&self.tag.to_le_bytes());
        }

        fn decode(bytes: &[u8]) -> Result<Self> {
            if bytes.len() != 16 {
                return Err(DbError::Corruption("bad test record".into()));
            }
            let mut a = [0u8; 8];
            a.copy_from_slice(&bytes[0..8]);
            let ver = u64::from_le_bytes(a);
            a.copy_from_slice(&bytes[8..16]);
            Ok(Self {
                ver,
                tag: u64::from_le_bytes(a),
            })
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "tdb_seen_store_{label}_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn key(i: u64) -> Vec<u8> {
        format!("k{i:08}").into_bytes()
    }

    fn spill(store: &mut KeyedRecordStore<Rec>, dir: &Path, reclaim: Option<&dyn Fn(&Rec) -> bool>) -> Vec<PathBuf> {
        let plan = store.begin_spill(None, false).expect("records to spill");
        let done = plan.write(dir, "s1", None, reclaim).expect("write run");
        store.finish_spill(done)
    }

    fn resolve(store: &KeyedRecordStore<Rec>, keys: &[Vec<u8>]) -> HashMap<Vec<u8>, Rec> {
        let mut out: HashMap<Vec<u8>, Rec> = keys
            .iter()
            .filter_map(|k| store.get(k).map(|r| (k.clone(), r.clone())))
            .collect();
        out.extend(store.lookup(keys.iter().cloned()).read::<Rec>(None).unwrap());
        out
    }

    #[test]
    fn records_survive_spills_merges_and_reopen_with_newest_winning() {
        let dir = TempDir::new("merge");
        let mut store = KeyedRecordStore::<Rec>::new();
        for round in 0..12u64 {
            for i in 0..300u64 {
                // Every round rewrites the first 50 keys and adds 250 new ones.
                let k = if i < 50 { i } else { round * 1000 + i };
                store.insert(key(k), Rec { ver: round, tag: k });
            }
            let obsolete = spill(&mut store, &dir.0, None);
            for p in obsolete {
                fs::remove_file(p).unwrap();
            }
        }
        assert!(store.runs().len() < 12, "runs are merged: {}", store.runs().len());
        assert_eq!(store.hot_len(), 0);
        let keys: Vec<Vec<u8>> = (0..50).map(key).chain([key(1_100), key(11_299)]).collect();
        let got = resolve(&store, &keys);
        for i in 0..50 {
            assert_eq!(got[&key(i)].ver, 11, "key {i} keeps its newest version");
        }
        assert_eq!(got[&key(1_100)], Rec { ver: 1, tag: 1_100 });
        assert_eq!(got[&key(11_299)], Rec { ver: 11, tag: 11_299 });
        assert!(resolve(&store, &[key(999_999)]).is_empty());

        // Reopen from the run list alone.
        let runs = store
            .runs()
            .iter()
            .map(|r| Arc::new(RunHandle::open(&dir.0, "s1", r.seq(), None, false).unwrap()))
            .collect();
        let reopened = KeyedRecordStore::<Rec>::from_parts(HashMap::new(), runs, 1);
        assert_eq!(resolve(&reopened, &keys), got);
        assert_eq!(reopened.next_seq(), store.next_seq());
    }

    #[test]
    fn sequences_are_never_reused_after_everything_is_reclaimed() {
        let dir = TempDir::new("seq");
        let mut store = KeyedRecordStore::<Rec>::new();
        store.insert(key(1), Rec { ver: 1, tag: 0 });
        spill(&mut store, &dir.0, None);
        assert_eq!(store.runs()[0].seq(), 1);
        // A full merge that reclaims every record leaves no run at all.
        let drop_all: &dyn Fn(&Rec) -> bool = &|_: &Rec| true;
        store.insert(key(2), Rec { ver: 1, tag: 0 });
        let plan = store.begin_spill(None, true).unwrap();
        assert!(plan.is_full_merge());
        let done = plan.write(&dir.0, "s1", None, Some(drop_all)).unwrap();
        let obsolete = store.finish_spill(done);
        assert!(store.runs().is_empty());
        assert_eq!(obsolete.len(), 1);
        // The next run must not take sequence 1, which a durable listing may still name.
        store.insert(key(3), Rec { ver: 1, tag: 3 });
        spill(&mut store, &dir.0, None);
        assert_eq!(store.runs()[0].seq(), 3);
        assert!(obsolete[0].exists(), "the replaced run is untouched until its caller removes it");
    }

    #[test]
    fn reclaim_applies_only_to_a_full_merge() {
        let dir = TempDir::new("reclaim");
        let mut store = KeyedRecordStore::<Rec>::new();
        for i in 0..1000u64 {
            store.insert(key(i), Rec { ver: 1, tag: i + 1 });
        }
        spill(&mut store, &dir.0, None);
        // A small spill does not merge the 1000-record run, so reclaim must not apply: the
        // dropped newer record would otherwise expose the older one.
        store.insert(key(1), Rec { ver: 2, tag: 0 });
        let drop_tag0: &dyn Fn(&Rec) -> bool = &|r: &Rec| r.tag == 0;
        let plan = store.begin_spill(None, false).unwrap();
        assert!(!plan.is_full_merge());
        let done = plan.write(&dir.0, "s1", None, Some(drop_tag0)).unwrap();
        store.finish_spill(done);
        assert_eq!(resolve(&store, &[key(1)])[&key(1)], Rec { ver: 2, tag: 0 });

        // A spill at least as large as the existing runs merges all of them, and reclaims.
        for i in 0..1100u64 {
            store.insert(key(5000 + i), Rec { ver: 3, tag: 7 });
        }
        let plan = store.begin_spill(None, false).unwrap();
        assert!(plan.is_full_merge());
        let done = plan.write(&dir.0, "s1", None, Some(drop_tag0)).unwrap();
        let obsolete = store.finish_spill(done);
        assert_eq!(obsolete.len(), 2);
        assert_eq!(store.runs().len(), 1);
        assert!(resolve(&store, &[key(1)]).is_empty());
        assert_eq!(resolve(&store, &[key(2)])[&key(2)], Rec { ver: 1, tag: 3 });
        assert_eq!(store.runs()[0].total_entries(), 999 + 1100);
    }

    #[test]
    fn frozen_records_stay_visible_and_return_on_abort() {
        let mut store = KeyedRecordStore::<Rec>::new();
        store.insert(key(1), Rec { ver: 1, tag: 1 });
        let epoch = store.epoch();
        let _plan = store.begin_spill(None, false).unwrap();
        assert_ne!(store.epoch(), epoch);
        assert_eq!(store.get(&key(1)), Some(&Rec { ver: 1, tag: 1 }));
        store.insert(key(1), Rec { ver: 2, tag: 1 });
        store.abort_spill();
        assert_eq!(store.get(&key(1)), Some(&Rec { ver: 2, tag: 1 }), "newer hot record wins");
        assert_eq!(store.hot_len(), 1);
    }

    #[test]
    fn unlisted_runs_are_removed_and_names_parse() {
        let dir = TempDir::new("sweep");
        let mut store = KeyedRecordStore::<Rec>::new();
        store.insert(key(1), Rec { ver: 1, tag: 1 });
        spill(&mut store, &dir.0, None);
        fs::write(dir.0.join(run_file_name("other", 4)), b"x").unwrap();
        fs::write(dir.0.join(format!("{}.tmp", run_file_name("s1", 9))), b"x").unwrap();
        fs::write(dir.0.join("unrelated.txt"), b"x").unwrap();
        let keep: HashSet<PathBuf> = store.runs().iter().map(|r| r.path().to_path_buf()).collect();
        remove_unlisted_runs(&dir.0, &keep).unwrap();
        assert_eq!(list_run_seqs(&dir.0, "s1").unwrap(), vec![1]);
        assert!(list_run_seqs(&dir.0, "other").unwrap().is_empty());
        assert!(dir.0.join("unrelated.txt").exists());
        assert_eq!(parse_run_file_name("rv12.3.rrun"), Some(("rv12", 3)));
        assert_eq!(parse_run_file_name("a.b.3.rrun"), None);
        assert_eq!(parse_run_file_name("rv12.rrun"), None);
    }

    #[test]
    fn a_damaged_run_is_refused() {
        let dir = TempDir::new("damaged");
        let mut store = KeyedRecordStore::<Rec>::new();
        for i in 0..10u64 {
            store.insert(key(i), Rec { ver: 1, tag: i });
        }
        spill(&mut store, &dir.0, None);
        let path = store.runs()[0].path().to_path_buf();
        let mut bytes = fs::read(&path).unwrap();
        bytes[20] ^= 0xFF;
        fs::write(&path, &bytes).unwrap();
        let err = store.lookup([key(3)]).read::<Rec>(None).unwrap_err();
        assert!(err.to_string().contains("CRC32C"), "got: {err}");
        assert!(RunHandle::open(&dir.0, "s1", 1, None, true).is_err());
    }

    #[test]
    fn a_missing_merge_input_is_corruption_and_discarding_runs_keeps_hot_records_and_sequences() {
        let dir = TempDir::new("discard");
        let mut store = KeyedRecordStore::<Rec>::new();
        for i in 0..10u64 {
            store.insert(key(i), Rec { ver: 1, tag: i });
        }
        spill(&mut store, &dir.0, None);
        fs::remove_file(store.runs()[0].path()).unwrap();
        for i in 10..30u64 {
            store.insert(key(i), Rec { ver: 1, tag: i });
        }
        let plan = store.begin_spill(None, false).unwrap();
        assert!(plan.is_full_merge());
        let err = plan.write(&dir.0, "s1", None, None).err().expect("the input run is missing");
        assert!(matches!(err, DbError::Corruption(_)), "got: {err}");
        store.abort_spill();

        let next = store.next_seq();
        let epoch = store.epoch();
        store.discard_runs();
        assert!(!store.has_runs());
        assert_ne!(store.epoch(), epoch);
        assert_eq!(store.hot_len(), 20);
        assert_eq!(store.next_seq(), next);
        // Only the in-memory records are written now, under a new sequence.
        spill(&mut store, &dir.0, None);
        assert_eq!(store.runs().len(), 1);
        assert_eq!(store.runs()[0].total_entries(), 20);
        assert_eq!(store.runs()[0].seq(), next);

        store.insert(key(99), Rec { ver: 1, tag: 99 });
        store.discard_hot();
        assert_eq!(store.hot_len(), 0);
        assert_eq!(store.runs().len(), 1);
    }

    #[test]
    fn a_failure_writing_the_output_run_is_not_corruption() {
        let dir = TempDir::new("output");
        let mut store = KeyedRecordStore::<Rec>::new();
        store.insert(key(1), Rec { ver: 1, tag: 1 });
        let plan = store.begin_spill(None, false).unwrap();
        // The output directory cannot be created: a regular file holds its name.
        let blocked = dir.0.join("blocked");
        fs::write(&blocked, b"x").unwrap();
        let err = plan.write(&blocked, "s1", None, None).err().expect("output cannot be written");
        assert!(!matches!(err, DbError::Corruption(_)), "got: {err}");
        store.abort_spill();
        assert_eq!(store.hot_len(), 1);
    }
}
