//! Zero-Copy PyTorch / JAX / vLLM `DLPack v1.0` Direct Training Feeder.
//!
//! Eliminates JSON/NDJSON/Parquet deserialization overhead between TrajectDB and GPU training
//! frameworks (PyTorch, JAX, vLLM, NumPy) via:
//! - **Official `dmlc/dlpack` v1.0 C-ABI structs** (`DLDevice`, `DLDataType`, `DLTensor`,
//!   `DLManagedTensor`, `DLPackVersion`, `DLManagedTensorVersioned`) with compile-time layout
//!   verification and reference-counted zero-copy memory ownership (`AlignedTensorBuffer` and
//!   `ShmSlotLease`).
//! - **Lock-Free SPSC Shared-Memory `mmap` Tensor Ring (`ShmTensorRing`)** using pure POSIX
//!   `mmap`/`munmap`/`ftruncate` syscalls (zero extra crates), 4096-byte page-aligned ring header
//!   with cache-line isolated producer/consumer atomics, 128-byte `SlotHeader`, 64-byte aligned
//!   tensor payloads, hardware-accelerated CRC32C verification, out-of-order consumer slot
//!   retirement, and strict path-traversal / symlink / `0600` permission guards.
//! - **Deterministic Distributed Rank-Sharded `TrainingFeeder`** for RLVR rollouts (GRPO/PPO
//!   dynamic token padding + group advantage normalization) and VLA/AV multimodal robotics frames
//!   (RGB camera + LiDAR point clouds + proprioception + action chunks), supporting exact
//!   zero-duplicate / zero-drop `(rank, world_size)` sharding with `SplitMix64` Fisher-Yates epoch
//!   shuffling, zero-copy `ShmTensorRing` streaming, and Apache Arrow IPC batch export.

use std::alloc::{self, Layout};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor};
use std::mem::{align_of, offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Component, Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::array::{Array, BinaryArray, Float32Array, UInt64Array};
use arrow_array::builder::BinaryBuilder;
use arrow_array::RecordBatch;
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::StreamWriter as ArrowIpcStreamWriter;
use arrow_schema::{DataType, Field, Schema};

use crate::codec::base64::{base64_decode_bounded, base64_encode, hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3::{hash as blake3_hash, hmac_sha256};
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::error::{DbError, Result};

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 1. Official DLPack v1.0 C-ABI Constants & Structures (`dmlc/dlpack`)
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// DLPack specification major version implemented by this module (`1.0`).
pub const DLPACK_MAJOR_VERSION: u32 = 1;
/// DLPack specification minor version implemented by this module (`1.0`).
pub const DLPACK_MINOR_VERSION: u32 = 0;
/// Encoded C-ABI version returned by `tdb_dlpack_abi_version()` (`(major << 16) | minor`).
pub const TDB_DLPACK_ABI_VERSION: u32 = (DLPACK_MAJOR_VERSION << 16) | DLPACK_MINOR_VERSION;

/// DLPack v1.0 `DLManagedTensorVersioned.flags` bit: tensor buffer is read-only.
pub const DLPACK_FLAG_BITMASK_READ_ONLY: u64 = 1 << 0;
/// DLPack v1.0 `DLManagedTensorVersioned.flags` bit: tensor data is a copy made for export.
pub const DLPACK_FLAG_BITMASK_IS_COPIED: u64 = 1 << 1;
/// DLPack v1.0 `DLManagedTensorVersioned.flags` bit: sub-byte elements are padded to byte boundaries.
pub const DLPACK_FLAG_BITMASK_IS_SUBBYTE_TYPE_PADDED: u64 = 1 << 2;

/// Official `DLDeviceType` enum constants (`int32_t`).
pub const KDL_CPU: i32 = 1;
pub const KDL_CUDA: i32 = 2;
pub const KDL_CUDA_HOST: i32 = 3;
pub const KDL_OPENCL: i32 = 4;
pub const KDL_VULKAN: i32 = 7;
pub const KDL_METAL: i32 = 8;
pub const KDL_ROCM: i32 = 10;
pub const KDL_CUDA_MANAGED: i32 = 13;
pub const KDL_ONE_API: i32 = 14;

/// Official `DLDataTypeCode` enum constants (`uint8_t`).
pub const KDL_INT: u8 = 0;
pub const KDL_UINT: u8 = 1;
pub const KDL_FLOAT: u8 = 2;
pub const KDL_OPAQUE_HANDLE: u8 = 3;
pub const KDL_BFLOAT: u8 = 4;
pub const KDL_COMPLEX: u8 = 5;
pub const KDL_BOOL: u8 = 6;

/// Maximum supported tensor rank (matches `SlotHeader.shape[8]` and `strides[8]`).
pub const MAX_TENSOR_NDIM: usize = 8;
/// Single-tensor byte ceiling (4 GiB DoS guard).
pub const MAX_TENSOR_BYTES: u64 = 4u64 * 1024 * 1024 * 1024;
/// Cache-line / AVX-512 / Apple Silicon NEON alignment (64 bytes).
pub const TENSOR_ALIGNMENT: usize = 64;

/// Official `DLDevice` struct (`dmlc/dlpack` v1.0).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DLDevice {
    pub device_type: i32,
    pub device_id: i32,
}

impl DLDevice {
    pub const fn cpu() -> Self {
        Self {
            device_type: KDL_CPU,
            device_id: 0,
        }
    }

    pub const fn cuda(device_id: i32) -> Self {
        Self {
            device_type: KDL_CUDA,
            device_id,
        }
    }

    pub const fn cuda_host(device_id: i32) -> Self {
        Self {
            device_type: KDL_CUDA_HOST,
            device_id,
        }
    }

    pub const fn metal(device_id: i32) -> Self {
        Self {
            device_type: KDL_METAL,
            device_id,
        }
    }
}

/// Official `DLDataType` struct (`dmlc/dlpack` v1.0).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DLDataType {
    pub code: u8,
    pub bits: u8,
    pub lanes: u16,
}

impl DLDataType {
    pub const fn f32() -> Self {
        Self {
            code: KDL_FLOAT,
            bits: 32,
            lanes: 1,
        }
    }

    pub const fn f64() -> Self {
        Self {
            code: KDL_FLOAT,
            bits: 64,
            lanes: 1,
        }
    }

    pub const fn f16() -> Self {
        Self {
            code: KDL_FLOAT,
            bits: 16,
            lanes: 1,
        }
    }

    pub const fn bf16() -> Self {
        Self {
            code: KDL_BFLOAT,
            bits: 16,
            lanes: 1,
        }
    }

    pub const fn i64() -> Self {
        Self {
            code: KDL_INT,
            bits: 64,
            lanes: 1,
        }
    }

    pub const fn i32() -> Self {
        Self {
            code: KDL_INT,
            bits: 32,
            lanes: 1,
        }
    }

    pub const fn i16() -> Self {
        Self {
            code: KDL_INT,
            bits: 16,
            lanes: 1,
        }
    }

    pub const fn i8() -> Self {
        Self {
            code: KDL_INT,
            bits: 8,
            lanes: 1,
        }
    }

    pub const fn u64() -> Self {
        Self {
            code: KDL_UINT,
            bits: 64,
            lanes: 1,
        }
    }

    pub const fn u32() -> Self {
        Self {
            code: KDL_UINT,
            bits: 32,
            lanes: 1,
        }
    }

    pub const fn u16() -> Self {
        Self {
            code: KDL_UINT,
            bits: 16,
            lanes: 1,
        }
    }

    pub const fn u8() -> Self {
        Self {
            code: KDL_UINT,
            bits: 8,
            lanes: 1,
        }
    }

    pub const fn bool_type() -> Self {
        Self {
            code: KDL_BOOL,
            bits: 8,
            lanes: 1,
        }
    }

    /// Validated element size in bytes (`(bits * lanes) / 8`).
    pub fn elem_bytes(&self) -> Result<u64> {
        if self.code > KDL_BOOL {
            return Err(DbError::InvalidArgument(format!(
                "unknown DLDataType code {}",
                self.code
            )));
        }
        if self.bits == 0 || self.lanes == 0 {
            return Err(DbError::InvalidArgument(format!(
                "invalid DLDataType bits={} lanes={}",
                self.bits, self.lanes
            )));
        }
        let total_bits = (self.bits as u64)
            .checked_mul(self.lanes as u64)
            .ok_or_else(|| DbError::InvalidArgument("DLDataType bit-width overflow".into()))?;
        if !total_bits.is_multiple_of(8) {
            return Err(DbError::InvalidArgument(format!(
                "sub-byte DLDataType ({total_bits} bits) is not byte-aligned"
            )));
        }
        Ok(total_bits / 8)
    }
}

/// Official `DLTensor` struct (`dmlc/dlpack` v1.0).
#[repr(C)]
#[derive(Debug)]
pub struct DLTensor {
    pub data: *mut c_void,
    pub device: DLDevice,
    pub ndim: i32,
    pub dtype: DLDataType,
    pub shape: *mut i64,
    pub strides: *mut i64,
    pub byte_offset: u64,
}

/// Official `DLManagedTensor` struct (`dmlc/dlpack` v0.x / v1.0 unversioned capsule `"dltensor"`).
#[repr(C)]
#[derive(Debug)]
pub struct DLManagedTensor {
    pub dl_tensor: DLTensor,
    pub manager_ctx: *mut c_void,
    pub deleter: Option<unsafe extern "C" fn(*mut DLManagedTensor)>,
}

/// Official `DLPackVersion` struct (`dmlc/dlpack` v1.0).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DLPackVersion {
    pub major: u32,
    pub minor: u32,
}

impl DLPackVersion {
    pub const V1_0: Self = Self {
        major: DLPACK_MAJOR_VERSION,
        minor: DLPACK_MINOR_VERSION,
    };
}

/// Official `DLManagedTensorVersioned` struct (`dmlc/dlpack` v1.0 capsule `"dltensor_versioned"`).
#[repr(C)]
#[derive(Debug)]
pub struct DLManagedTensorVersioned {
    pub version: DLPackVersion,
    pub manager_ctx: *mut c_void,
    pub deleter: Option<unsafe extern "C" fn(*mut DLManagedTensorVersioned)>,
    pub flags: u64,
    pub dl_tensor: DLTensor,
}

// Compile-time ABI layout verification against official `dmlc/dlpack` v1.0 C header (LP64/LLP64).
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<DLDevice>() == 8);
    assert!(size_of::<DLDataType>() == 4);
    assert!(size_of::<DLPackVersion>() == 8);
    assert!(size_of::<DLTensor>() == 48);
    assert!(offset_of!(DLTensor, data) == 0);
    assert!(offset_of!(DLTensor, device) == 8);
    assert!(offset_of!(DLTensor, ndim) == 16);
    assert!(offset_of!(DLTensor, dtype) == 20);
    assert!(offset_of!(DLTensor, shape) == 24);
    assert!(offset_of!(DLTensor, strides) == 32);
    assert!(offset_of!(DLTensor, byte_offset) == 40);

    assert!(size_of::<DLManagedTensor>() == 64);
    assert!(offset_of!(DLManagedTensor, dl_tensor) == 0);
    assert!(offset_of!(DLManagedTensor, manager_ctx) == 48);
    assert!(offset_of!(DLManagedTensor, deleter) == 56);

    assert!(size_of::<DLManagedTensorVersioned>() == 80);
    assert!(offset_of!(DLManagedTensorVersioned, version) == 0);
    assert!(offset_of!(DLManagedTensorVersioned, manager_ctx) == 8);
    assert!(offset_of!(DLManagedTensorVersioned, deleter) == 16);
    assert!(offset_of!(DLManagedTensorVersioned, flags) == 24);
    assert!(offset_of!(DLManagedTensorVersioned, dl_tensor) == 32);
};

/// Live count of outstanding exported `DLManagedTensor` / `DLManagedTensorVersioned` handles.
static ACTIVE_DLPACK_TENSORS: AtomicU64 = AtomicU64::new(0);

/// Returns the number of currently live exported DLPack tensors awaiting `deleter` invocation.
pub fn active_dlpack_tensors() -> u64 {
    ACTIVE_DLPACK_TENSORS.load(Ordering::Acquire)
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 2. Overflow-Checked Layout Validation & 64-Byte Aligned Zero-Copy Backing Buffers
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// Validated, overflow-checked tensor metadata guaranteed to fit inside its backing byte range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTensorLayout {
    pub dtype: DLDataType,
    pub shape: Vec<i64>,
    pub strides: Vec<i64>,
    pub numel: u64,
    pub elem_bytes: u64,
    pub byte_len: u64,
    pub byte_offset: u64,
}

/// Computes C-contiguous row-major strides with overflow checks.
pub fn compute_c_strides(shape: &[i64]) -> Result<Vec<i64>> {
    if shape.len() > MAX_TENSOR_NDIM {
        return Err(DbError::InvalidArgument(format!(
            "tensor ndim {} exceeds MAX_TENSOR_NDIM ({MAX_TENSOR_NDIM})",
            shape.len()
        )));
    }
    let mut strides = vec![0i64; shape.len()];
    let mut running: i64 = 1;
    for i in (0..shape.len()).rev() {
        let dim = shape[i];
        if dim < 0 {
            return Err(DbError::InvalidArgument(format!(
                "negative tensor dimension {dim} at axis {i}"
            )));
        }
        strides[i] = running;
        if dim > 0 {
            running = running.checked_mul(dim).ok_or_else(|| {
                DbError::InvalidArgument("tensor stride multiplication overflow".into())
            })?;
        }
    }
    Ok(strides)
}

/// Strictly validates tensor dtype, shape, optional strides, byte offset, and buffer bounds.
///
/// Rejects:
/// - `ndim > MAX_TENSOR_NDIM`
/// - negative dimensions or negative strides
/// - zero-stride aliasing (`shape[i] > 1 && strides[i] == 0`) and overlapping strided views
/// - integer multiplication / addition overflows
/// - single tensors larger than `MAX_TENSOR_BYTES` (4 GiB DoS cap)
/// - out-of-bounds spans exceeding `available_bytes`
pub fn validate_tensor_layout(
    dtype: DLDataType,
    shape: &[i64],
    strides: Option<&[i64]>,
    byte_offset: u64,
    available_bytes: usize,
) -> Result<ValidatedTensorLayout> {
    if shape.len() > MAX_TENSOR_NDIM {
        return Err(DbError::InvalidArgument(format!(
            "tensor ndim {} exceeds maximum {MAX_TENSOR_NDIM}",
            shape.len()
        )));
    }
    let elem_bytes = dtype.elem_bytes()?;

    let mut numel: u64 = 1;
    for (axis, &dim) in shape.iter().enumerate() {
        if dim < 0 {
            return Err(DbError::InvalidArgument(format!(
                "negative tensor dimension {dim} at axis {axis}"
            )));
        }
        numel = numel
            .checked_mul(dim as u64)
            .ok_or_else(|| DbError::InvalidArgument("tensor shape numel overflow".into()))?;
    }

    let logical_bytes = numel
        .checked_mul(elem_bytes)
        .ok_or_else(|| DbError::InvalidArgument("tensor byte_len overflow".into()))?;
    if logical_bytes > MAX_TENSOR_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "tensor logical size {logical_bytes} bytes exceeds 4 GiB cap ({MAX_TENSOR_BYTES})"
        )));
    }

    let validated_strides = match strides {
        None => compute_c_strides(shape)?,
        Some(s) => {
            if s.len() != shape.len() {
                return Err(DbError::InvalidArgument(format!(
                    "strides length {} does not match ndim {}",
                    s.len(),
                    shape.len()
                )));
            }
            let mut active_axes: Vec<(u64, u64)> = Vec::with_capacity(shape.len());
            for (axis, (&dim, &stride)) in shape.iter().zip(s.iter()).enumerate() {
                if stride < 0 {
                    return Err(DbError::InvalidArgument(format!(
                        "negative stride {stride} at axis {axis}"
                    )));
                }
                if dim > 1 {
                    if stride == 0 {
                        return Err(DbError::InvalidArgument(format!(
                            "zero-stride aliasing abuse rejected at axis {axis} (dim={dim})"
                        )));
                    }
                    active_axes.push((stride as u64, dim as u64));
                }
            }
            // Non-overlapping stride verification: sorted ascending by stride, each dimension's
            // stride must exceed the maximum linear index reachable by all smaller-stride axes.
            active_axes.sort_unstable_by_key(|&(stride, _)| stride);
            let mut max_elem_idx: u64 = 0;
            for (stride, dim) in active_axes {
                if stride <= max_elem_idx {
                    return Err(DbError::InvalidArgument(format!(
                        "overlapping/aliasing tensor strides rejected (stride={stride} <= reachable={max_elem_idx})"
                    )));
                }
                let span = (dim - 1)
                    .checked_mul(stride)
                    .ok_or_else(|| DbError::InvalidArgument("stride span overflow".into()))?;
                max_elem_idx = max_elem_idx
                    .checked_add(span)
                    .ok_or_else(|| DbError::InvalidArgument("stride extent overflow".into()))?;
            }
            s.to_vec()
        }
    };

    let required_span_bytes = if numel == 0 {
        0u64
    } else {
        let mut max_elem_idx: u64 = 0;
        for (&dim, &stride) in shape.iter().zip(validated_strides.iter()) {
            if dim > 1 {
                let span = ((dim as u64) - 1)
                    .checked_mul(stride as u64)
                    .ok_or_else(|| DbError::InvalidArgument("stride extent overflow".into()))?;
                max_elem_idx = max_elem_idx
                    .checked_add(span)
                    .ok_or_else(|| DbError::InvalidArgument("stride extent overflow".into()))?;
            }
        }
        let span_elems = max_elem_idx
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("tensor span overflow".into()))?;
        let span_bytes = span_elems
            .checked_mul(elem_bytes)
            .ok_or_else(|| DbError::InvalidArgument("tensor span byte overflow".into()))?;
        if span_bytes > MAX_TENSOR_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "strided tensor span {span_bytes} bytes exceeds 4 GiB cap ({MAX_TENSOR_BYTES})"
            )));
        }
        span_bytes
    };

    let end_byte = byte_offset
        .checked_add(required_span_bytes)
        .ok_or_else(|| DbError::InvalidArgument("byte_offset + span overflow".into()))?;
    if end_byte > available_bytes as u64 {
        return Err(DbError::InvalidArgument(format!(
            "tensor byte range [{byte_offset}..{end_byte}) exceeds available buffer {available_bytes}"
        )));
    }

    Ok(ValidatedTensorLayout {
        dtype,
        shape: shape.to_vec(),
        strides: validated_strides,
        numel,
        elem_bytes,
        byte_len: logical_bytes,
        byte_offset,
    })
}

/// 64-byte cache-line / AVX-512 aligned owned backing buffer for zero-copy DLPack export.
pub struct AlignedTensorBuffer {
    ptr: NonNull<u8>,
    len: usize,
    cap: usize,
    layout: Layout,
}

// SAFETY: `AlignedTensorBuffer` uniquely owns its heap allocation and exposes only shared
// immutable access once wrapped in `Arc` (or exclusive `&mut self` before sharing).
unsafe impl Send for AlignedTensorBuffer {}
unsafe impl Sync for AlignedTensorBuffer {}

impl AlignedTensorBuffer {
    /// Allocate a zero-initialized 64-byte aligned buffer of `len` bytes.
    pub fn new_zeroed(len: usize) -> Result<Self> {
        if (len as u64) > MAX_TENSOR_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "AlignedTensorBuffer size {len} exceeds 4 GiB cap"
            )));
        }
        if len == 0 {
            let layout = Layout::from_size_align(0, TENSOR_ALIGNMENT)
                .map_err(|e| DbError::InvalidArgument(format!("invalid layout: {e}")))?;
            return Ok(Self {
                ptr: NonNull::dangling(),
                len: 0,
                cap: 0,
                layout,
            });
        }
        let cap = align_up(len, TENSOR_ALIGNMENT)
            .ok_or_else(|| DbError::InvalidArgument("AlignedTensorBuffer alignment overflow".into()))?;
        let layout = Layout::from_size_align(cap, TENSOR_ALIGNMENT)
            .map_err(|e| DbError::InvalidArgument(format!("invalid allocation layout: {e}")))?;
        // SAFETY: `cap > 0` and `TENSOR_ALIGNMENT` is a valid power of two.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(raw)
            .ok_or_else(|| DbError::ResourceExhausted(format!("OOM allocating {cap} aligned bytes")))?;
        Ok(Self {
            ptr,
            len,
            cap,
            layout,
        })
    }

    /// Construct a 64-byte aligned buffer initialized from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut buf = Self::new_zeroed(bytes.len())?;
        if !bytes.is_empty() {
            buf.as_mut_slice().copy_from_slice(bytes);
        }
        Ok(buf)
    }

    /// Construct a 64-byte aligned buffer from `f32` elements (native little-endian).
    pub fn from_f32_slice(values: &[f32]) -> Result<Self> {
        let byte_len = values
            .len()
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| DbError::InvalidArgument("f32 byte length overflow".into()))?;
        let mut buf = Self::new_zeroed(byte_len)?;
        if !values.is_empty() {
            // SAFETY: `values` is valid initialized memory of `byte_len` bytes.
            let src = unsafe { std::slice::from_raw_parts(values.as_ptr() as *const u8, byte_len) };
            buf.as_mut_slice().copy_from_slice(src);
        }
        Ok(buf)
    }

    /// Construct a 64-byte aligned buffer from `i64` elements.
    pub fn from_i64_slice(values: &[i64]) -> Result<Self> {
        let byte_len = values
            .len()
            .checked_mul(size_of::<i64>())
            .ok_or_else(|| DbError::InvalidArgument("i64 byte length overflow".into()))?;
        let mut buf = Self::new_zeroed(byte_len)?;
        if !values.is_empty() {
            // SAFETY: `values` is valid initialized memory of `byte_len` bytes.
            let src = unsafe { std::slice::from_raw_parts(values.as_ptr() as *const u8, byte_len) };
            buf.as_mut_slice().copy_from_slice(src);
        }
        Ok(buf)
    }

    /// Construct a 64-byte aligned buffer from `u64` elements.
    pub fn from_u64_slice(values: &[u64]) -> Result<Self> {
        let byte_len = values
            .len()
            .checked_mul(size_of::<u64>())
            .ok_or_else(|| DbError::InvalidArgument("u64 byte length overflow".into()))?;
        let mut buf = Self::new_zeroed(byte_len)?;
        if !values.is_empty() {
            // SAFETY: `values` is valid initialized memory of `byte_len` bytes.
            let src = unsafe { std::slice::from_raw_parts(values.as_ptr() as *const u8, byte_len) };
            buf.as_mut_slice().copy_from_slice(src);
        }
        Ok(buf)
    }

    /// Construct a 64-byte aligned buffer from `u8` elements.
    pub fn from_u8_slice(values: &[u8]) -> Result<Self> {
        Self::from_bytes(values)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        if self.cap == 0 {
            ptr::null()
        } else {
            self.ptr.as_ptr()
        }
    }

    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        if self.cap == 0 {
            ptr::null_mut()
        } else {
            self.ptr.as_ptr()
        }
    }

    #[inline]
    pub fn is_64_byte_aligned(&self) -> bool {
        self.cap == 0 || (self.ptr.as_ptr() as usize).is_multiple_of(TENSOR_ALIGNMENT)
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            // SAFETY: `self.ptr` points to `self.cap >= self.len` initialized bytes.
            unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len == 0 {
            &mut []
        } else {
            // SAFETY: Exclusive `&mut self` and `self.cap >= self.len`.
            unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
        }
    }

    /// Zero-copy view as `&[f32]` (guaranteed aligned because buffer is 64-byte aligned).
    pub fn as_f32_slice(&self) -> Result<&[f32]> {
        if !self.len.is_multiple_of(size_of::<f32>()) {
            return Err(DbError::InvalidArgument(format!(
                "buffer len {} is not a multiple of 4 for f32 view",
                self.len
            )));
        }
        if self.len == 0 {
            return Ok(&[]);
        }
        debug_assert!((self.ptr.as_ptr() as usize).is_multiple_of(align_of::<f32>()));
        // SAFETY: Buffer is 64-byte aligned and length is an exact multiple of `size_of::<f32>()`.
        Ok(unsafe {
            std::slice::from_raw_parts(self.ptr.as_ptr() as *const f32, self.len / size_of::<f32>())
        })
    }

    /// Zero-copy mutable view as `&mut [f32]`.
    pub fn as_mut_f32_slice(&mut self) -> Result<&mut [f32]> {
        if !self.len.is_multiple_of(size_of::<f32>()) {
            return Err(DbError::InvalidArgument(format!(
                "buffer len {} is not a multiple of 4 for f32 view",
                self.len
            )));
        }
        if self.len == 0 {
            return Ok(&mut []);
        }
        // SAFETY: Buffer is 64-byte aligned and uniquely borrowed.
        Ok(unsafe {
            std::slice::from_raw_parts_mut(
                self.ptr.as_ptr() as *mut f32,
                self.len / size_of::<f32>(),
            )
        })
    }

    /// Zero-copy view as `&[i64]`.
    pub fn as_i64_slice(&self) -> Result<&[i64]> {
        if !self.len.is_multiple_of(size_of::<i64>()) {
            return Err(DbError::InvalidArgument(format!(
                "buffer len {} is not a multiple of 8 for i64 view",
                self.len
            )));
        }
        if self.len == 0 {
            return Ok(&[]);
        }
        // SAFETY: Buffer is 64-byte aligned and length is an exact multiple of `size_of::<i64>()`.
        Ok(unsafe {
            std::slice::from_raw_parts(self.ptr.as_ptr() as *const i64, self.len / size_of::<i64>())
        })
    }

    /// Zero-copy mutable view as `&mut [i64]`.
    pub fn as_mut_i64_slice(&mut self) -> Result<&mut [i64]> {
        if !self.len.is_multiple_of(size_of::<i64>()) {
            return Err(DbError::InvalidArgument(format!(
                "buffer len {} is not a multiple of 8 for i64 view",
                self.len
            )));
        }
        if self.len == 0 {
            return Ok(&mut []);
        }
        // SAFETY: Buffer is 64-byte aligned and uniquely borrowed.
        Ok(unsafe {
            std::slice::from_raw_parts_mut(
                self.ptr.as_ptr() as *mut i64,
                self.len / size_of::<i64>(),
            )
        })
    }

    /// Zero-copy view as `&[u64]`.
    pub fn as_u64_slice(&self) -> Result<&[u64]> {
        if !self.len.is_multiple_of(size_of::<u64>()) {
            return Err(DbError::InvalidArgument(format!(
                "buffer len {} is not a multiple of 8 for u64 view",
                self.len
            )));
        }
        if self.len == 0 {
            return Ok(&[]);
        }
        // SAFETY: Buffer is 64-byte aligned and length is an exact multiple of `size_of::<u64>()`.
        Ok(unsafe {
            std::slice::from_raw_parts(self.ptr.as_ptr() as *const u64, self.len / size_of::<u64>())
        })
    }

    /// Zero-copy mutable view as `&mut [u64]`.
    pub fn as_mut_u64_slice(&mut self) -> Result<&mut [u64]> {
        if !self.len.is_multiple_of(size_of::<u64>()) {
            return Err(DbError::InvalidArgument(format!(
                "buffer len {} is not a multiple of 8 for u64 view",
                self.len
            )));
        }
        if self.len == 0 {
            return Ok(&mut []);
        }
        // SAFETY: Buffer is 64-byte aligned and uniquely borrowed.
        Ok(unsafe {
            std::slice::from_raw_parts_mut(
                self.ptr.as_ptr() as *mut u64,
                self.len / size_of::<u64>(),
            )
        })
    }
}

impl Drop for AlignedTensorBuffer {
    fn drop(&mut self) {
        if self.cap > 0 {
            // SAFETY: `self.ptr` was allocated via `alloc::alloc_zeroed(self.layout)`.
            unsafe {
                alloc::dealloc(self.ptr.as_ptr(), self.layout);
            }
        }
    }
}

impl std::fmt::Debug for AlignedTensorBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedTensorBuffer")
            .field("len", &self.len)
            .field("cap", &self.cap)
            .field("aligned_64", &self.is_64_byte_aligned())
            .finish()
    }
}

/// Backing memory owner held alive inside `DLManagedTensor.manager_ctx`.
#[allow(dead_code)] // Inner Arcs are held for RAII Drop ownership (memory / ring slot lifetime).
enum TensorBacking {
    Aligned(Arc<AlignedTensorBuffer>),
    ShmSlot(Arc<ShmSlotLease>),
}

/// Heap-allocated context pointed to by `DLManagedTensor.manager_ctx`.
struct DlpackManagerCtx {
    _backing: TensorBacking,
    shape: Box<[i64]>,
    strides: Box<[i64]>,
}

/// Safe `DLManagedTensor` deleter callback (`extern "C"`).
///
/// Nulls `manager_ctx`, `deleter`, and `dl_tensor` pointers before freeing `shape`, `strides`,
/// decrementing the backing `Arc` (releasing any `ShmTensorRing` slot), and freeing the
/// `DLManagedTensor` struct itself.
///
/// # Safety
/// `ptr` must be either null or a pointer previously created by `DlTensorOwner::into_dlpack`
/// (and not already freed by a prior `dlpack_deleter` call).
pub unsafe extern "C" fn dlpack_deleter(ptr: *mut DLManagedTensor) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Caller hands ownership of `DLManagedTensor` created via `Box::into_raw`.
        let managed = unsafe { &mut *ptr };
        let ctx_ptr = managed.manager_ctx as *mut DlpackManagerCtx;
        if ctx_ptr.is_null() {
            // Defensive double-free guard if a caller re-invokes on a pre-nulled struct.
            return;
        }
        managed.manager_ctx = ptr::null_mut();
        managed.deleter = None;
        managed.dl_tensor.data = ptr::null_mut();
        managed.dl_tensor.shape = ptr::null_mut();
        managed.dl_tensor.strides = ptr::null_mut();

        // SAFETY: `ctx_ptr` was created via `Box::into_raw` and nulled above.
        unsafe {
            drop(Box::from_raw(ctx_ptr));
        }
        ACTIVE_DLPACK_TENSORS.fetch_sub(1, Ordering::Release);
        // SAFETY: `ptr` was created via `Box::into_raw`.
        unsafe {
            drop(Box::from_raw(ptr));
        }
    }));
}

/// Safe `DLManagedTensorVersioned` deleter callback (`extern "C"`, DLPack v1.0).
///
/// # Safety
/// `ptr` must be either null or a pointer previously created by
/// `DlTensorOwner::into_dlpack_versioned`.
pub unsafe extern "C" fn dlpack_versioned_deleter(ptr: *mut DLManagedTensorVersioned) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Caller hands ownership of `DLManagedTensorVersioned` created via `Box::into_raw`.
        let managed = unsafe { &mut *ptr };
        let ctx_ptr = managed.manager_ctx as *mut DlpackManagerCtx;
        if ctx_ptr.is_null() {
            return;
        }
        managed.manager_ctx = ptr::null_mut();
        managed.deleter = None;
        managed.dl_tensor.data = ptr::null_mut();
        managed.dl_tensor.shape = ptr::null_mut();
        managed.dl_tensor.strides = ptr::null_mut();

        // SAFETY: `ctx_ptr` was created via `Box::into_raw` and nulled above.
        unsafe {
            drop(Box::from_raw(ctx_ptr));
        }
        ACTIVE_DLPACK_TENSORS.fetch_sub(1, Ordering::Release);
        // SAFETY: `ptr` was created via `Box::into_raw`.
        unsafe {
            drop(Box::from_raw(ptr));
        }
    }));
}

/// Safe Rust owner for a validated tensor ready to export zero-copy via DLPack v1.0.
pub struct DlTensorOwner {
    backing: TensorBacking,
    data_ptr: *mut c_void,
    device: DLDevice,
    layout: ValidatedTensorLayout,
    read_only: bool,
}

// SAFETY: `data_ptr` points into either an `Arc<AlignedTensorBuffer>` or an `Arc<ShmSlotLease>`
// held inside `self.backing`, both of which are `Send + Sync` and keep the pointed memory alive
// until `self` (or the exported `DLManagedTensor`) is dropped.
unsafe impl Send for DlTensorOwner {}
unsafe impl Sync for DlTensorOwner {}

impl DlTensorOwner {
    /// Create a zero-copy DLPack owner backed by an `Arc<AlignedTensorBuffer>`.
    pub fn from_aligned(
        buf: Arc<AlignedTensorBuffer>,
        dtype: DLDataType,
        shape: &[i64],
        strides: Option<&[i64]>,
        byte_offset: u64,
    ) -> Result<Self> {
        let layout = validate_tensor_layout(dtype, shape, strides, byte_offset, buf.len())?;
        let data_ptr = buf.as_ptr() as *mut c_void;
        Ok(Self {
            backing: TensorBacking::Aligned(buf),
            data_ptr,
            device: DLDevice::cpu(),
            layout,
            read_only: true,
        })
    }

    /// Create a zero-copy DLPack owner backed directly by an `mmap` slot inside `ShmTensorRing`.
    fn from_shm_slot(
        lease: Arc<ShmSlotLease>,
        data_ptr: *mut u8,
        available_bytes: usize,
        dtype: DLDataType,
        shape: &[i64],
        strides: Option<&[i64]>,
        byte_offset: u64,
    ) -> Result<Self> {
        let layout = validate_tensor_layout(dtype, shape, strides, byte_offset, available_bytes)?;
        Ok(Self {
            backing: TensorBacking::ShmSlot(lease),
            data_ptr: data_ptr as *mut c_void,
            device: DLDevice::cpu(),
            layout,
            read_only: true,
        })
    }

    pub fn layout(&self) -> &ValidatedTensorLayout {
        &self.layout
    }

    pub fn device(&self) -> DLDevice {
        self.device
    }

    pub fn data_ptr(&self) -> *const u8 {
        self.data_ptr as *const u8
    }

    /// Convert into a raw C-ABI `*mut DLManagedTensor` with ZERO copy of tensor bytes.
    ///
    /// Ownership transfers to the caller; the caller MUST eventually invoke `(*ptr).deleter`.
    pub fn into_dlpack(self) -> *mut DLManagedTensor {
        let mut ctx = Box::new(DlpackManagerCtx {
            _backing: self.backing,
            shape: self.layout.shape.into_boxed_slice(),
            strides: self.layout.strides.into_boxed_slice(),
        });
        let ndim = ctx.shape.len() as i32;
        let shape_ptr = if ctx.shape.is_empty() {
            ptr::null_mut()
        } else {
            ctx.shape.as_mut_ptr()
        };
        let strides_ptr = if ctx.strides.is_empty() {
            ptr::null_mut()
        } else {
            ctx.strides.as_mut_ptr()
        };
        let ctx_ptr = Box::into_raw(ctx) as *mut c_void;
        let managed = Box::new(DLManagedTensor {
            dl_tensor: DLTensor {
                data: self.data_ptr,
                device: self.device,
                ndim,
                dtype: self.layout.dtype,
                shape: shape_ptr,
                strides: strides_ptr,
                byte_offset: self.layout.byte_offset,
            },
            manager_ctx: ctx_ptr,
            deleter: Some(dlpack_deleter),
        });
        ACTIVE_DLPACK_TENSORS.fetch_add(1, Ordering::AcqRel);
        Box::into_raw(managed)
    }

    /// Convert into a raw C-ABI `*mut DLManagedTensorVersioned` (DLPack v1.0) with ZERO copy.
    pub fn into_dlpack_versioned(self) -> *mut DLManagedTensorVersioned {
        let mut ctx = Box::new(DlpackManagerCtx {
            _backing: self.backing,
            shape: self.layout.shape.into_boxed_slice(),
            strides: self.layout.strides.into_boxed_slice(),
        });
        let ndim = ctx.shape.len() as i32;
        let shape_ptr = if ctx.shape.is_empty() {
            ptr::null_mut()
        } else {
            ctx.shape.as_mut_ptr()
        };
        let strides_ptr = if ctx.strides.is_empty() {
            ptr::null_mut()
        } else {
            ctx.strides.as_mut_ptr()
        };
        let ctx_ptr = Box::into_raw(ctx) as *mut c_void;
        let flags = if self.read_only {
            DLPACK_FLAG_BITMASK_READ_ONLY
        } else {
            0
        };
        let managed = Box::new(DLManagedTensorVersioned {
            version: DLPackVersion::V1_0,
            manager_ctx: ctx_ptr,
            deleter: Some(dlpack_versioned_deleter),
            flags,
            dl_tensor: DLTensor {
                data: self.data_ptr,
                device: self.device,
                ndim,
                dtype: self.layout.dtype,
                shape: shape_ptr,
                strides: strides_ptr,
                byte_offset: self.layout.byte_offset,
            },
        });
        ACTIVE_DLPACK_TENSORS.fetch_add(1, Ordering::AcqRel);
        Box::into_raw(managed)
    }

    /// Convert into an RAII-managed `ManagedDlTensor` that invokes `deleter` on `Drop`.
    pub fn into_managed(self) -> ManagedDlTensor {
        let byte_len = self.layout.byte_len as usize;
        let raw = self.into_dlpack();
        ManagedDlTensor {
            ptr: NonNull::new(raw),
            byte_len,
        }
    }

    /// Convert into an RAII-managed `ManagedDlTensorVersioned` (DLPack v1.0).
    pub fn into_managed_versioned(self) -> ManagedDlTensorVersioned {
        let byte_len = self.layout.byte_len as usize;
        let raw = self.into_dlpack_versioned();
        ManagedDlTensorVersioned {
            ptr: NonNull::new(raw),
            byte_len,
        }
    }
}

/// Safe RAII wrapper around `*mut DLManagedTensor` that guarantees `deleter` runs exactly once.
pub struct ManagedDlTensor {
    ptr: Option<NonNull<DLManagedTensor>>,
    byte_len: usize,
}

// SAFETY: Underlying `DlpackManagerCtx` holds only `Send + Sync` backing (`Arc<AlignedTensorBuffer>`
// or `Arc<ShmSlotLease>`) and owned heap slices.
unsafe impl Send for ManagedDlTensor {}
unsafe impl Sync for ManagedDlTensor {}

impl ManagedDlTensor {
    /// Wrap a raw `*mut DLManagedTensor` produced by `DlTensorOwner::into_dlpack`.
    ///
    /// # Safety
    /// `ptr` must be a valid, uniquely owned `DLManagedTensor` pointer whose tensor data spans at
    /// least `byte_len` contiguous bytes at `data + byte_offset`.
    pub unsafe fn from_raw(ptr: *mut DLManagedTensor, byte_len: usize) -> Option<Self> {
        NonNull::new(ptr).map(|nn| Self {
            ptr: Some(nn),
            byte_len,
        })
    }

    /// Borrow the underlying `DLTensor` descriptor.
    pub fn dl_tensor(&self) -> &DLTensor {
        let nn = self.ptr.expect("ManagedDlTensor already consumed");
        // SAFETY: Valid owned `DLManagedTensor` until `Drop` or `into_raw`.
        unsafe { &nn.as_ref().dl_tensor }
    }

    /// Effective data pointer (`dl_tensor.data + dl_tensor.byte_offset`).
    pub fn data_ptr(&self) -> *const u8 {
        let t = self.dl_tensor();
        if t.data.is_null() {
            ptr::null()
        } else {
            // SAFETY: `byte_offset` was bounds-validated during construction.
            unsafe { (t.data as *const u8).add(t.byte_offset as usize) }
        }
    }

    pub fn ndim(&self) -> usize {
        self.dl_tensor().ndim.max(0) as usize
    }

    pub fn dtype(&self) -> DLDataType {
        self.dl_tensor().dtype
    }

    pub fn device(&self) -> DLDevice {
        self.dl_tensor().device
    }

    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    pub fn shape(&self) -> &[i64] {
        let t = self.dl_tensor();
        if t.ndim <= 0 || t.shape.is_null() {
            &[]
        } else {
            // SAFETY: `shape` points to `ndim` valid `i64` elements owned by `manager_ctx`.
            unsafe { std::slice::from_raw_parts(t.shape, t.ndim as usize) }
        }
    }

    pub fn strides(&self) -> &[i64] {
        let t = self.dl_tensor();
        if t.ndim <= 0 || t.strides.is_null() {
            &[]
        } else {
            // SAFETY: `strides` points to `ndim` valid `i64` elements owned by `manager_ctx`.
            unsafe { std::slice::from_raw_parts(t.strides, t.ndim as usize) }
        }
    }

    /// Zero-copy raw byte slice of the tensor payload (for contiguous tensors).
    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            &[]
        } else {
            let p = self.data_ptr();
            if p.is_null() {
                &[]
            } else {
                // SAFETY: `data_ptr..data_ptr + byte_len` is backed and validated.
                unsafe { std::slice::from_raw_parts(p, self.byte_len) }
            }
        }
    }

    /// Zero-copy `f32` slice view (validates dtype == f32 and alignment).
    pub fn as_f32_slice(&self) -> Result<&[f32]> {
        if self.dtype() != DLDataType::f32() {
            return Err(DbError::InvalidArgument(format!(
                "expected f32 tensor, found {:?}",
                self.dtype()
            )));
        }
        let bytes = self.as_bytes();
        if bytes.is_empty() {
            return Ok(&[]);
        }
        if !(bytes.as_ptr() as usize).is_multiple_of(align_of::<f32>())
            || !bytes.len().is_multiple_of(size_of::<f32>())
        {
            return Err(DbError::InvalidArgument("unaligned f32 tensor payload".into()));
        }
        // SAFETY: Alignment, length, and dtype validated above.
        Ok(unsafe {
            std::slice::from_raw_parts(bytes.as_ptr() as *const f32, bytes.len() / size_of::<f32>())
        })
    }

    /// Zero-copy `i64` slice view (validates dtype == i64 and alignment).
    pub fn as_i64_slice(&self) -> Result<&[i64]> {
        if self.dtype() != DLDataType::i64() {
            return Err(DbError::InvalidArgument(format!(
                "expected i64 tensor, found {:?}",
                self.dtype()
            )));
        }
        let bytes = self.as_bytes();
        if bytes.is_empty() {
            return Ok(&[]);
        }
        if !(bytes.as_ptr() as usize).is_multiple_of(align_of::<i64>())
            || !bytes.len().is_multiple_of(size_of::<i64>())
        {
            return Err(DbError::InvalidArgument("unaligned i64 tensor payload".into()));
        }
        // SAFETY: Alignment, length, and dtype validated above.
        Ok(unsafe {
            std::slice::from_raw_parts(bytes.as_ptr() as *const i64, bytes.len() / size_of::<i64>())
        })
    }

    /// Zero-copy `u64` slice view (validates dtype == u64 and alignment).
    pub fn as_u64_slice(&self) -> Result<&[u64]> {
        if self.dtype() != DLDataType::u64() {
            return Err(DbError::InvalidArgument(format!(
                "expected u64 tensor, found {:?}",
                self.dtype()
            )));
        }
        let bytes = self.as_bytes();
        if bytes.is_empty() {
            return Ok(&[]);
        }
        if !(bytes.as_ptr() as usize).is_multiple_of(align_of::<u64>())
            || !bytes.len().is_multiple_of(size_of::<u64>())
        {
            return Err(DbError::InvalidArgument("unaligned u64 tensor payload".into()));
        }
        // SAFETY: Alignment, length, and dtype validated above.
        Ok(unsafe {
            std::slice::from_raw_parts(bytes.as_ptr() as *const u64, bytes.len() / size_of::<u64>())
        })
    }

    /// Release RAII ownership and return the raw `*mut DLManagedTensor` for C/Python handoff.
    pub fn into_raw(mut self) -> *mut DLManagedTensor {
        self.ptr.take().map_or(ptr::null_mut(), NonNull::as_ptr)
    }
}

impl Drop for ManagedDlTensor {
    fn drop(&mut self) {
        if let Some(nn) = self.ptr.take() {
            let raw = nn.as_ptr();
            // SAFETY: Valid owned `DLManagedTensor`; invoke its deleter exactly once.
            unsafe {
                if let Some(deleter) = (*raw).deleter {
                    deleter(raw);
                }
            }
        }
    }
}

/// Safe RAII wrapper around `*mut DLManagedTensorVersioned` (DLPack v1.0).
pub struct ManagedDlTensorVersioned {
    ptr: Option<NonNull<DLManagedTensorVersioned>>,
    byte_len: usize,
}

// SAFETY: Same ownership invariants as `ManagedDlTensor`.
unsafe impl Send for ManagedDlTensorVersioned {}
unsafe impl Sync for ManagedDlTensorVersioned {}

impl ManagedDlTensorVersioned {
    pub fn version(&self) -> DLPackVersion {
        let nn = self.ptr.expect("ManagedDlTensorVersioned already consumed");
        // SAFETY: Valid owned struct.
        unsafe { nn.as_ref().version }
    }

    pub fn flags(&self) -> u64 {
        let nn = self.ptr.expect("ManagedDlTensorVersioned already consumed");
        // SAFETY: Valid owned struct.
        unsafe { nn.as_ref().flags }
    }

    pub fn dl_tensor(&self) -> &DLTensor {
        let nn = self.ptr.expect("ManagedDlTensorVersioned already consumed");
        // SAFETY: Valid owned struct.
        unsafe { &nn.as_ref().dl_tensor }
    }

    pub fn data_ptr(&self) -> *const u8 {
        let t = self.dl_tensor();
        if t.data.is_null() {
            ptr::null()
        } else {
            // SAFETY: Validated offset.
            unsafe { (t.data as *const u8).add(t.byte_offset as usize) }
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        if self.byte_len == 0 {
            &[]
        } else {
            let p = self.data_ptr();
            if p.is_null() {
                &[]
            } else {
                // SAFETY: Validated backing range.
                unsafe { std::slice::from_raw_parts(p, self.byte_len) }
            }
        }
    }

    pub fn into_raw(mut self) -> *mut DLManagedTensorVersioned {
        self.ptr.take().map_or(ptr::null_mut(), NonNull::as_ptr)
    }
}

impl Drop for ManagedDlTensorVersioned {
    fn drop(&mut self) {
        if let Some(nn) = self.ptr.take() {
            let raw = nn.as_ptr();
            // SAFETY: Valid owned `DLManagedTensorVersioned`; invoke deleter once.
            unsafe {
                if let Some(deleter) = (*raw).deleter {
                    deleter(raw);
                }
            }
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 3. Zero-Copy Shared-Memory `mmap` Tensor Ring Buffer (`ShmTensorRing`)
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// Shared-memory ring magic bytes (`"TDBSHM01"`).
pub const SHM_RING_MAGIC: [u8; 8] = *b"TDBSHM01";
/// Shared-memory ring binary layout version.
pub const SHM_RING_VERSION: u32 = 1;
/// Page-aligned ring header size (4096 bytes).
pub const SHM_RING_HEADER_SIZE: usize = 4096;
/// Per-slot fixed header size (128 bytes; 64-byte aligned so payload immediately follows).
pub const SHM_SLOT_HEADER_SIZE: usize = 128;
/// Per-tensor descriptor size inside multi-tensor bundle slots (128 bytes).
pub const SHM_BUNDLE_DESC_SIZE: usize = 128;
/// Maximum allowed slots per ring (safety guard against corrupt headers).
pub const MAX_SHM_RING_SLOTS: u64 = 65_536;
/// Maximum tensors inside a single multi-tensor bundle slot.
pub const MAX_BUNDLE_TENSORS: usize = 32;

/// Ring header flag bit 0: compute & verify Castagnoli CRC32C on slot payloads.
pub const SHM_RING_FLAG_CRC32C: u64 = 1 << 0;

/// Slot payload kind: single raw tensor starting at `slot_base + payload_offset`.
pub const SLOT_KIND_SINGLE_TENSOR: u32 = 0;
/// Slot payload kind: multi-tensor RLVR rollout batch (`token_ids`, `attention_mask`, `rewards`, `advantages`, `prompt_group_ids`).
pub const SLOT_KIND_RLVR_BATCH: u32 = 1;
/// Slot payload kind: multi-tensor VLA/AV robotics batch (`camera_rgb`, `lidar_xyz`, `proprio_state`, `action_chunk`).
pub const SLOT_KIND_VLA_BATCH: u32 = 2;
/// Slot payload kind: generic named multi-tensor bundle.
pub const SLOT_KIND_NAMED_BUNDLE: u32 = 3;

/// Page-aligned 4096-byte shared-memory ring header with cache-line isolated SPSC atomics.
#[repr(C, align(64))]
pub struct ShmRingHeader {
    // Cache line 0 (bytes 0..64): immutable geometry
    pub magic: [u8; 8],
    pub version: u32,
    pub header_size: u32,
    pub slot_count: u64,
    pub slot_stride_bytes: u64,
    pub slot_header_size: u64,
    pub ring_flags: u64,
    pub _pad0: [u8; 16],

    // Cache line 1 (bytes 64..128): producer-owned hot atomics
    pub write_seq: AtomicU64,
    pub producer_closed: AtomicU64,
    pub total_bytes_written: AtomicU64,
    pub total_batches_pushed: AtomicU64,
    pub _pad1: [u8; 32],

    // Cache line 2 (bytes 128..192): consumer-owned hot atomics (isolated from producer line!)
    pub read_seq: AtomicU64,
    pub total_batches_popped: AtomicU64,
    pub _pad2: [u8; 48],

    // Reserved header tail (bytes 192..4096)
    pub _reserved: [u8; 3904],
}

/// Exact 128-byte per-slot header immediately preceding 64-byte aligned tensor payload bytes.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SlotHeader {
    pub dtype: DLDataType,
    pub ndim: u32,
    pub slot_kind: u32,
    pub crc32c: u32,
    pub byte_len: u64,
    pub batch_seq: u64,
    pub epoch: u32,
    pub rank: u32,
    pub world_size: u32,
    pub payload_offset: u32,
    pub tensor_count: u32,
    pub reserved0: u32,
    pub flags: u64,
    pub shape: [u32; MAX_TENSOR_NDIM],
    pub strides: [u32; MAX_TENSOR_NDIM],
}

/// Exact 128-byte descriptor for each tensor inside a multi-tensor bundle slot.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BundleTensorDesc {
    pub name: [u8; 32],
    pub dtype: DLDataType,
    pub ndim: u32,
    pub data_offset: u64,
    pub byte_len: u64,
    pub reserved: u64,
    pub shape: [u32; MAX_TENSOR_NDIM],
    pub strides: [u32; MAX_TENSOR_NDIM],
}

const _: () = {
    assert!(size_of::<ShmRingHeader>() == SHM_RING_HEADER_SIZE);
    assert!(offset_of!(ShmRingHeader, write_seq) == 64);
    assert!(offset_of!(ShmRingHeader, producer_closed) == 72);
    assert!(offset_of!(ShmRingHeader, total_bytes_written) == 80);
    assert!(offset_of!(ShmRingHeader, total_batches_pushed) == 88);
    assert!(offset_of!(ShmRingHeader, read_seq) == 128);
    assert!(offset_of!(ShmRingHeader, total_batches_popped) == 136);
    assert!(size_of::<SlotHeader>() == SHM_SLOT_HEADER_SIZE);
    assert!(offset_of!(SlotHeader, crc32c) == 12);
    assert!(size_of::<BundleTensorDesc>() == SHM_BUNDLE_DESC_SIZE);
};

/// Compute CRC32C over `SlotHeader` (with its `crc32c` field zeroed) concatenated with `payload`.
///
/// Authenticates all slot metadata (`dtype`, `ndim`, `slot_kind`, `byte_len`, `batch_seq`,
/// `epoch`, `rank`, `world_size`, `payload_offset`, `tensor_count`, `flags`, `shape`, `strides`)
/// together with payload bytes (exact parity with `sdk/python/trajectdb_dlpack.py`).
#[inline]
fn compute_slot_crc32c(slot_hdr: &SlotHeader, payload: &[u8]) -> u32 {
    let mut hdr_zeroed = *slot_hdr;
    hdr_zeroed.crc32c = 0;
    // SAFETY: `SlotHeader` is `#[repr(C)]` with exact 128 initialized bytes and zero padding.
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            (&hdr_zeroed as *const SlotHeader) as *const u8,
            SHM_SLOT_HEADER_SIZE,
        )
    };
    let hdr_crc = crc32c(hdr_bytes);
    crc32c_append(hdr_crc, payload)
}

#[cfg(unix)]
static SHM_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[inline]
const fn align_up(val: usize, align: usize) -> Option<usize> {
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

/// Truncate a UTF-8 tensor name to fit in a 32-byte fixed wire field without ever splitting a
/// multi-byte UTF-8 codepoint (and stopping at any embedded NUL byte).
fn truncate_utf8_name_32(name: &str) -> [u8; 32] {
    let mut buf = [0u8; 32];
    let clean = name.split('\0').next().unwrap_or("");
    let mut end = clean.len().min(buf.len());
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    buf[..end].copy_from_slice(&clean.as_bytes()[..end]);
    buf
}

#[cfg(unix)]
mod shm_sys {
    use std::ffi::c_void;

    pub const PROT_READ: i32 = 1;
    pub const PROT_WRITE: i32 = 2;
    pub const MAP_SHARED: i32 = 1;
    pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    #[cfg(target_os = "macos")]
    pub const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_NOFOLLOW: i32 = 0o100000;
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    pub const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    pub const O_NOFOLLOW: i32 = 0;

    #[cfg(target_os = "macos")]
    pub const O_NONBLOCK: i32 = 0x0004;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
        )
    ))]
    pub const O_NONBLOCK: i32 = 0o4000;
    #[cfg(not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "riscv64",
            )
        )
    )))]
    pub const O_NONBLOCK: i32 = 0;

    unsafe extern "C" {
        pub fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        pub fn munmap(addr: *mut c_void, len: usize) -> i32;
        pub fn ftruncate(fd: i32, length: i64) -> i32;
    }
}

/// Strictly validates a shared-memory ring file path against traversal and ancestor symlink attacks.
pub fn validate_ring_path(path: &Path) -> Result<()> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(DbError::InvalidArgument(
            "shared-memory ring path must not be empty".into(),
        ));
    }
    if let Some(s) = raw.to_str()
        && s.as_bytes().contains(&0)
    {
        return Err(DbError::InvalidArgument(
            "shared-memory ring path contains NUL byte".into(),
        ));
    }
    let comps: Vec<Component<'_>> = path.components().collect();
    if comps.is_empty() || !matches!(comps.last(), Some(Component::Normal(_))) {
        return Err(DbError::InvalidArgument(format!(
            "shared-memory ring path must name a file: {}",
            path.display()
        )));
    }
    for &comp in &comps {
        if matches!(comp, Component::ParentDir) {
            return Err(DbError::PermissionDenied(format!(
                "path traversal ('..') rejected for ring path: {}",
                path.display()
            )));
        }
    }
    // Walk ALL ancestor components rejecting any symlink (allowing macOS system `/tmp` / `/var`).
    let mut ancestor = PathBuf::new();
    for &comp in &comps[..comps.len() - 1] {
        ancestor.push(comp.as_os_str());
        if matches!(comp, Component::Normal(_))
            && ancestor != Path::new("/tmp")
            && ancestor != Path::new("/var")
            && let Ok(meta) = fs::symlink_metadata(&ancestor)
        {
            if meta.file_type().is_symlink() {
                return Err(DbError::PermissionDenied(format!(
                    "symlink ancestor directory rejected for ring path: {}",
                    ancestor.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(DbError::PermissionDenied(format!(
                    "non-directory ancestor rejected for ring path: {}",
                    ancestor.display()
                )));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(DbError::PermissionDenied(format!(
                "symlink rejected for ring path: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(DbError::PermissionDenied(format!(
                "non-regular file rejected for ring path: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Configuration for creating a `ShmTensorRing`.
#[derive(Debug, Clone)]
pub struct ShmRingConfig {
    /// Number of ring slots (`>= 2`, `<= 65_536`).
    pub slot_count: usize,
    /// Maximum payload bytes per slot (excluding 128-byte `SlotHeader`; rounded up to 64 B).
    pub slot_payload_bytes: usize,
    /// Enable hardware-accelerated CRC32C checksum verification on every slot (default `true`).
    pub enable_crc32c: bool,
}

impl ShmRingConfig {
    pub fn new(slot_count: usize, slot_payload_bytes: usize) -> Self {
        Self {
            slot_count,
            slot_payload_bytes,
            enable_crc32c: true,
        }
    }

    pub fn slot_stride_bytes(&self) -> Result<usize> {
        let payload = self.slot_payload_bytes.max(TENSOR_ALIGNMENT);
        let raw = SHM_SLOT_HEADER_SIZE
            .checked_add(payload)
            .ok_or_else(|| DbError::InvalidArgument("slot stride overflow".into()))?;
        align_up(raw, TENSOR_ALIGNMENT)
            .ok_or_else(|| DbError::InvalidArgument("slot stride align overflow".into()))
    }
}

/// Live telemetry snapshot of a `ShmTensorRing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingStats {
    pub slot_count: u64,
    pub slot_stride_bytes: u64,
    pub write_seq: u64,
    pub read_seq: u64,
    pub pending_slots: u64,
    pub producer_closed: bool,
    pub total_bytes_written: u64,
    pub total_batches_pushed: u64,
    pub total_batches_popped: u64,
}

/// Consumer-side out-of-order slot retirement tracker so PyTorch/JAX may drop tensors in any order
/// without allowing the producer to overwrite an unreleased older slot.
struct RetireTracker {
    next_retire: u64,
    retired: BTreeSet<u64>,
}

/// Owned POSIX `MAP_SHARED` memory-mapped region backing a `ShmTensorRing`.
pub struct ShmRingRegion {
    path: PathBuf,
    _file: File,
    ptr: *mut u8,
    len: usize,
    slot_count: u64,
    slot_stride_bytes: usize,
    crc_enabled: bool,
    #[cfg(not(unix))]
    _fallback_buf: AlignedTensorBuffer,
    retire: Mutex<RetireTracker>,
}

// SAFETY: `ShmRingRegion` points to a valid `MAP_SHARED` mapping whose lifetime is tied to `self`.
// Concurrent cross-thread / cross-process coordination is synchronized via atomic `write_seq` and
// `read_seq` in `ShmRingHeader` plus `self.retire` mutex for out-of-order consumer retirement.
unsafe impl Send for ShmRingRegion {}
unsafe impl Sync for ShmRingRegion {}

impl ShmRingRegion {
    /// Create and initialize a brand-new shared-memory tensor ring file with `0600` permissions.
    pub fn create(path: impl AsRef<Path>, config: &ShmRingConfig) -> Result<Arc<Self>> {
        let path = path.as_ref();
        validate_ring_path(path)?;

        if config.slot_count < 2 || (config.slot_count as u64) > MAX_SHM_RING_SLOTS {
            return Err(DbError::InvalidArgument(format!(
                "slot_count {} must be in 2..={MAX_SHM_RING_SLOTS}",
                config.slot_count
            )));
        }
        let slot_stride_bytes = config.slot_stride_bytes()?;
        let slots_total = config
            .slot_count
            .checked_mul(slot_stride_bytes)
            .ok_or_else(|| DbError::InvalidArgument("ring total byte size overflow".into()))?;
        let total_bytes = SHM_RING_HEADER_SIZE
            .checked_add(slots_total)
            .ok_or_else(|| DbError::InvalidArgument("ring file size overflow".into()))?;
        if total_bytes > isize::MAX as usize || (total_bytes as u64) > MAX_TENSOR_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "ring file size {total_bytes} exceeds safe 4 GiB limit"
            )));
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        #[cfg(unix)]
        let (file, ptr) = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            use std::os::unix::io::AsRawFd;

            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ring.shm");
            let seq = SHM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = parent.join(format!(
                ".{fname}.{}.{}.tmp",
                std::process::id(),
                seq
            ));

            let mut opts = OpenOptions::new();
            opts.read(true)
                .write(true)
                .create_new(true)
                .mode(0o600);
            let flags = shm_sys::O_NOFOLLOW | shm_sys::O_NONBLOCK;
            if flags != 0 {
                opts.custom_flags(flags);
            }
            let f = opts.open(&tmp_path)?;

            let init_res: Result<*mut u8> = (|| {
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
                let meta = f.metadata()?;
                if !meta.file_type().is_file() {
                    return Err(DbError::PermissionDenied(
                        "ring temp path resolved to non-regular file".into(),
                    ));
                }
                if (meta.permissions().mode() & 0o077) != 0 {
                    return Err(DbError::PermissionDenied(format!(
                        "ring file permissions {:o} are not owner-only 0600",
                        meta.permissions().mode() & 0o777
                    )));
                }
                // SAFETY: Valid file descriptor and positive `total_bytes <= isize::MAX`.
                let rc = unsafe { shm_sys::ftruncate(f.as_raw_fd(), total_bytes as i64) };
                if rc != 0 {
                    return Err(DbError::Io(io::Error::last_os_error()));
                }
                // SAFETY: File size was just extended to `total_bytes`; `MAP_SHARED` read-write map.
                let p = unsafe {
                    shm_sys::mmap(
                        ptr::null_mut(),
                        total_bytes,
                        shm_sys::PROT_READ | shm_sys::PROT_WRITE,
                        shm_sys::MAP_SHARED,
                        f.as_raw_fd(),
                        0,
                    )
                };
                if p == shm_sys::MAP_FAILED || p.is_null() {
                    return Err(DbError::Io(io::Error::last_os_error()));
                }
                let base = p as *mut u8;
                // Zero header page cleanly before initializing header fields.
                // SAFETY: `[base, base + SHM_RING_HEADER_SIZE)` is valid writable mapped memory.
                unsafe {
                    ptr::write_bytes(base, 0, SHM_RING_HEADER_SIZE);
                    let hdr = &mut *(base as *mut ShmRingHeader);
                    hdr.magic = SHM_RING_MAGIC;
                    hdr.version = SHM_RING_VERSION;
                    hdr.header_size = SHM_RING_HEADER_SIZE as u32;
                    hdr.slot_count = config.slot_count as u64;
                    hdr.slot_stride_bytes = slot_stride_bytes as u64;
                    hdr.slot_header_size = SHM_SLOT_HEADER_SIZE as u64;
                    hdr.ring_flags = if config.enable_crc32c {
                        SHM_RING_FLAG_CRC32C
                    } else {
                        0
                    };
                    hdr.write_seq.store(0, Ordering::Release);
                    hdr.read_seq.store(0, Ordering::Release);
                    hdr.producer_closed.store(0, Ordering::Release);
                    hdr.total_bytes_written.store(0, Ordering::Release);
                    hdr.total_batches_pushed.store(0, Ordering::Release);
                    hdr.total_batches_popped.store(0, Ordering::Release);
                }
                // Atomically publish new ring inode so live consumers mapped on any prior inode
                // continue reading cleanly without ever encountering SIGBUS!
                if let Err(e) = fs::rename(&tmp_path, path) {
                    // SAFETY: Unmap before removing temp file on rename failure.
                    unsafe {
                        let _ = shm_sys::munmap(p, total_bytes);
                    }
                    return Err(DbError::Io(e));
                }
                Ok(base)
            })();

            match init_res {
                Ok(base) => (f, base),
                Err(e) => {
                    drop(f);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
            }
        };

        #[cfg(not(unix))]
        let (file, ptr, _fallback_buf) = {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?;
            let mut buf = AlignedTensorBuffer::new_zeroed(total_bytes)?;
            let base = buf.as_mut_ptr();
            // SAFETY: `AlignedTensorBuffer` is 64-byte aligned (`>= align_of::<ShmRingHeader>()`)
            // and `total_bytes >= SHM_RING_HEADER_SIZE`.
            unsafe {
                let hdr = &mut *(base as *mut ShmRingHeader);
                hdr.magic = SHM_RING_MAGIC;
                hdr.version = SHM_RING_VERSION;
                hdr.header_size = SHM_RING_HEADER_SIZE as u32;
                hdr.slot_count = config.slot_count as u64;
                hdr.slot_stride_bytes = slot_stride_bytes as u64;
                hdr.slot_header_size = SHM_SLOT_HEADER_SIZE as u64;
                hdr.ring_flags = if config.enable_crc32c {
                    SHM_RING_FLAG_CRC32C
                } else {
                    0
                };
            }
            (file, base, buf)
        };

        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            _file: file,
            ptr,
            len: total_bytes,
            slot_count: config.slot_count as u64,
            slot_stride_bytes,
            crc_enabled: config.enable_crc32c,
            #[cfg(not(unix))]
            _fallback_buf,
            retire: Mutex::new(RetireTracker {
                next_retire: 0,
                retired: BTreeSet::new(),
            }),
        }))
    }

    /// Open an existing shared-memory tensor ring file (validating magic, version, geometry, and permissions).
    pub fn open(path: impl AsRef<Path>) -> Result<Arc<Self>> {
        let path = path.as_ref();
        validate_ring_path(path)?;

        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut opts = OpenOptions::new();
            opts.read(true).write(true);
            let flags = shm_sys::O_NOFOLLOW | shm_sys::O_NONBLOCK;
            if flags != 0 {
                opts.custom_flags(flags);
            }
            let f = opts.open(path)?;
            let meta = f.metadata()?;
            if !meta.file_type().is_file() {
                return Err(DbError::PermissionDenied(
                    "ring path is not a regular file".into(),
                ));
            }
            if (meta.permissions().mode() & 0o077) != 0 {
                return Err(DbError::PermissionDenied(format!(
                    "ring file permissions {:o} violate owner-only 0600 policy",
                    meta.permissions().mode() & 0o777
                )));
            }
            f
        };

        #[cfg(not(unix))]
        let file = OpenOptions::new().read(true).write(true).open(path)?;

        let actual_len = file.metadata()?.len();
        if actual_len < SHM_RING_HEADER_SIZE as u64 {
            return Err(DbError::Corruption(format!(
                "corrupt shm ring: file size {actual_len} < header size {SHM_RING_HEADER_SIZE}"
            )));
        }
        if actual_len > isize::MAX as u64 || actual_len > MAX_TENSOR_BYTES {
            return Err(DbError::Corruption(format!(
                "corrupt shm ring: file size {actual_len} exceeds safe limit"
            )));
        }
        let map_len = actual_len as usize;

        #[cfg(unix)]
        let ptr = {
            use std::os::unix::io::AsRawFd;
            // SAFETY: Valid regular file of size `map_len >= 4096`.
            let p = unsafe {
                shm_sys::mmap(
                    ptr::null_mut(),
                    map_len,
                    shm_sys::PROT_READ | shm_sys::PROT_WRITE,
                    shm_sys::MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            if p == shm_sys::MAP_FAILED || p.is_null() {
                return Err(DbError::Io(io::Error::last_os_error()));
            }
            p as *mut u8
        };

        #[cfg(not(unix))]
        let (ptr, _fallback_buf) = {
            let mut data = Vec::new();
            let mut f_ref = &file;
            std::io::Read::read_to_end(&mut f_ref, &mut data)?;
            if data.len() < SHM_RING_HEADER_SIZE {
                return Err(DbError::Corruption(format!(
                    "corrupt shm ring: read {} bytes < header size {SHM_RING_HEADER_SIZE}",
                    data.len()
                )));
            }
            let mut buf = AlignedTensorBuffer::from_bytes(&data)?;
            let p = buf.as_mut_ptr();
            (p, buf)
        };

        // Validate header fields carefully BEFORE exposing the mapping.
        let validation: Result<(u64, usize, bool, u64)> = (|| {
            // SAFETY: `map_len >= SHM_RING_HEADER_SIZE` and `mmap` returns page-aligned memory.
            let hdr = unsafe { &*(ptr as *const ShmRingHeader) };
            if hdr.magic != SHM_RING_MAGIC {
                return Err(DbError::Corruption(format!(
                    "corrupt shm ring magic: expected {:?}, got {:?}",
                    SHM_RING_MAGIC, hdr.magic
                )));
            }
            if hdr.version != SHM_RING_VERSION {
                return Err(DbError::Corruption(format!(
                    "unsupported shm ring version {} (expected {SHM_RING_VERSION})",
                    hdr.version
                )));
            }
            if hdr.header_size as usize != SHM_RING_HEADER_SIZE {
                return Err(DbError::Corruption(format!(
                    "invalid shm ring header_size {}",
                    hdr.header_size
                )));
            }
            if hdr.slot_header_size as usize != SHM_SLOT_HEADER_SIZE {
                return Err(DbError::Corruption(format!(
                    "invalid shm ring slot_header_size {}",
                    hdr.slot_header_size
                )));
            }
            if hdr.slot_count < 2 || hdr.slot_count > MAX_SHM_RING_SLOTS {
                return Err(DbError::Corruption(format!(
                    "invalid shm ring slot_count {}",
                    hdr.slot_count
                )));
            }
            let min_stride = (SHM_SLOT_HEADER_SIZE + TENSOR_ALIGNMENT) as u64;
            if hdr.slot_stride_bytes < min_stride
                || !hdr.slot_stride_bytes.is_multiple_of(TENSOR_ALIGNMENT as u64)
            {
                return Err(DbError::Corruption(format!(
                    "invalid shm ring slot_stride_bytes {}",
                    hdr.slot_stride_bytes
                )));
            }
            let required_slots_bytes = hdr
                .slot_count
                .checked_mul(hdr.slot_stride_bytes)
                .ok_or_else(|| DbError::Corruption("shm ring geometry overflow".into()))?;
            let expected_total = (SHM_RING_HEADER_SIZE as u64)
                .checked_add(required_slots_bytes)
                .ok_or_else(|| DbError::Corruption("shm ring total size overflow".into()))?;
            if expected_total > actual_len {
                return Err(DbError::Corruption(format!(
                    "truncated shm ring: header requires {expected_total} bytes, file has {actual_len}"
                )));
            }
            let crc_enabled = (hdr.ring_flags & SHM_RING_FLAG_CRC32C) != 0;
            let initial_read = hdr.read_seq.load(Ordering::Acquire);
            if initial_read == u64::MAX {
                return Err(DbError::Corruption(
                    "corrupt shm ring: read_seq is at u64::MAX".into(),
                ));
            }
            Ok((
                hdr.slot_count,
                hdr.slot_stride_bytes as usize,
                crc_enabled,
                initial_read,
            ))
        })();

        let (slot_count, slot_stride_bytes, crc_enabled, initial_read) = match validation {
            Ok(v) => v,
            Err(e) => {
                #[cfg(unix)]
                // SAFETY: Unmap before returning validation error to avoid leaking mapping.
                unsafe {
                    let _ = shm_sys::munmap(ptr as *mut c_void, map_len);
                }
                return Err(e);
            }
        };

        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            _file: file,
            ptr,
            len: map_len,
            slot_count,
            slot_stride_bytes,
            crc_enabled,
            #[cfg(not(unix))]
            _fallback_buf,
            retire: Mutex::new(RetireTracker {
                next_retire: initial_read,
                retired: BTreeSet::new(),
            }),
        }))
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[inline]
    pub fn base_addr(&self) -> usize {
        self.ptr as usize
    }

    #[inline]
    pub fn mapping_len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn slot_count(&self) -> u64 {
        self.slot_count
    }

    #[inline]
    pub fn slot_stride_bytes(&self) -> usize {
        self.slot_stride_bytes
    }

    #[inline]
    pub fn max_payload_bytes(&self) -> usize {
        self.slot_stride_bytes - SHM_SLOT_HEADER_SIZE
    }

    #[inline]
    pub fn crc_enabled(&self) -> bool {
        self.crc_enabled
    }

    #[inline]
    fn header(&self) -> &ShmRingHeader {
        // SAFETY: `self.ptr` is page-aligned and `self.len >= SHM_RING_HEADER_SIZE`.
        unsafe { &*(self.ptr as *const ShmRingHeader) }
    }

    #[inline]
    fn slot_ptr(&self, seq: u64) -> *mut u8 {
        let idx = (seq % self.slot_count) as usize;
        let offset = SHM_RING_HEADER_SIZE + idx * self.slot_stride_bytes;
        debug_assert!(offset + self.slot_stride_bytes <= self.len);
        // SAFETY: Validated ring geometry guarantees `[offset..offset+slot_stride_bytes) <= self.len`.
        unsafe { self.ptr.add(offset) }
    }

    /// Snapshot current lock-free ring statistics.
    pub fn stats(&self) -> ShmRingStats {
        let hdr = self.header();
        let write_seq = hdr.write_seq.load(Ordering::Acquire);
        let read_seq = hdr.read_seq.load(Ordering::Acquire);
        ShmRingStats {
            slot_count: self.slot_count,
            slot_stride_bytes: self.slot_stride_bytes as u64,
            write_seq,
            read_seq,
            pending_slots: write_seq.saturating_sub(read_seq),
            producer_closed: hdr.producer_closed.load(Ordering::Acquire) != 0,
            total_bytes_written: hdr.total_bytes_written.load(Ordering::Relaxed),
            total_batches_pushed: hdr.total_batches_pushed.load(Ordering::Relaxed),
            total_batches_popped: hdr.total_batches_popped.load(Ordering::Relaxed),
        }
    }

    /// Retire a consumer slot sequence number (handles out-of-order tensor drops safely).
    fn retire_slot(&self, seq: u64) {
        let mut guard = self
            .retire
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if seq == guard.next_retire {
            let Some(mut next) = guard.next_retire.checked_add(1) else {
                return;
            };
            while guard.retired.remove(&next) {
                let Some(adv) = next.checked_add(1) else {
                    guard.next_retire = next;
                    self.header().read_seq.store(next, Ordering::Release);
                    return;
                };
                next = adv;
            }
            guard.next_retire = next;
            self.header().read_seq.store(next, Ordering::Release);
        } else if seq > guard.next_retire {
            guard.retired.insert(seq);
        }
    }
}

impl Drop for ShmRingRegion {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `self.ptr` and `self.len` came directly from `shm_sys::mmap`.
            unsafe {
                let _ = shm_sys::munmap(self.ptr as *mut c_void, self.len);
            }
        }
    }
}

/// Reference-counted lease keeping a `ShmTensorRing` slot pinned until all exported `DLManagedTensor`s
/// pointing into that slot have invoked their `deleter`.
///
/// Guarded by `armed`: only armed once ALL slot/bundle/layout validations succeed and `claimed_seq`
/// advances, preventing premature slot retirement on parse errors.
struct ShmSlotLease {
    region: Arc<ShmRingRegion>,
    seq: u64,
    armed: AtomicBool,
}

impl ShmSlotLease {
    fn new_unarmed(region: Arc<ShmRingRegion>, seq: u64) -> Self {
        Self {
            region,
            seq,
            armed: AtomicBool::new(false),
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::Release);
    }
}

impl Drop for ShmSlotLease {
    fn drop(&mut self) {
        if self.armed.load(Ordering::Acquire) {
            self.region.retire_slot(self.seq);
        }
    }
}

/// Descriptor for pushing a named tensor directly into a multi-tensor bundle slot.
pub struct NamedTensorRef<'a> {
    pub name: &'a str,
    pub dtype: DLDataType,
    pub shape: &'a [i64],
    pub bytes: &'a [u8],
}

/// Single-producer handle for zero-copy streaming directly into a `ShmTensorRing`.
pub struct ShmTensorProducer {
    region: Arc<ShmRingRegion>,
    next_write_seq: u64,
    closed: bool,
}

impl ShmTensorProducer {
    /// Create a new `ShmTensorRing` at `path` and return its producer handle.
    pub fn create(path: impl AsRef<Path>, config: ShmRingConfig) -> Result<Self> {
        let region = ShmRingRegion::create(path, &config)?;
        Ok(Self {
            region,
            next_write_seq: 0,
            closed: false,
        })
    }

    pub fn region(&self) -> &Arc<ShmRingRegion> {
        &self.region
    }

    pub fn stats(&self) -> ShmRingStats {
        self.region.stats()
    }

    /// Mark the ring as closed so consumers observe graceful EOF after draining remaining slots.
    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.region
                .header()
                .producer_closed
                .store(1, Ordering::Release);
        }
    }

    /// Wait until at least one ring slot is free for `self.next_write_seq`.
    fn wait_for_slot(&self, timeout: Duration) -> Result<()> {
        if self.closed {
            return Err(DbError::InvalidArgument(
                "cannot push to a closed ShmTensorProducer".into(),
            ));
        }
        let hdr = self.region.header();
        let slot_count = self.region.slot_count;
        let start = Instant::now();
        let mut spins: u32 = 0;
        loop {
            let read_seq = hdr.read_seq.load(Ordering::Acquire);
            if self.next_write_seq.wrapping_sub(read_seq) < slot_count {
                return Ok(());
            }
            if start.elapsed() >= timeout {
                return Err(DbError::Timeout(format!(
                    "ShmTensorRing full after {:?} (write_seq={}, read_seq={}, slots={slot_count})",
                    timeout, self.next_write_seq, read_seq
                )));
            }
            if spins < 64 {
                std::hint::spin_loop();
                spins += 1;
            } else if spins < 128 {
                thread::yield_now();
                spins += 1;
            } else {
                thread::sleep(Duration::from_micros(50));
            }
        }
    }

    /// Write raw tensor bytes directly into the next `mmap` slot with ZERO intermediate heap copy.
    #[allow(clippy::too_many_arguments)]
    pub fn push_tensor_bytes(
        &mut self,
        dtype: DLDataType,
        shape: &[i64],
        data: &[u8],
        epoch: u32,
        rank: u32,
        world_size: u32,
        timeout: Duration,
    ) -> Result<u64> {
        let layout = validate_tensor_layout(dtype, shape, None, 0, data.len())?;
        let byte_len = layout.byte_len as usize;
        if byte_len > self.region.max_payload_bytes() {
            return Err(DbError::PayloadTooLarge(format!(
                "tensor payload {byte_len} bytes exceeds slot capacity {}",
                self.region.max_payload_bytes()
            )));
        }

        let mut hdr_shape = [0u32; MAX_TENSOR_NDIM];
        let mut hdr_strides = [0u32; MAX_TENSOR_NDIM];
        for (i, (&d, &s)) in layout.shape.iter().zip(layout.strides.iter()).enumerate() {
            hdr_shape[i] = u32::try_from(d)
                .map_err(|_| DbError::InvalidArgument(format!("shape dim {d} exceeds u32::MAX")))?;
            hdr_strides[i] = u32::try_from(s)
                .map_err(|_| DbError::InvalidArgument(format!("stride {s} exceeds u32::MAX")))?;
        }

        self.wait_for_slot(timeout)?;

        let seq = self.next_write_seq;
        let next_write_seq = seq
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("shm ring write_seq overflow".into()))?;
        let slot_base = self.region.slot_ptr(seq);
        let payload_offset = SHM_SLOT_HEADER_SIZE;

        let mut slot_hdr = SlotHeader {
            dtype,
            ndim: layout.shape.len() as u32,
            slot_kind: SLOT_KIND_SINGLE_TENSOR,
            crc32c: 0,
            byte_len: byte_len as u64,
            batch_seq: seq,
            epoch,
            rank,
            world_size: world_size.max(1),
            payload_offset: payload_offset as u32,
            tensor_count: 1,
            reserved0: 0,
            flags: if self.region.crc_enabled {
                SHM_RING_FLAG_CRC32C
            } else {
                0
            },
            shape: hdr_shape,
            strides: hdr_strides,
        };

        // SAFETY: `self.wait_for_slot` guarantees exclusive producer ownership of this slot until
        // `write_seq` is published with `Release`; `payload_offset + byte_len <= slot_stride_bytes`.
        unsafe {
            let dst = slot_base.add(payload_offset);
            if byte_len > 0 {
                ptr::copy_nonoverlapping(data.as_ptr(), dst, byte_len);
            }
            if self.region.crc_enabled {
                let written = std::slice::from_raw_parts(dst, byte_len);
                slot_hdr.crc32c = compute_slot_crc32c(&slot_hdr, written);
            }
            ptr::write(slot_base as *mut SlotHeader, slot_hdr);
        }

        self.next_write_seq = next_write_seq;
        let ring_hdr = self.region.header();
        ring_hdr
            .total_bytes_written
            .fetch_add(byte_len as u64, Ordering::Relaxed);
        ring_hdr.total_batches_pushed.fetch_add(1, Ordering::Relaxed);
        ring_hdr
            .write_seq
            .store(self.next_write_seq, Ordering::Release);
        Ok(seq)
    }

    /// Push a contiguous 2D `f32` tensor `[rows, cols]` directly into the `mmap` ring.
    pub fn push_f32_2d(
        &mut self,
        rows: usize,
        cols: usize,
        data: &[f32],
        epoch: u32,
        rank: u32,
        timeout: Duration,
    ) -> Result<u64> {
        let expected = rows
            .checked_mul(cols)
            .ok_or_else(|| DbError::InvalidArgument("2D f32 shape overflow".into()))?;
        if data.len() != expected {
            return Err(DbError::InvalidArgument(format!(
                "push_f32_2d expected {expected} elements for [{rows}, {cols}], got {}",
                data.len()
            )));
        }
        // SAFETY: `f32` slice reinterpreted as native little-endian bytes.
        let raw = unsafe {
            std::slice::from_raw_parts(data.as_ptr() as *const u8, std::mem::size_of_val(data))
        };
        self.push_tensor_bytes(
            DLDataType::f32(),
            &[rows as i64, cols as i64],
            raw,
            epoch,
            rank,
            1,
            timeout,
        )
    }

    /// Push a contiguous 2D `i64` tensor `[rows, cols]` directly into the `mmap` ring.
    pub fn push_i64_2d(
        &mut self,
        rows: usize,
        cols: usize,
        data: &[i64],
        epoch: u32,
        rank: u32,
        timeout: Duration,
    ) -> Result<u64> {
        let expected = rows
            .checked_mul(cols)
            .ok_or_else(|| DbError::InvalidArgument("2D i64 shape overflow".into()))?;
        if data.len() != expected {
            return Err(DbError::InvalidArgument(format!(
                "push_i64_2d expected {expected} elements for [{rows}, {cols}], got {}",
                data.len()
            )));
        }
        // SAFETY: `i64` slice reinterpreted as bytes.
        let raw = unsafe {
            std::slice::from_raw_parts(data.as_ptr() as *const u8, std::mem::size_of_val(data))
        };
        self.push_tensor_bytes(
            DLDataType::i64(),
            &[rows as i64, cols as i64],
            raw,
            epoch,
            rank,
            1,
            timeout,
        )
    }

    /// Push a contiguous N-D `u8` tensor directly into the `mmap` ring.
    pub fn push_u8_nd(
        &mut self,
        shape: &[usize],
        data: &[u8],
        epoch: u32,
        rank: u32,
        timeout: Duration,
    ) -> Result<u64> {
        let shape_i64: Vec<i64> = shape
            .iter()
            .map(|&d| {
                i64::try_from(d)
                    .map_err(|_| DbError::InvalidArgument(format!("dim {d} exceeds i64::MAX")))
            })
            .collect::<Result<Vec<_>>>()?;
        self.push_tensor_bytes(DLDataType::u8(), &shape_i64, data, epoch, rank, 1, timeout)
    }

    /// Write multiple named 64-byte aligned tensors atomically into ONE `mmap` ring slot.
    pub fn push_named_tensors(
        &mut self,
        slot_kind: u32,
        tensors: &[NamedTensorRef<'_>],
        epoch: u32,
        rank: u32,
        world_size: u32,
        timeout: Duration,
    ) -> Result<u64> {
        if tensors.is_empty() || tensors.len() > MAX_BUNDLE_TENSORS {
            return Err(DbError::InvalidArgument(format!(
                "bundle tensor count {} must be in 1..={MAX_BUNDLE_TENSORS}",
                tensors.len()
            )));
        }

        let desc_table_bytes = tensors.len() * SHM_BUNDLE_DESC_SIZE;
        let mut cursor_from_slot = SHM_SLOT_HEADER_SIZE + desc_table_bytes;
        let mut descs: Vec<BundleTensorDesc> = Vec::with_capacity(tensors.len());
        let mut first_layout: Option<ValidatedTensorLayout> = None;

        for t in tensors {
            let layout = validate_tensor_layout(t.dtype, t.shape, None, 0, t.bytes.len())?;
            cursor_from_slot = align_up(cursor_from_slot, TENSOR_ALIGNMENT)
                .ok_or_else(|| DbError::InvalidArgument("bundle alignment overflow".into()))?;
            let data_offset = cursor_from_slot;
            let byte_len = layout.byte_len as usize;
            cursor_from_slot = cursor_from_slot
                .checked_add(byte_len)
                .ok_or_else(|| DbError::InvalidArgument("bundle size overflow".into()))?;

            let name_buf = truncate_utf8_name_32(t.name);

            let mut shape_arr = [0u32; MAX_TENSOR_NDIM];
            let mut strides_arr = [0u32; MAX_TENSOR_NDIM];
            for (i, (&d, &s)) in layout.shape.iter().zip(layout.strides.iter()).enumerate() {
                shape_arr[i] = u32::try_from(d)
                    .map_err(|_| DbError::InvalidArgument(format!("dim {d} exceeds u32::MAX")))?;
                strides_arr[i] = u32::try_from(s)
                    .map_err(|_| DbError::InvalidArgument(format!("stride {s} exceeds u32::MAX")))?;
            }

            descs.push(BundleTensorDesc {
                name: name_buf,
                dtype: t.dtype,
                ndim: layout.shape.len() as u32,
                data_offset: data_offset as u64,
                byte_len: byte_len as u64,
                reserved: 0,
                shape: shape_arr,
                strides: strides_arr,
            });
            if first_layout.is_none() {
                first_layout = Some(layout);
            }
        }

        let total_bundle_payload = cursor_from_slot - SHM_SLOT_HEADER_SIZE;
        if total_bundle_payload > self.region.max_payload_bytes() {
            return Err(DbError::PayloadTooLarge(format!(
                "multi-tensor bundle {total_bundle_payload} bytes exceeds slot payload capacity {}",
                self.region.max_payload_bytes()
            )));
        }

        self.wait_for_slot(timeout)?;

        let seq = self.next_write_seq;
        let next_write_seq = seq
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("shm ring write_seq overflow".into()))?;
        let slot_base = self.region.slot_ptr(seq);

        let primary = first_layout.as_ref().expect("non-empty tensors checked");
        let mut hdr_shape = [0u32; MAX_TENSOR_NDIM];
        let mut hdr_strides = [0u32; MAX_TENSOR_NDIM];
        for (i, (&d, &s)) in primary.shape.iter().zip(primary.strides.iter()).enumerate() {
            hdr_shape[i] = d as u32;
            hdr_strides[i] = s as u32;
        }

        let mut slot_hdr = SlotHeader {
            dtype: primary.dtype,
            ndim: primary.shape.len() as u32,
            slot_kind,
            crc32c: 0,
            byte_len: total_bundle_payload as u64,
            batch_seq: seq,
            epoch,
            rank,
            world_size: world_size.max(1),
            payload_offset: SHM_SLOT_HEADER_SIZE as u32,
            tensor_count: tensors.len() as u32,
            reserved0: 0,
            flags: if self.region.crc_enabled {
                SHM_RING_FLAG_CRC32C
            } else {
                0
            },
            shape: hdr_shape,
            strides: hdr_strides,
        };

        // SAFETY: Producer holds exclusive ownership of `slot_base` until `write_seq` Release store.
        unsafe {
            // Write descriptor table at `slot_base + 128`.
            for (idx, desc) in descs.iter().enumerate() {
                let desc_ptr = slot_base.add(SHM_SLOT_HEADER_SIZE + idx * SHM_BUNDLE_DESC_SIZE)
                    as *mut BundleTensorDesc;
                ptr::write(desc_ptr, *desc);
            }
            // Write each tensor's raw bytes directly at its 64-byte aligned offset (zero-fill alignment gap).
            let mut prev_end = SHM_SLOT_HEADER_SIZE + desc_table_bytes;
            for (desc, t) in descs.iter().zip(tensors.iter()) {
                let off = desc.data_offset as usize;
                if off > prev_end {
                    ptr::write_bytes(slot_base.add(prev_end), 0, off - prev_end);
                }
                let blen = desc.byte_len as usize;
                if blen > 0 {
                    ptr::copy_nonoverlapping(t.bytes.as_ptr(), slot_base.add(off), blen);
                }
                prev_end = off + blen;
            }
            if self.region.crc_enabled {
                let payload_slice = std::slice::from_raw_parts(
                    slot_base.add(SHM_SLOT_HEADER_SIZE),
                    total_bundle_payload,
                );
                slot_hdr.crc32c = compute_slot_crc32c(&slot_hdr, payload_slice);
            }
            ptr::write(slot_base as *mut SlotHeader, slot_hdr);
        }

        self.next_write_seq = next_write_seq;
        let ring_hdr = self.region.header();
        ring_hdr
            .total_bytes_written
            .fetch_add(total_bundle_payload as u64, Ordering::Relaxed);
        ring_hdr.total_batches_pushed.fetch_add(1, Ordering::Relaxed);
        ring_hdr
            .write_seq
            .store(self.next_write_seq, Ordering::Release);
        Ok(seq)
    }

    /// Push a packed RLVR rollout batch (`token_ids`, `attention_mask`, `rewards`, `advantages`, `prompt_group_ids`)
    /// directly into the `mmap` ring in ONE atomic slot.
    pub fn push_rlvr_batch(&mut self, batch: &PackedRlvrBatch, timeout: Duration) -> Result<u64> {
        let token_shape = [batch.batch_size as i64, batch.seq_len as i64];
        let mask_shape = [batch.batch_size as i64, batch.seq_len as i64];
        let group_shape = [batch.batch_size as i64];
        let tensors = [
            NamedTensorRef {
                name: "token_ids",
                dtype: DLDataType::i64(),
                shape: &token_shape,
                bytes: batch.token_ids.as_slice(),
            },
            NamedTensorRef {
                name: "attention_mask",
                dtype: DLDataType::u8(),
                shape: &mask_shape,
                bytes: batch.attention_mask.as_slice(),
            },
            NamedTensorRef {
                name: "rewards",
                dtype: DLDataType::f32(),
                shape: &batch.rewards_shape,
                bytes: batch.rewards.as_slice(),
            },
            NamedTensorRef {
                name: "advantages",
                dtype: DLDataType::f32(),
                shape: &batch.advantages_shape,
                bytes: batch.advantages.as_slice(),
            },
            NamedTensorRef {
                name: "prompt_group_ids",
                dtype: DLDataType::u64(),
                shape: &group_shape,
                bytes: batch.prompt_group_ids.as_slice(),
            },
        ];
        self.push_named_tensors(
            SLOT_KIND_RLVR_BATCH,
            &tensors,
            batch.epoch,
            batch.rank,
            batch.world_size,
            timeout,
        )
    }

    /// Push a `GrpoMicroBatch` (including `rollout_ids` and `policy_versions`) atomically into one
    /// zero-copy `ShmTensorRing` (`TDBSHM01`) slot.
    pub fn push_grpo_batch(&mut self, batch: &GrpoMicroBatch, timeout: Duration) -> Result<u64> {
        let token_shape = [batch.packed.batch_size as i64, batch.packed.seq_len as i64];
        let mask_shape = [batch.packed.batch_size as i64, batch.packed.seq_len as i64];
        let row_shape = [batch.packed.batch_size as i64];
        let rollout_id_buf = AlignedTensorBuffer::from_u64_slice(&batch.rollout_ids)?;
        let policy_ver_buf = AlignedTensorBuffer::from_u64_slice(&batch.policy_versions)?;
        let tensors = [
            NamedTensorRef {
                name: "token_ids",
                dtype: DLDataType::i64(),
                shape: &token_shape,
                bytes: batch.packed.token_ids.as_slice(),
            },
            NamedTensorRef {
                name: "attention_mask",
                dtype: DLDataType::u8(),
                shape: &mask_shape,
                bytes: batch.packed.attention_mask.as_slice(),
            },
            NamedTensorRef {
                name: "rewards",
                dtype: DLDataType::f32(),
                shape: &batch.packed.rewards_shape,
                bytes: batch.packed.rewards.as_slice(),
            },
            NamedTensorRef {
                name: "advantages",
                dtype: DLDataType::f32(),
                shape: &batch.packed.advantages_shape,
                bytes: batch.packed.advantages.as_slice(),
            },
            NamedTensorRef {
                name: "prompt_group_ids",
                dtype: DLDataType::u64(),
                shape: &row_shape,
                bytes: batch.packed.prompt_group_ids.as_slice(),
            },
            NamedTensorRef {
                name: "rollout_ids",
                dtype: DLDataType::u64(),
                shape: &row_shape,
                bytes: rollout_id_buf.as_slice(),
            },
            NamedTensorRef {
                name: "policy_versions",
                dtype: DLDataType::u64(),
                shape: &row_shape,
                bytes: policy_ver_buf.as_slice(),
            },
        ];
        let epoch_u32 = u32::try_from(batch.epoch).map_err(|_| {
            DbError::InvalidArgument(format!(
                "GRPO batch epoch {} exceeds SHM v1 u32::MAX limit",
                batch.epoch
            ))
        })?;
        self.push_named_tensors(
            SLOT_KIND_RLVR_BATCH,
            &tensors,
            epoch_u32,
            batch.rank,
            batch.world_size,
            timeout,
        )
    }

    /// Push a packed VLA/AV multimodal robotics batch (`camera_rgb`, `lidar_xyz`, `proprio_state`, `action_chunk`)
    /// directly into the `mmap` ring in ONE atomic slot.
    pub fn push_multimodal_batch(
        &mut self,
        batch: &PackedVlaBatch,
        timeout: Duration,
    ) -> Result<u64> {
        let cam_shape = [
            batch.batch_size as i64,
            batch.camera_shape[0] as i64,
            batch.camera_shape[1] as i64,
            batch.camera_shape[2] as i64,
        ];
        let lidar_shape = [
            batch.batch_size as i64,
            batch.max_lidar_points as i64,
            batch.lidar_point_dim as i64,
        ];
        let proprio_shape = [batch.batch_size as i64, batch.proprio_dim as i64];
        let action_shape = [
            batch.batch_size as i64,
            batch.action_horizon as i64,
            batch.action_dim as i64,
        ];
        let tensors = [
            NamedTensorRef {
                name: "camera_rgb",
                dtype: DLDataType::u8(),
                shape: &cam_shape,
                bytes: batch.camera_rgb.as_slice(),
            },
            NamedTensorRef {
                name: "lidar_xyz",
                dtype: DLDataType::f32(),
                shape: &lidar_shape,
                bytes: batch.lidar_xyz.as_slice(),
            },
            NamedTensorRef {
                name: "proprio_state",
                dtype: DLDataType::f32(),
                shape: &proprio_shape,
                bytes: batch.proprio_state.as_slice(),
            },
            NamedTensorRef {
                name: "action_chunk",
                dtype: DLDataType::f32(),
                shape: &action_shape,
                bytes: batch.action_chunk.as_slice(),
            },
        ];
        self.push_named_tensors(
            SLOT_KIND_VLA_BATCH,
            &tensors,
            batch.epoch,
            batch.rank,
            batch.world_size,
            timeout,
        )
    }
}

impl Drop for ShmTensorProducer {
    fn drop(&mut self) {
        self.close();
    }
}

/// Non-blocking pop outcome from `ShmTensorConsumer`.
pub enum PopResult<T> {
    Ready(T),
    Empty,
    Closed,
}

/// Zero-copy named multi-tensor batch popped from a `ShmTensorRing` slot.
///
/// Every tensor inside `tensors` points directly into the shared-memory `mmap` address and shares
/// a single `Arc<ShmSlotLease>`; the slot is retired back to `read_seq` only when the last
/// `DLManagedTensor` referencing this batch invokes its `deleter`.
pub struct ShmTensorBatch {
    pub batch_seq: u64,
    pub epoch: u32,
    pub rank: u32,
    pub world_size: u32,
    pub slot_kind: u32,
    pub crc32c: u32,
    pub tensors: Vec<(String, ManagedDlTensor)>,
}

impl ShmTensorBatch {
    pub fn len(&self) -> usize {
        self.tensors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tensors.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&ManagedDlTensor> {
        self.tensors
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }

    /// Take ownership of a named `ManagedDlTensor` (e.g., to hand raw `*mut DLManagedTensor` to FFI).
    pub fn take(&mut self, name: &str) -> Option<ManagedDlTensor> {
        let pos = self.tensors.iter().position(|(k, _)| k == name)?;
        Some(self.tensors.swap_remove(pos).1)
    }
}

/// Single-consumer handle popping zero-copy `DLManagedTensor`s directly out of a `ShmTensorRing`.
pub struct ShmTensorConsumer {
    region: Arc<ShmRingRegion>,
    claimed_seq: u64,
    verify_crc: bool,
}

type ParsedSlotOwners = (SlotHeader, Vec<(String, DlTensorOwner)>);

impl ShmTensorConsumer {
    /// Open an existing `ShmTensorRing` at `path` for zero-copy consumption.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let region = ShmRingRegion::open(path)?;
        let initial_seq = region.header().read_seq.load(Ordering::Acquire);
        let verify_crc = region.crc_enabled();
        Ok(Self {
            region,
            claimed_seq: initial_seq,
            verify_crc,
        })
    }

    pub fn open_with_crc(path: impl AsRef<Path>, verify_crc: bool) -> Result<Self> {
        let mut c = Self::open(path)?;
        c.verify_crc = verify_crc;
        Ok(c)
    }

    pub fn base_addr(&self) -> usize {
        self.region.base_addr()
    }

    pub fn mapping_len(&self) -> usize {
        self.region.mapping_len()
    }

    pub fn stats(&self) -> ShmRingStats {
        self.region.stats()
    }

    fn parse_next_slot_owners(&mut self) -> Result<PopResult<ParsedSlotOwners>> {
        let hdr = self.region.header();
        let write_seq = hdr.write_seq.load(Ordering::Acquire);
        if self.claimed_seq >= write_seq {
            if hdr.producer_closed.load(Ordering::Acquire) != 0
                && self.claimed_seq >= hdr.write_seq.load(Ordering::Acquire)
            {
                return Ok(PopResult::Closed);
            }
            return Ok(PopResult::Empty);
        }

        let seq = self.claimed_seq;
        let next_claimed = seq
            .checked_add(1)
            .ok_or_else(|| DbError::Corruption("shm ring claimed_seq overflow at u64::MAX".into()))?;
        let slot_base = self.region.slot_ptr(seq);
        // SAFETY: `seq < write_seq` (loaded with Acquire) guarantees producer finished writing slot.
        let slot_hdr = unsafe { ptr::read(slot_base as *const SlotHeader) };

        if slot_hdr.batch_seq != seq {
            return Err(DbError::Corruption(format!(
                "corrupt slot {seq}: batch_seq mismatch (header has {}, expected {seq})",
                slot_hdr.batch_seq
            )));
        }

        let payload_off = slot_hdr.payload_offset as usize;
        let byte_len = usize::try_from(slot_hdr.byte_len)
            .map_err(|_| DbError::Corruption("slot byte_len overflows usize".into()))?;
        if payload_off < SHM_SLOT_HEADER_SIZE
            || !payload_off.is_multiple_of(TENSOR_ALIGNMENT)
            || payload_off
                .checked_add(byte_len)
                .is_none_or(|end| end > self.region.slot_stride_bytes)
        {
            return Err(DbError::Corruption(format!(
                "corrupt slot {seq}: payload_offset={payload_off}, byte_len={byte_len}, stride={}",
                self.region.slot_stride_bytes
            )));
        }

        if self.verify_crc && self.region.crc_enabled() {
            if (slot_hdr.flags & SHM_RING_FLAG_CRC32C) == 0 {
                return Err(DbError::Corruption(format!(
                    "corrupt slot {seq}: SHM_RING_FLAG_CRC32C cleared on CRC-enabled ring"
                )));
            }
            // SAFETY: `[slot_base + payload_off .. + byte_len]` bounds-checked above.
            let payload = unsafe { std::slice::from_raw_parts(slot_base.add(payload_off), byte_len) };
            let actual_crc = compute_slot_crc32c(&slot_hdr, payload);
            if actual_crc != slot_hdr.crc32c {
                return Err(DbError::Corruption(format!(
                    "CRC32C mismatch on slot {seq}: expected 0x{:08x}, computed 0x{:08x}",
                    slot_hdr.crc32c, actual_crc
                )));
            }
        }

        // Unarmed lease: if ANY validation below fails, dropping `lease` will NOT retire `seq`!
        let lease = Arc::new(ShmSlotLease::new_unarmed(Arc::clone(&self.region), seq));

        let mut owners: Vec<(String, DlTensorOwner)> = Vec::new();
        if slot_hdr.slot_kind == SLOT_KIND_SINGLE_TENSOR {
            let ndim = slot_hdr.ndim as usize;
            if ndim > MAX_TENSOR_NDIM {
                return Err(DbError::Corruption(format!("corrupt slot ndim {ndim}")));
            }
            let shape: Vec<i64> = slot_hdr.shape[..ndim].iter().map(|&d| d as i64).collect();
            let strides: Vec<i64> = slot_hdr.strides[..ndim].iter().map(|&s| s as i64).collect();
            // SAFETY: `payload_off + byte_len <= slot_stride_bytes`.
            let data_ptr = unsafe { slot_base.add(payload_off) };
            let owner = DlTensorOwner::from_shm_slot(
                Arc::clone(&lease),
                data_ptr,
                byte_len,
                slot_hdr.dtype,
                &shape,
                Some(&strides),
                0,
            )?;
            owners.push(("tensor".to_string(), owner));
        } else {
            let count = slot_hdr.tensor_count as usize;
            if count == 0 || count > MAX_BUNDLE_TENSORS {
                return Err(DbError::Corruption(format!(
                    "corrupt bundle tensor_count {count} in slot {seq}"
                )));
            }
            let desc_bytes = count * SHM_BUNDLE_DESC_SIZE;
            if desc_bytes > byte_len {
                return Err(DbError::Corruption(format!(
                    "corrupt bundle descriptor table ({desc_bytes} > {byte_len})"
                )));
            }
            owners.reserve(count);
            for i in 0..count {
                // SAFETY: `payload_off + (i+1)*128 <= payload_off + byte_len <= slot_stride_bytes`.
                let desc = unsafe {
                    ptr::read(
                        slot_base.add(payload_off + i * SHM_BUNDLE_DESC_SIZE)
                            as *const BundleTensorDesc,
                    )
                };
                let ndim = desc.ndim as usize;
                if ndim > MAX_TENSOR_NDIM {
                    return Err(DbError::Corruption(format!(
                        "corrupt bundle tensor ndim {ndim}"
                    )));
                }
                let t_off = usize::try_from(desc.data_offset)
                    .map_err(|_| DbError::Corruption("bundle data_offset overflow".into()))?;
                let t_len = usize::try_from(desc.byte_len)
                    .map_err(|_| DbError::Corruption("bundle byte_len overflow".into()))?;
                if t_off < payload_off + desc_bytes
                    || !t_off.is_multiple_of(TENSOR_ALIGNMENT)
                    || t_off
                        .checked_add(t_len)
                        .is_none_or(|end| end > payload_off + byte_len)
                {
                    return Err(DbError::Corruption(format!(
                        "corrupt bundle tensor {i} bounds: off={t_off}, len={t_len}"
                    )));
                }
                let shape: Vec<i64> = desc.shape[..ndim].iter().map(|&d| d as i64).collect();
                let strides: Vec<i64> = desc.strides[..ndim].iter().map(|&s| s as i64).collect();
                let name_end = desc.name.iter().position(|&b| b == 0).unwrap_or(desc.name.len());
                let name = std::str::from_utf8(&desc.name[..name_end])
                    .unwrap_or("tensor")
                    .to_string();
                // SAFETY: `t_off + t_len <= payload_off + byte_len <= slot_stride_bytes`.
                let data_ptr = unsafe { slot_base.add(t_off) };
                let owner = DlTensorOwner::from_shm_slot(
                    Arc::clone(&lease),
                    data_ptr,
                    t_len,
                    desc.dtype,
                    &shape,
                    Some(&strides),
                    0,
                )?;
                owners.push((name, owner));
            }
        }

        // All validations succeeded: atomically arm lease and advance `claimed_seq`.
        lease.arm();
        self.claimed_seq = next_claimed;
        hdr.total_batches_popped.fetch_add(1, Ordering::Relaxed);
        Ok(PopResult::Ready((slot_hdr, owners)))
    }

    /// Non-blocking pop of a single zero-copy `ManagedDlTensor` directly pointing into `mmap`.
    pub fn try_pop_dlpack(&mut self) -> Result<PopResult<ManagedDlTensor>> {
        match self.parse_next_slot_owners()? {
            PopResult::Empty => Ok(PopResult::Empty),
            PopResult::Closed => Ok(PopResult::Closed),
            PopResult::Ready((_, mut owners)) => {
                let (_, first) = owners.remove(0);
                Ok(PopResult::Ready(first.into_managed()))
            }
        }
    }

    /// Non-blocking pop of a single zero-copy `ManagedDlTensorVersioned` (DLPack v1.0).
    pub fn try_pop_dlpack_versioned(&mut self) -> Result<PopResult<ManagedDlTensorVersioned>> {
        match self.parse_next_slot_owners()? {
            PopResult::Empty => Ok(PopResult::Empty),
            PopResult::Closed => Ok(PopResult::Closed),
            PopResult::Ready((_, mut owners)) => {
                let (_, first) = owners.remove(0);
                Ok(PopResult::Ready(first.into_managed_versioned()))
            }
        }
    }

    /// Blocking pop of a single zero-copy `ManagedDlTensor` (returns `Ok(None)` on producer EOF).
    pub fn pop_dlpack(&mut self, timeout: Duration) -> Result<Option<ManagedDlTensor>> {
        let start = Instant::now();
        let mut spins: u32 = 0;
        loop {
            match self.try_pop_dlpack()? {
                PopResult::Ready(t) => return Ok(Some(t)),
                PopResult::Closed => return Ok(None),
                PopResult::Empty => {
                    if start.elapsed() >= timeout {
                        return Err(DbError::Timeout(format!(
                            "timed out after {:?} waiting for ShmTensorRing slot {}",
                            timeout, self.claimed_seq
                        )));
                    }
                    if spins < 64 {
                        std::hint::spin_loop();
                        spins += 1;
                    } else if spins < 128 {
                        thread::yield_now();
                        spins += 1;
                    } else {
                        thread::sleep(Duration::from_micros(50));
                    }
                }
            }
        }
    }

    /// Non-blocking pop of a full zero-copy `ShmTensorBatch` (single tensor or RLVR/VLA bundle).
    pub fn try_pop_batch(&mut self) -> Result<PopResult<ShmTensorBatch>> {
        match self.parse_next_slot_owners()? {
            PopResult::Empty => Ok(PopResult::Empty),
            PopResult::Closed => Ok(PopResult::Closed),
            PopResult::Ready((hdr, owners)) => {
                let tensors = owners
                    .into_iter()
                    .map(|(name, owner)| (name, owner.into_managed()))
                    .collect();
                Ok(PopResult::Ready(ShmTensorBatch {
                    batch_seq: hdr.batch_seq,
                    epoch: hdr.epoch,
                    rank: hdr.rank,
                    world_size: hdr.world_size,
                    slot_kind: hdr.slot_kind,
                    crc32c: hdr.crc32c,
                    tensors,
                }))
            }
        }
    }

    /// Blocking pop of a full zero-copy `ShmTensorBatch` (returns `Ok(None)` on producer EOF).
    pub fn pop_batch(&mut self, timeout: Duration) -> Result<Option<ShmTensorBatch>> {
        let start = Instant::now();
        let mut spins: u32 = 0;
        loop {
            match self.try_pop_batch()? {
                PopResult::Ready(b) => return Ok(Some(b)),
                PopResult::Closed => return Ok(None),
                PopResult::Empty => {
                    if start.elapsed() >= timeout {
                        return Err(DbError::Timeout(format!(
                            "timed out after {:?} waiting for ShmTensorRing batch {}",
                            timeout, self.claimed_seq
                        )));
                    }
                    if spins < 64 {
                        std::hint::spin_loop();
                        spins += 1;
                    } else if spins < 128 {
                        thread::yield_now();
                        spins += 1;
                    } else {
                        thread::sleep(Duration::from_micros(50));
                    }
                }
            }
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 4. Panic-Safe C-ABI Exports (`tdb_dlpack_*`)
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// Return encoded TrajectDB DLPack ABI version (`(1 << 16) | 0 == 0x0001_0000`).
///
/// # Safety
/// Pure constant-returning C-ABI function with no preconditions; always safe to call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_dlpack_abi_version() -> u32 {
    TDB_DLPACK_ABI_VERSION
}

/// Open an existing shared-memory tensor ring for zero-copy DLPack consumption.
///
/// Returns an opaque handle (`*mut c_void`), or `null` if the path is invalid, unsafe, or corrupt.
///
/// # Safety
/// `path_ptr` must point to `path_len` valid UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_dlpack_open_ring(path_ptr: *const u8, path_len: usize) -> *mut c_void {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if path_ptr.is_null() || path_len == 0 || path_len > 4096 {
            return ptr::null_mut();
        }
        // SAFETY: Caller promises `[path_ptr..path_ptr + path_len]` is valid readable memory.
        let slice = unsafe { std::slice::from_raw_parts(path_ptr, path_len) };
        let Ok(path_str) = std::str::from_utf8(slice) else {
            return ptr::null_mut();
        };
        match ShmTensorConsumer::open(path_str) {
            Ok(consumer) => Box::into_raw(Box::new(consumer)) as *mut c_void,
            Err(_) => ptr::null_mut(),
        }
    }));
    result.unwrap_or(ptr::null_mut())
}

/// Pop the next zero-copy `*mut DLManagedTensor` directly from the shared-memory ring.
///
/// Returns `null` if the handle is null, the ring is currently empty/closed, or validation fails.
/// Ownership of a non-null returned pointer transfers to the caller, who MUST invoke its `deleter`.
///
/// # Safety
/// `handle` must be null or a live handle previously returned by `tdb_dlpack_open_ring`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_dlpack_pop_tensor(handle: *mut c_void) -> *mut DLManagedTensor {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: Exclusive C-ABI call on handle owned by `tdb_dlpack_open_ring`.
        let consumer = unsafe { &mut *(handle as *mut ShmTensorConsumer) };
        match consumer.try_pop_dlpack() {
            Ok(PopResult::Ready(managed)) => managed.into_raw(),
            _ => ptr::null_mut(),
        }
    }));
    result.unwrap_or(ptr::null_mut())
}

/// Pop the next zero-copy `*mut DLManagedTensorVersioned` (DLPack v1.0) directly from the ring.
///
/// # Safety
/// `handle` must be null or a live handle previously returned by `tdb_dlpack_open_ring`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_dlpack_pop_tensor_versioned(
    handle: *mut c_void,
) -> *mut DLManagedTensorVersioned {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: Exclusive C-ABI call on handle owned by `tdb_dlpack_open_ring`.
        let consumer = unsafe { &mut *(handle as *mut ShmTensorConsumer) };
        match consumer.try_pop_dlpack_versioned() {
            Ok(PopResult::Ready(managed)) => managed.into_raw(),
            _ => ptr::null_mut(),
        }
    }));
    result.unwrap_or(ptr::null_mut())
}

/// Close and free a shared-memory ring consumer handle created by `tdb_dlpack_open_ring`.
///
/// Note: any previously popped `DLManagedTensor`s remain valid until their own `deleter` runs
/// because each holds an `Arc<ShmSlotLease>` keeping the underlying `mmap` region alive!
///
/// # Safety
/// `handle` must be null or a live handle returned by `tdb_dlpack_open_ring` (not previously closed).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_dlpack_close_ring(handle: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() {
            // SAFETY: `handle` was allocated via `Box::into_raw` in `tdb_dlpack_open_ring`.
            unsafe {
                drop(Box::from_raw(handle as *mut ShmTensorConsumer));
            }
        }
    }));
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 5. Deterministic Distributed Rank-Sharded RLVR & VLA/AV Training Feeder (`TrainingFeeder`)
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// Deterministic SplitMix64 PRNG for zero-dependency reproducible distributed epoch shuffling.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Unbiased rejection-sampled bounded integer in `0..bound`.
    #[inline]
    pub fn next_usize(&mut self, bound: usize) -> usize {
        debug_assert!(bound > 0);
        let b = bound as u64;
        let threshold = b.wrapping_neg() % b;
        loop {
            let r = self.next_u64();
            if r >= threshold {
                return (r % b) as usize;
            }
        }
    }

    /// Exact 53-bit uniform IEEE-754 `f64` in `[0.0, 1.0)`.
    #[inline]
    pub fn next_f64_unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

/// Deterministic RLVR rollout sample (GRPO / PPO / DPO verifiable reasoning trajectories).
#[derive(Debug, Clone, PartialEq)]
pub struct RlvrRollout {
    pub rollout_id: u64,
    pub prompt_group_id: u64,
    pub token_ids: Vec<i64>,
    pub attention_mask: Vec<u8>,
    pub rewards: Vec<f32>,
    pub advantages: Vec<f32>,
}

/// Compute GRPO group-relative normalized advantages `(r_i - mean_g) / (std_g + eps)` in-place,
/// grouped by `prompt_group_id` (standard DeepSeek-R1 / RLVR group advantage estimator).
pub fn compute_grpo_group_advantages(rollouts: &mut [RlvrRollout], eps: f32) {
    let mut groups: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, r) in rollouts.iter().enumerate() {
        groups.entry(r.prompt_group_id).or_default().push(idx);
    }
    for indices in groups.values() {
        let n = indices.len() as f64;
        if n == 0.0 {
            continue;
        }
        let sum: f64 = indices
            .iter()
            .map(|&i| rollouts[i].rewards.first().copied().unwrap_or(0.0) as f64)
            .sum();
        let mean = sum / n;
        let var: f64 = indices
            .iter()
            .map(|&i| {
                let d = (rollouts[i].rewards.first().copied().unwrap_or(0.0) as f64) - mean;
                d * d
            })
            .sum::<f64>()
            / n;
        let denom = var.sqrt() + (eps.max(1e-8) as f64);
        for &i in indices {
            let r = rollouts[i].rewards.first().copied().unwrap_or(0.0) as f64;
            let adv = ((r - mean) / denom) as f32;
            rollouts[i].advantages = vec![adv];
        }
    }
}

/// Contiguous 64-byte aligned packed RLVR training batch ready for zero-copy DLPack, `ShmTensorRing`,
/// or Apache Arrow IPC export.
#[derive(Debug, Clone)]
pub struct PackedRlvrBatch {
    pub batch_size: usize,
    pub seq_len: usize,
    pub epoch: u32,
    pub rank: u32,
    pub world_size: u32,
    pub token_ids: Arc<AlignedTensorBuffer>,
    pub attention_mask: Arc<AlignedTensorBuffer>,
    pub rewards: Arc<AlignedTensorBuffer>,
    pub rewards_shape: Vec<i64>,
    pub advantages: Arc<AlignedTensorBuffer>,
    pub advantages_shape: Vec<i64>,
    pub prompt_group_ids: Arc<AlignedTensorBuffer>,
}

impl PackedRlvrBatch {
    /// Zero-copy DLPack export of `token_ids` (`[batch_size, seq_len]`, `i64`).
    pub fn token_ids_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.token_ids),
            DLDataType::i64(),
            &[self.batch_size as i64, self.seq_len as i64],
            None,
            0,
        )?
        .into_managed())
    }

    /// Zero-copy DLPack export of `attention_mask` (`[batch_size, seq_len]`, `u8`).
    pub fn attention_mask_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.attention_mask),
            DLDataType::u8(),
            &[self.batch_size as i64, self.seq_len as i64],
            None,
            0,
        )?
        .into_managed())
    }

    /// Zero-copy DLPack export of `rewards` (`[batch_size]` or `[batch_size, R]`, `f32`).
    pub fn rewards_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.rewards),
            DLDataType::f32(),
            &self.rewards_shape,
            None,
            0,
        )?
        .into_managed())
    }

    /// Zero-copy DLPack export of `advantages` (`[batch_size]` or `[batch_size, A]`, `f32`).
    pub fn advantages_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.advantages),
            DLDataType::f32(),
            &self.advantages_shape,
            None,
            0,
        )?
        .into_managed())
    }

    /// Zero-copy DLPack export of `prompt_group_ids` (`[batch_size]`, `u64`).
    pub fn prompt_group_ids_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.prompt_group_ids),
            DLDataType::u64(),
            &[self.batch_size as i64],
            None,
            0,
        )?
        .into_managed())
    }

    /// Build an Apache Arrow `RecordBatch` representing this packed RLVR batch.
    pub fn to_arrow_record_batch(&self) -> Result<RecordBatch> {
        let rew_cols = if self.rewards_shape.len() == 2 {
            self.rewards_shape[1] as usize
        } else {
            1
        };
        let adv_cols = if self.advantages_shape.len() == 2 {
            self.advantages_shape[1] as usize
        } else {
            1
        };
        let mut meta = HashMap::new();
        meta.insert("tdb_batch_kind".to_string(), "rlvr".to_string());
        meta.insert("seq_len".to_string(), self.seq_len.to_string());
        meta.insert("rewards_rank".to_string(), self.rewards_shape.len().to_string());
        meta.insert("rewards_cols".to_string(), rew_cols.to_string());
        meta.insert("advantages_rank".to_string(), self.advantages_shape.len().to_string());
        meta.insert("advantages_cols".to_string(), adv_cols.to_string());
        meta.insert("epoch".to_string(), self.epoch.to_string());
        meta.insert("rank".to_string(), self.rank.to_string());
        meta.insert("world_size".to_string(), self.world_size.to_string());

        let schema = Arc::new(Schema::new_with_metadata(
            vec![
                Field::new("token_ids", DataType::Binary, false),
                Field::new("attention_mask", DataType::Binary, false),
                Field::new("rewards", DataType::Binary, false),
                Field::new("advantages", DataType::Binary, false),
                Field::new("prompt_group_id", DataType::UInt64, false),
            ],
            meta,
        ));

        let tok_row_bytes = self
            .seq_len
            .checked_mul(size_of::<i64>())
            .ok_or_else(|| DbError::InvalidArgument("RLVR token row byte width overflow".into()))?;
        let mask_row_bytes = self.seq_len;
        let rew_row_bytes = rew_cols
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| DbError::InvalidArgument("RLVR reward row byte width overflow".into()))?;
        let adv_row_bytes = adv_cols
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| {
                DbError::InvalidArgument("RLVR advantage row byte width overflow".into())
            })?;

        let tok_total = self
            .batch_size
            .checked_mul(tok_row_bytes)
            .ok_or_else(|| DbError::InvalidArgument("RLVR token total bytes overflow".into()))?;
        let mask_total = self
            .batch_size
            .checked_mul(mask_row_bytes)
            .ok_or_else(|| DbError::InvalidArgument("RLVR mask total bytes overflow".into()))?;
        let rew_total = self
            .batch_size
            .checked_mul(rew_row_bytes)
            .ok_or_else(|| DbError::InvalidArgument("RLVR reward total bytes overflow".into()))?;
        let adv_total = self
            .batch_size
            .checked_mul(adv_row_bytes)
            .ok_or_else(|| DbError::InvalidArgument("RLVR advantage total bytes overflow".into()))?;

        let mut tok_builder = BinaryBuilder::with_capacity(self.batch_size, tok_total);
        let mut mask_builder = BinaryBuilder::with_capacity(self.batch_size, mask_total);
        let mut rew_builder = BinaryBuilder::with_capacity(self.batch_size, rew_total);
        let mut adv_builder = BinaryBuilder::with_capacity(self.batch_size, adv_total);

        let tok_raw = self.token_ids.as_slice();
        let mask_raw = self.attention_mask.as_slice();
        let rew_raw = self.rewards.as_slice();
        let adv_raw = self.advantages.as_slice();

        for i in 0..self.batch_size {
            tok_builder.append_value(&tok_raw[i * tok_row_bytes..(i + 1) * tok_row_bytes]);
            mask_builder.append_value(&mask_raw[i * mask_row_bytes..(i + 1) * mask_row_bytes]);
            rew_builder.append_value(&rew_raw[i * rew_row_bytes..(i + 1) * rew_row_bytes]);
            adv_builder.append_value(&adv_raw[i * adv_row_bytes..(i + 1) * adv_row_bytes]);
        }
        let group_arr = UInt64Array::from(self.prompt_group_ids.as_u64_slice()?.to_vec());

        RecordBatch::try_new(
            schema,
            vec![
                Arc::new(tok_builder.finish()),
                Arc::new(mask_builder.finish()),
                Arc::new(rew_builder.finish()),
                Arc::new(adv_builder.finish()),
                Arc::new(group_arr),
            ],
        )
        .map_err(|e| DbError::Storage(format!("RLVR Arrow RecordBatch build error: {e}")))
    }

    /// Export this RLVR batch as an official Apache Arrow IPC stream (`arrow-ipc`).
    pub fn to_arrow_ipc(&self) -> Result<Vec<u8>> {
        let batch = self.to_arrow_record_batch()?;
        let mut out = Vec::new();
        {
            let mut writer = ArrowIpcStreamWriter::try_new(&mut out, &batch.schema())
                .map_err(|e| DbError::Storage(format!("Arrow IPC writer init error: {e}")))?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("Arrow IPC write error: {e}")))?;
            writer
                .finish()
                .map_err(|e| DbError::Storage(format!("Arrow IPC finish error: {e}")))?;
        }
        Ok(out)
    }

    /// Decode a `PackedRlvrBatch` from an Apache Arrow IPC stream.
    pub fn from_arrow_ipc(bytes: &[u8]) -> Result<Self> {
        let mut reader = ArrowIpcStreamReader::try_new(Cursor::new(bytes), None)
            .map_err(|e| DbError::Storage(format!("Arrow IPC reader init error: {e}")))?;
        let batch = reader
            .next()
            .ok_or_else(|| DbError::Corruption("empty RLVR Arrow IPC stream".into()))?
            .map_err(|e| DbError::Corruption(format!("RLVR Arrow IPC decode error: {e}")))?;
        Self::from_arrow_record_batch(&batch)
    }

    /// Reconstruct a `PackedRlvrBatch` from an Apache Arrow `RecordBatch`.
    pub fn from_arrow_record_batch(batch: &RecordBatch) -> Result<Self> {
        let meta = batch.schema().metadata().clone();
        let batch_size = batch.num_rows();
        let seq_len: usize = meta
            .get("seq_len")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| DbError::Corruption("missing seq_len in RLVR Arrow metadata".into()))?;
        let rew_rank: usize = meta
            .get("rewards_rank")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let rew_cols: usize = meta
            .get("rewards_cols")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let adv_rank: usize = meta
            .get("advantages_rank")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let adv_cols: usize = meta
            .get("advantages_cols")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let epoch: u32 = meta.get("epoch").and_then(|s| s.parse().ok()).unwrap_or(0);
        let rank: u32 = meta.get("rank").and_then(|s| s.parse().ok()).unwrap_or(0);
        let world_size: u32 = meta
            .get("world_size")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);

        if world_size == 0 || rank >= world_size {
            return Err(DbError::Corruption(format!(
                "RLVR Arrow metadata invalid rank {rank} for world_size {world_size}"
            )));
        }
        if !matches!(rew_rank, 1 | 2) || (rew_rank == 1 && rew_cols != 1) || (rew_rank == 2 && rew_cols == 0) {
            return Err(DbError::Corruption(format!(
                "RLVR Arrow invalid rewards_rank={rew_rank} / rewards_cols={rew_cols}"
            )));
        }
        if !matches!(adv_rank, 1 | 2) || (adv_rank == 1 && adv_cols != 1) || (adv_rank == 2 && adv_cols == 0) {
            return Err(DbError::Corruption(format!(
                "RLVR Arrow invalid advantages_rank={adv_rank} / advantages_cols={adv_cols}"
            )));
        }

        if batch.num_columns() < 5 {
            return Err(DbError::Corruption(format!(
                "RLVR Arrow RecordBatch requires at least 5 columns, got {}",
                batch.num_columns()
            )));
        }

        let tok_col = batch
            .column(0)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("RLVR column 0 is not BinaryArray".into()))?;
        let mask_col = batch
            .column(1)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("RLVR column 1 is not BinaryArray".into()))?;
        let rew_col = batch
            .column(2)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("RLVR column 2 is not BinaryArray".into()))?;
        let adv_col = batch
            .column(3)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("RLVR column 3 is not BinaryArray".into()))?;
        let grp_col = batch
            .column(4)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .ok_or_else(|| DbError::Corruption("RLVR column 4 is not UInt64Array".into()))?;

        if tok_col.null_count() != 0
            || mask_col.null_count() != 0
            || rew_col.null_count() != 0
            || adv_col.null_count() != 0
            || grp_col.null_count() != 0
        {
            return Err(DbError::Corruption(
                "RLVR Arrow RecordBatch contains null values".into(),
            ));
        }

        let tok_row_bytes = seq_len
            .checked_mul(size_of::<i64>())
            .ok_or_else(|| DbError::Corruption("RLVR token row byte width overflow".into()))?;
        let rew_row_bytes = rew_cols
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| DbError::Corruption("RLVR reward row byte width overflow".into()))?;
        let adv_row_bytes = adv_cols
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| DbError::Corruption("RLVR advantage row byte width overflow".into()))?;

        // Validate every row's actual byte lengths BEFORE allocating any AlignedTensorBuffer!
        for i in 0..batch_size {
            if tok_col.value(i).len() != tok_row_bytes
                || mask_col.value(i).len() != seq_len
                || rew_col.value(i).len() != rew_row_bytes
                || adv_col.value(i).len() != adv_row_bytes
            {
                return Err(DbError::Corruption(format!(
                    "RLVR Arrow row {i} byte width mismatch"
                )));
            }
        }

        let tok_total = batch_size
            .checked_mul(tok_row_bytes)
            .ok_or_else(|| DbError::Corruption("RLVR token buffer byte size overflow".into()))?;
        let mask_total = batch_size
            .checked_mul(seq_len)
            .ok_or_else(|| {
                DbError::Corruption("RLVR attention_mask buffer byte size overflow".into())
            })?;
        let rew_total = batch_size
            .checked_mul(rew_row_bytes)
            .ok_or_else(|| DbError::Corruption("RLVR rewards buffer byte size overflow".into()))?;
        let adv_total = batch_size
            .checked_mul(adv_row_bytes)
            .ok_or_else(|| {
                DbError::Corruption("RLVR advantages buffer byte size overflow".into())
            })?;
        let grp_total = batch_size
            .checked_mul(size_of::<u64>())
            .ok_or_else(|| {
                DbError::Corruption("RLVR prompt_group_ids buffer byte size overflow".into())
            })?;
        if (tok_total as u64) > MAX_TENSOR_BYTES
            || (mask_total as u64) > MAX_TENSOR_BYTES
            || (rew_total as u64) > MAX_TENSOR_BYTES
            || (adv_total as u64) > MAX_TENSOR_BYTES
            || (grp_total as u64) > MAX_TENSOR_BYTES
        {
            return Err(DbError::PayloadTooLarge(
                "RLVR Arrow tensor buffer exceeds MAX_TENSOR_BYTES".into(),
            ));
        }

        let mut token_ids = AlignedTensorBuffer::new_zeroed(tok_total)?;
        let mut attention_mask = AlignedTensorBuffer::new_zeroed(mask_total)?;
        let mut rewards = AlignedTensorBuffer::new_zeroed(rew_total)?;
        let mut advantages = AlignedTensorBuffer::new_zeroed(adv_total)?;
        let mut prompt_group_ids = AlignedTensorBuffer::new_zeroed(grp_total)?;

        for i in 0..batch_size {
            let t = tok_col.value(i);
            let m = mask_col.value(i);
            let r = rew_col.value(i);
            let a = adv_col.value(i);
            token_ids.as_mut_slice()[i * tok_row_bytes..(i + 1) * tok_row_bytes].copy_from_slice(t);
            attention_mask.as_mut_slice()[i * seq_len..(i + 1) * seq_len].copy_from_slice(m);
            rewards.as_mut_slice()[i * rew_row_bytes..(i + 1) * rew_row_bytes].copy_from_slice(r);
            advantages.as_mut_slice()[i * adv_row_bytes..(i + 1) * adv_row_bytes].copy_from_slice(a);
            prompt_group_ids.as_mut_u64_slice()?[i] = grp_col.value(i);
        }

        let rewards_shape = if rew_rank == 2 {
            vec![batch_size as i64, rew_cols as i64]
        } else {
            vec![batch_size as i64]
        };
        let advantages_shape = if adv_rank == 2 {
            vec![batch_size as i64, adv_cols as i64]
        } else {
            vec![batch_size as i64]
        };

        Ok(Self {
            batch_size,
            seq_len,
            epoch,
            rank,
            world_size,
            token_ids: Arc::new(token_ids),
            attention_mask: Arc::new(attention_mask),
            rewards: Arc::new(rewards),
            rewards_shape,
            advantages: Arc::new(advantages),
            advantages_shape,
            prompt_group_ids: Arc::new(prompt_group_ids),
        })
    }
}

/// Multimodal VLA / AV robotics training frame.
#[derive(Debug, Clone, PartialEq)]
pub struct VlaRoboticsFrame {
    pub frame_id: u64,
    pub timestamp_ns: u64,
    pub camera_height: usize,
    pub camera_width: usize,
    pub camera_channels: usize,
    pub camera_rgb: Vec<u8>,
    pub lidar_xyz: Vec<f32>,
    pub lidar_point_dim: usize,
    pub proprio_state: Vec<f32>,
    pub action_chunk: Vec<f32>,
    pub action_horizon: usize,
    pub action_dim: usize,
}

/// Contiguous 64-byte aligned packed VLA/AV multimodal training batch.
#[derive(Debug, Clone)]
pub struct PackedVlaBatch {
    pub batch_size: usize,
    pub camera_shape: [usize; 3], // [H, W, C]
    pub max_lidar_points: usize,
    pub lidar_point_dim: usize,
    pub proprio_dim: usize,
    pub action_horizon: usize,
    pub action_dim: usize,
    pub epoch: u32,
    pub rank: u32,
    pub world_size: u32,
    pub camera_rgb: Arc<AlignedTensorBuffer>,
    pub lidar_xyz: Arc<AlignedTensorBuffer>,
    pub proprio_state: Arc<AlignedTensorBuffer>,
    pub action_chunk: Arc<AlignedTensorBuffer>,
}

impl PackedVlaBatch {
    pub fn camera_rgb_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.camera_rgb),
            DLDataType::u8(),
            &[
                self.batch_size as i64,
                self.camera_shape[0] as i64,
                self.camera_shape[1] as i64,
                self.camera_shape[2] as i64,
            ],
            None,
            0,
        )?
        .into_managed())
    }

    pub fn lidar_xyz_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.lidar_xyz),
            DLDataType::f32(),
            &[
                self.batch_size as i64,
                self.max_lidar_points as i64,
                self.lidar_point_dim as i64,
            ],
            None,
            0,
        )?
        .into_managed())
    }

    pub fn proprio_state_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.proprio_state),
            DLDataType::f32(),
            &[self.batch_size as i64, self.proprio_dim as i64],
            None,
            0,
        )?
        .into_managed())
    }

    pub fn action_chunk_dlpack(&self) -> Result<ManagedDlTensor> {
        Ok(DlTensorOwner::from_aligned(
            Arc::clone(&self.action_chunk),
            DLDataType::f32(),
            &[
                self.batch_size as i64,
                self.action_horizon as i64,
                self.action_dim as i64,
            ],
            None,
            0,
        )?
        .into_managed())
    }

    pub fn to_arrow_record_batch(&self) -> Result<RecordBatch> {
        let mut meta = HashMap::new();
        meta.insert("tdb_batch_kind".to_string(), "vla".to_string());
        meta.insert("camera_h".to_string(), self.camera_shape[0].to_string());
        meta.insert("camera_w".to_string(), self.camera_shape[1].to_string());
        meta.insert("camera_c".to_string(), self.camera_shape[2].to_string());
        meta.insert("max_lidar_points".to_string(), self.max_lidar_points.to_string());
        meta.insert("lidar_point_dim".to_string(), self.lidar_point_dim.to_string());
        meta.insert("proprio_dim".to_string(), self.proprio_dim.to_string());
        meta.insert("action_horizon".to_string(), self.action_horizon.to_string());
        meta.insert("action_dim".to_string(), self.action_dim.to_string());
        meta.insert("epoch".to_string(), self.epoch.to_string());
        meta.insert("rank".to_string(), self.rank.to_string());
        meta.insert("world_size".to_string(), self.world_size.to_string());

        let schema = Arc::new(Schema::new_with_metadata(
            vec![
                Field::new("camera_rgb", DataType::Binary, false),
                Field::new("lidar_xyz", DataType::Binary, false),
                Field::new("proprio_state", DataType::Binary, false),
                Field::new("action_chunk", DataType::Binary, false),
            ],
            meta,
        ));

        let cam_row = self.camera_shape[0]
            .checked_mul(self.camera_shape[1])
            .and_then(|v| v.checked_mul(self.camera_shape[2]))
            .ok_or_else(|| DbError::InvalidArgument("VLA camera row byte width overflow".into()))?;
        let lidar_row = self
            .max_lidar_points
            .checked_mul(self.lidar_point_dim)
            .and_then(|v| v.checked_mul(size_of::<f32>()))
            .ok_or_else(|| DbError::InvalidArgument("VLA lidar row byte width overflow".into()))?;
        let proprio_row = self
            .proprio_dim
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| DbError::InvalidArgument("VLA proprio row byte width overflow".into()))?;
        let action_row = self
            .action_horizon
            .checked_mul(self.action_dim)
            .and_then(|v| v.checked_mul(size_of::<f32>()))
            .ok_or_else(|| DbError::InvalidArgument("VLA action row byte width overflow".into()))?;

        let cam_total = self
            .batch_size
            .checked_mul(cam_row)
            .ok_or_else(|| DbError::InvalidArgument("VLA camera total bytes overflow".into()))?;
        let lidar_total = self
            .batch_size
            .checked_mul(lidar_row)
            .ok_or_else(|| DbError::InvalidArgument("VLA lidar total bytes overflow".into()))?;
        let proprio_total = self
            .batch_size
            .checked_mul(proprio_row)
            .ok_or_else(|| DbError::InvalidArgument("VLA proprio total bytes overflow".into()))?;
        let action_total = self
            .batch_size
            .checked_mul(action_row)
            .ok_or_else(|| DbError::InvalidArgument("VLA action total bytes overflow".into()))?;

        let mut cam_b = BinaryBuilder::with_capacity(self.batch_size, cam_total);
        let mut lidar_b = BinaryBuilder::with_capacity(self.batch_size, lidar_total);
        let mut proprio_b = BinaryBuilder::with_capacity(self.batch_size, proprio_total);
        let mut action_b = BinaryBuilder::with_capacity(self.batch_size, action_total);

        let cam_raw = self.camera_rgb.as_slice();
        let lidar_raw = self.lidar_xyz.as_slice();
        let proprio_raw = self.proprio_state.as_slice();
        let action_raw = self.action_chunk.as_slice();

        for i in 0..self.batch_size {
            cam_b.append_value(&cam_raw[i * cam_row..(i + 1) * cam_row]);
            lidar_b.append_value(&lidar_raw[i * lidar_row..(i + 1) * lidar_row]);
            proprio_b.append_value(&proprio_raw[i * proprio_row..(i + 1) * proprio_row]);
            action_b.append_value(&action_raw[i * action_row..(i + 1) * action_row]);
        }

        RecordBatch::try_new(
            schema,
            vec![
                Arc::new(cam_b.finish()),
                Arc::new(lidar_b.finish()),
                Arc::new(proprio_b.finish()),
                Arc::new(action_b.finish()),
            ],
        )
        .map_err(|e| DbError::Storage(format!("VLA Arrow RecordBatch build error: {e}")))
    }

    pub fn to_arrow_ipc(&self) -> Result<Vec<u8>> {
        let batch = self.to_arrow_record_batch()?;
        let mut out = Vec::new();
        {
            let mut writer = ArrowIpcStreamWriter::try_new(&mut out, &batch.schema())
                .map_err(|e| DbError::Storage(format!("VLA Arrow IPC writer error: {e}")))?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("VLA Arrow IPC write error: {e}")))?;
            writer
                .finish()
                .map_err(|e| DbError::Storage(format!("VLA Arrow IPC finish error: {e}")))?;
        }
        Ok(out)
    }

    pub fn from_arrow_ipc(bytes: &[u8]) -> Result<Self> {
        let mut reader = ArrowIpcStreamReader::try_new(Cursor::new(bytes), None)
            .map_err(|e| DbError::Storage(format!("VLA Arrow IPC reader error: {e}")))?;
        let batch = reader
            .next()
            .ok_or_else(|| DbError::Corruption("empty VLA Arrow IPC stream".into()))?
            .map_err(|e| DbError::Corruption(format!("VLA Arrow IPC decode error: {e}")))?;
        Self::from_arrow_record_batch(&batch)
    }

    pub fn from_arrow_record_batch(batch: &RecordBatch) -> Result<Self> {
        let meta = batch.schema().metadata().clone();
        let batch_size = batch.num_rows();
        let parse_usize = |k: &str| -> Result<usize> {
            meta.get(k)
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or_else(|| DbError::Corruption(format!("missing {k} in VLA Arrow metadata")))
        };
        let camera_h = parse_usize("camera_h")?;
        let camera_w = parse_usize("camera_w")?;
        let camera_c = parse_usize("camera_c")?;
        let max_lidar_points = parse_usize("max_lidar_points")?;
        let lidar_point_dim = parse_usize("lidar_point_dim")?;
        let proprio_dim = parse_usize("proprio_dim")?;
        let action_horizon = parse_usize("action_horizon")?;
        let action_dim = parse_usize("action_dim")?;
        let epoch: u32 = meta.get("epoch").and_then(|s| s.parse().ok()).unwrap_or(0);
        let rank: u32 = meta.get("rank").and_then(|s| s.parse().ok()).unwrap_or(0);
        let world_size: u32 = meta
            .get("world_size")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);

        if batch.num_columns() < 4 {
            return Err(DbError::Corruption(format!(
                "VLA Arrow RecordBatch requires at least 4 columns, got {}",
                batch.num_columns()
            )));
        }

        let cam_col = batch
            .column(0)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("VLA column 0 is not BinaryArray".into()))?;
        let lidar_col = batch
            .column(1)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("VLA column 1 is not BinaryArray".into()))?;
        let proprio_col = batch
            .column(2)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("VLA column 2 is not BinaryArray".into()))?;
        let action_col = batch
            .column(3)
            .as_any()
            .downcast_ref::<BinaryArray>()
            .ok_or_else(|| DbError::Corruption("VLA column 3 is not BinaryArray".into()))?;

        let cam_row = camera_h
            .checked_mul(camera_w)
            .and_then(|v| v.checked_mul(camera_c))
            .ok_or_else(|| DbError::Corruption("VLA camera row byte width overflow".into()))?;
        let lidar_row = max_lidar_points
            .checked_mul(lidar_point_dim)
            .and_then(|v| v.checked_mul(size_of::<f32>()))
            .ok_or_else(|| DbError::Corruption("VLA lidar row byte width overflow".into()))?;
        let proprio_row = proprio_dim
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| DbError::Corruption("VLA proprio row byte width overflow".into()))?;
        let action_row = action_horizon
            .checked_mul(action_dim)
            .and_then(|v| v.checked_mul(size_of::<f32>()))
            .ok_or_else(|| DbError::Corruption("VLA action row byte width overflow".into()))?;

        let cam_total = batch_size
            .checked_mul(cam_row)
            .ok_or_else(|| DbError::Corruption("VLA camera buffer byte size overflow".into()))?;
        let lidar_total = batch_size
            .checked_mul(lidar_row)
            .ok_or_else(|| DbError::Corruption("VLA lidar buffer byte size overflow".into()))?;
        let proprio_total = batch_size
            .checked_mul(proprio_row)
            .ok_or_else(|| DbError::Corruption("VLA proprio buffer byte size overflow".into()))?;
        let action_total = batch_size
            .checked_mul(action_row)
            .ok_or_else(|| DbError::Corruption("VLA action buffer byte size overflow".into()))?;

        let mut camera_rgb = AlignedTensorBuffer::new_zeroed(cam_total)?;
        let mut lidar_xyz = AlignedTensorBuffer::new_zeroed(lidar_total)?;
        let mut proprio_state = AlignedTensorBuffer::new_zeroed(proprio_total)?;
        let mut action_chunk = AlignedTensorBuffer::new_zeroed(action_total)?;

        for i in 0..batch_size {
            let c = cam_col.value(i);
            let l = lidar_col.value(i);
            let p = proprio_col.value(i);
            let a = action_col.value(i);
            if c.len() != cam_row
                || l.len() != lidar_row
                || p.len() != proprio_row
                || a.len() != action_row
            {
                return Err(DbError::Corruption(format!(
                    "VLA Arrow row {i} byte width mismatch"
                )));
            }
            camera_rgb.as_mut_slice()[i * cam_row..(i + 1) * cam_row].copy_from_slice(c);
            lidar_xyz.as_mut_slice()[i * lidar_row..(i + 1) * lidar_row].copy_from_slice(l);
            proprio_state.as_mut_slice()[i * proprio_row..(i + 1) * proprio_row].copy_from_slice(p);
            action_chunk.as_mut_slice()[i * action_row..(i + 1) * action_row].copy_from_slice(a);
        }

        Ok(Self {
            batch_size,
            camera_shape: [camera_h, camera_w, camera_c],
            max_lidar_points,
            lidar_point_dim,
            proprio_dim,
            action_horizon,
            action_dim,
            epoch,
            rank,
            world_size,
            camera_rgb: Arc::new(camera_rgb),
            lidar_xyz: Arc::new(lidar_xyz),
            proprio_state: Arc::new(proprio_state),
            action_chunk: Arc::new(action_chunk),
        })
    }
}

/// Distributed sharding, shuffling, and batching configuration for `TrainingFeeder`.
#[derive(Debug, Clone)]
pub struct FeederConfig {
    pub rank: usize,
    pub world_size: usize,
    pub seed: u64,
    pub batch_size: usize,
    pub drop_last: bool,
    pub pad_token_id: i64,
    pub max_seq_len: Option<usize>,
}

impl FeederConfig {
    pub fn new(rank: usize, world_size: usize, seed: u64, batch_size: usize) -> Self {
        Self {
            rank,
            world_size,
            seed,
            batch_size,
            drop_last: false,
            pad_token_id: 0,
            max_seq_len: None,
        }
    }
}

/// Deterministic distributed rank-sharded training feeder for RLVR & VLA/AV workloads.
#[derive(Debug, Clone)]
pub struct TrainingFeeder {
    config: FeederConfig,
}

impl TrainingFeeder {
    pub fn new(config: FeederConfig) -> Result<Self> {
        if config.world_size == 0 {
            return Err(DbError::InvalidArgument(
                "world_size must be >= 1".into(),
            ));
        }
        if config.rank >= config.world_size {
            return Err(DbError::InvalidArgument(format!(
                "rank {} must be < world_size {}",
                config.rank, config.world_size
            )));
        }
        if config.batch_size == 0 {
            return Err(DbError::InvalidArgument(
                "batch_size must be >= 1".into(),
            ));
        }
        Ok(Self { config })
    }

    pub fn config(&self) -> &FeederConfig {
        &self.config
    }

    /// Compute the deterministic, balanced shard of shuffled sample indices assigned to
    /// `(self.config.rank, self.config.world_size)` for `epoch`.
    ///
    /// Guarantees across `rank in 0..world_size`:
    /// - **Zero duplicates** (strictly disjoint partitions of a single Fisher-Yates permutation)
    /// - **Zero dropped samples** (union equals `0..total_samples`)
    /// - **Balanced load** (`|shard_a.len() - shard_b.len()| <= 1`)
    pub fn shard_indices(&self, total_samples: usize, epoch: u64) -> Vec<usize> {
        if total_samples == 0 {
            return Vec::new();
        }
        let mut indices: Vec<usize> = (0..total_samples).collect();
        let epoch_seed = self.config.seed
            ^ epoch
                .wrapping_add(1)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(17);
        let mut rng = SplitMix64::new(epoch_seed);
        for i in (1..indices.len()).rev() {
            let j = rng.next_usize(i + 1);
            indices.swap(i, j);
        }
        let w = self.config.world_size;
        let r = self.config.rank;
        let base = total_samples / w;
        let rem = total_samples % w;
        let start = r * base + r.min(rem);
        let len = base + usize::from(r < rem);
        indices[start..start + len].to_vec()
    }

    /// Pack a slice of RLVR rollouts into a contiguous dynamically-padded `PackedRlvrBatch`.
    pub fn pack_rlvr_batch(
        &self,
        rollouts: &[&RlvrRollout],
        epoch: u32,
    ) -> Result<PackedRlvrBatch> {
        if rollouts.is_empty() {
            return Err(DbError::InvalidArgument(
                "cannot pack an empty RLVR batch".into(),
            ));
        }
        let batch_size = rollouts.len();
        let raw_max_seq = rollouts
            .iter()
            .map(|r| r.token_ids.len())
            .max()
            .unwrap_or(0);
        let seq_len = match self.config.max_seq_len {
            Some(cap) => raw_max_seq.min(cap),
            None => raw_max_seq,
        };
        if seq_len == 0 {
            return Err(DbError::InvalidArgument(
                "RLVR batch max sequence length is 0".into(),
            ));
        }

        let max_rew_len = rollouts.iter().map(|r| r.rewards.len()).max().unwrap_or(1);
        let max_adv_len = rollouts
            .iter()
            .map(|r| r.advantages.len())
            .max()
            .unwrap_or(1);
        let scalar_rewards = max_rew_len <= 1;
        let scalar_advantages = max_adv_len <= 1;
        let rew_cols = if scalar_rewards { 1 } else { max_rew_len };
        let adv_cols = if scalar_advantages { 1 } else { max_adv_len };

        let tok_elems = batch_size
            .checked_mul(seq_len)
            .ok_or_else(|| DbError::InvalidArgument("RLVR token buffer overflow".into()))?;
        let rew_elems = batch_size
            .checked_mul(rew_cols)
            .ok_or_else(|| DbError::InvalidArgument("RLVR reward buffer overflow".into()))?;
        let adv_elems = batch_size
            .checked_mul(adv_cols)
            .ok_or_else(|| DbError::InvalidArgument("RLVR advantage buffer overflow".into()))?;

        let tok_bytes = tok_elems
            .checked_mul(size_of::<i64>())
            .ok_or_else(|| DbError::InvalidArgument("RLVR token buffer byte size overflow".into()))?;
        let rew_bytes = rew_elems
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| DbError::InvalidArgument("RLVR reward buffer byte size overflow".into()))?;
        let adv_bytes = adv_elems
            .checked_mul(size_of::<f32>())
            .ok_or_else(|| {
                DbError::InvalidArgument("RLVR advantage buffer byte size overflow".into())
            })?;
        let grp_bytes = batch_size
            .checked_mul(size_of::<u64>())
            .ok_or_else(|| {
                DbError::InvalidArgument("RLVR prompt_group_ids buffer byte size overflow".into())
            })?;

        let mut token_ids = AlignedTensorBuffer::new_zeroed(tok_bytes)?;
        let mut attention_mask = AlignedTensorBuffer::new_zeroed(tok_elems)?;
        let mut rewards = AlignedTensorBuffer::new_zeroed(rew_bytes)?;
        let mut advantages = AlignedTensorBuffer::new_zeroed(adv_bytes)?;
        let mut prompt_group_ids = AlignedTensorBuffer::new_zeroed(grp_bytes)?;

        let tok_slice = token_ids.as_mut_i64_slice()?;
        if self.config.pad_token_id != 0 {
            tok_slice.fill(self.config.pad_token_id);
        }
        let mask_slice = attention_mask.as_mut_slice();
        let rew_slice = rewards.as_mut_f32_slice()?;
        let adv_slice = advantages.as_mut_f32_slice()?;
        let grp_slice = prompt_group_ids.as_mut_u64_slice()?;

        for (b, r) in rollouts.iter().enumerate() {
            let copy_toks = r.token_ids.len().min(seq_len);
            let row_off = b * seq_len;
            tok_slice[row_off..row_off + copy_toks].copy_from_slice(&r.token_ids[..copy_toks]);

            if r.attention_mask.is_empty() {
                mask_slice[row_off..row_off + copy_toks].fill(1);
            } else {
                let copy_mask = r.attention_mask.len().min(seq_len);
                mask_slice[row_off..row_off + copy_mask]
                    .copy_from_slice(&r.attention_mask[..copy_mask]);
            }

            let r_copy = r.rewards.len().min(rew_cols);
            rew_slice[b * rew_cols..b * rew_cols + r_copy].copy_from_slice(&r.rewards[..r_copy]);

            let a_copy = r.advantages.len().min(adv_cols);
            adv_slice[b * adv_cols..b * adv_cols + a_copy].copy_from_slice(&r.advantages[..a_copy]);

            grp_slice[b] = r.prompt_group_id;
        }

        let rewards_shape = if scalar_rewards {
            vec![batch_size as i64]
        } else {
            vec![batch_size as i64, rew_cols as i64]
        };
        let advantages_shape = if scalar_advantages {
            vec![batch_size as i64]
        } else {
            vec![batch_size as i64, adv_cols as i64]
        };

        Ok(PackedRlvrBatch {
            batch_size,
            seq_len,
            epoch,
            rank: self.config.rank as u32,
            world_size: self.config.world_size as u32,
            token_ids: Arc::new(token_ids),
            attention_mask: Arc::new(attention_mask),
            rewards: Arc::new(rewards),
            rewards_shape,
            advantages: Arc::new(advantages),
            advantages_shape,
            prompt_group_ids: Arc::new(prompt_group_ids),
        })
    }

    /// Shuffle, shard across `(rank, world_size)`, and pack an entire RLVR epoch into batches.
    pub fn pack_rlvr_epoch(
        &self,
        rollouts: &[RlvrRollout],
        epoch: u64,
    ) -> Result<Vec<PackedRlvrBatch>> {
        let epoch_u32 = u32::try_from(epoch)
            .map_err(|_| DbError::InvalidArgument(format!("epoch {epoch} exceeds u32::MAX")))?;
        let shard = self.shard_indices(rollouts.len(), epoch);
        let mut batches = Vec::with_capacity(shard.len().div_ceil(self.config.batch_size));
        for chunk in shard.chunks(self.config.batch_size) {
            if self.config.drop_last && chunk.len() < self.config.batch_size {
                break;
            }
            let refs: Vec<&RlvrRollout> = chunk.iter().map(|&idx| &rollouts[idx]).collect();
            batches.push(self.pack_rlvr_batch(&refs, epoch_u32)?);
        }
        Ok(batches)
    }

    /// Stream an entire sharded RLVR epoch directly into a zero-copy `ShmTensorRing`.
    pub fn feed_rlvr_epoch_to_ring(
        &self,
        rollouts: &[RlvrRollout],
        epoch: u64,
        producer: &mut ShmTensorProducer,
        timeout: Duration,
    ) -> Result<usize> {
        let epoch_u32 = u32::try_from(epoch)
            .map_err(|_| DbError::InvalidArgument(format!("epoch {epoch} exceeds u32::MAX")))?;
        let shard = self.shard_indices(rollouts.len(), epoch);
        let mut pushed = 0usize;
        for chunk in shard.chunks(self.config.batch_size) {
            if self.config.drop_last && chunk.len() < self.config.batch_size {
                break;
            }
            let refs: Vec<&RlvrRollout> = chunk.iter().map(|&idx| &rollouts[idx]).collect();
            let batch = self.pack_rlvr_batch(&refs, epoch_u32)?;
            producer.push_rlvr_batch(&batch, timeout)?;
            pushed += 1;
        }
        Ok(pushed)
    }

    /// Pack a slice of VLA/AV robotics frames into a contiguous 64-byte aligned `PackedVlaBatch`.
    pub fn pack_vla_batch(
        &self,
        frames: &[&VlaRoboticsFrame],
        epoch: u32,
    ) -> Result<PackedVlaBatch> {
        if frames.is_empty() {
            return Err(DbError::InvalidArgument(
                "cannot pack an empty VLA batch".into(),
            ));
        }
        let batch_size = frames.len();
        let first = frames[0];
        let camera_shape = [
            first.camera_height,
            first.camera_width,
            first.camera_channels,
        ];
        let cam_frame_bytes = camera_shape[0]
            .checked_mul(camera_shape[1])
            .and_then(|v| v.checked_mul(camera_shape[2]))
            .ok_or_else(|| DbError::InvalidArgument("VLA camera shape overflow".into()))?;
        let lidar_point_dim = first.lidar_point_dim.max(1);
        let proprio_dim = first.proprio_state.len();
        let action_horizon = first.action_horizon;
        let action_dim = first.action_dim;
        let action_frame_elems = action_horizon
            .checked_mul(action_dim)
            .ok_or_else(|| DbError::InvalidArgument("VLA action shape overflow".into()))?;

        let mut max_lidar_points = 0usize;
        for (i, f) in frames.iter().enumerate() {
            if [f.camera_height, f.camera_width, f.camera_channels] != camera_shape
                || f.camera_rgb.len() != cam_frame_bytes
            {
                return Err(DbError::InvalidArgument(format!(
                    "VLA frame {i} camera shape/size mismatch"
                )));
            }
            if f.lidar_point_dim.max(1) != lidar_point_dim
                || !f.lidar_xyz.len().is_multiple_of(lidar_point_dim)
            {
                return Err(DbError::InvalidArgument(format!(
                    "VLA frame {i} lidar point_dim mismatch"
                )));
            }
            if f.proprio_state.len() != proprio_dim {
                return Err(DbError::InvalidArgument(format!(
                    "VLA frame {i} proprio_dim mismatch"
                )));
            }
            if f.action_horizon != action_horizon
                || f.action_dim != action_dim
                || f.action_chunk.len() != action_frame_elems
            {
                return Err(DbError::InvalidArgument(format!(
                    "VLA frame {i} action_chunk shape mismatch"
                )));
            }
            max_lidar_points = max_lidar_points.max(f.lidar_xyz.len() / lidar_point_dim);
        }

        let lidar_frame_elems = max_lidar_points
            .checked_mul(lidar_point_dim)
            .ok_or_else(|| DbError::InvalidArgument("VLA lidar elements overflow".into()))?;

        let cam_bytes = batch_size
            .checked_mul(cam_frame_bytes)
            .ok_or_else(|| DbError::InvalidArgument("VLA camera buffer byte size overflow".into()))?;
        let lidar_bytes = batch_size
            .checked_mul(lidar_frame_elems)
            .and_then(|v| v.checked_mul(size_of::<f32>()))
            .ok_or_else(|| DbError::InvalidArgument("VLA lidar buffer byte size overflow".into()))?;
        let proprio_bytes = batch_size
            .checked_mul(proprio_dim)
            .and_then(|v| v.checked_mul(size_of::<f32>()))
            .ok_or_else(|| {
                DbError::InvalidArgument("VLA proprio buffer byte size overflow".into())
            })?;
        let action_bytes = batch_size
            .checked_mul(action_frame_elems)
            .and_then(|v| v.checked_mul(size_of::<f32>()))
            .ok_or_else(|| DbError::InvalidArgument("VLA action buffer byte size overflow".into()))?;

        let mut camera_rgb = AlignedTensorBuffer::new_zeroed(cam_bytes)?;
        let mut lidar_xyz = AlignedTensorBuffer::new_zeroed(lidar_bytes)?;
        let mut proprio_state = AlignedTensorBuffer::new_zeroed(proprio_bytes)?;
        let mut action_chunk = AlignedTensorBuffer::new_zeroed(action_bytes)?;

        let cam_dst = camera_rgb.as_mut_slice();
        let lidar_dst = lidar_xyz.as_mut_f32_slice()?;
        let proprio_dst = proprio_state.as_mut_f32_slice()?;
        let action_dst = action_chunk.as_mut_f32_slice()?;

        for (b, f) in frames.iter().enumerate() {
            cam_dst[b * cam_frame_bytes..(b + 1) * cam_frame_bytes]
                .copy_from_slice(&f.camera_rgb);
            let l_copy = f.lidar_xyz.len();
            if l_copy > 0 {
                lidar_dst[b * lidar_frame_elems..b * lidar_frame_elems + l_copy]
                    .copy_from_slice(&f.lidar_xyz);
            }
            if proprio_dim > 0 {
                proprio_dst[b * proprio_dim..(b + 1) * proprio_dim]
                    .copy_from_slice(&f.proprio_state);
            }
            if action_frame_elems > 0 {
                action_dst[b * action_frame_elems..(b + 1) * action_frame_elems]
                    .copy_from_slice(&f.action_chunk);
            }
        }

        Ok(PackedVlaBatch {
            batch_size,
            camera_shape,
            max_lidar_points,
            lidar_point_dim,
            proprio_dim,
            action_horizon,
            action_dim,
            epoch,
            rank: self.config.rank as u32,
            world_size: self.config.world_size as u32,
            camera_rgb: Arc::new(camera_rgb),
            lidar_xyz: Arc::new(lidar_xyz),
            proprio_state: Arc::new(proprio_state),
            action_chunk: Arc::new(action_chunk),
        })
    }

    /// Shuffle, shard across `(rank, world_size)`, and pack an entire VLA robotics epoch.
    pub fn pack_vla_epoch(
        &self,
        frames: &[VlaRoboticsFrame],
        epoch: u64,
    ) -> Result<Vec<PackedVlaBatch>> {
        let epoch_u32 = u32::try_from(epoch)
            .map_err(|_| DbError::InvalidArgument(format!("epoch {epoch} exceeds u32::MAX")))?;
        let shard = self.shard_indices(frames.len(), epoch);
        let mut batches = Vec::with_capacity(shard.len().div_ceil(self.config.batch_size));
        for chunk in shard.chunks(self.config.batch_size) {
            if self.config.drop_last && chunk.len() < self.config.batch_size {
                break;
            }
            let refs: Vec<&VlaRoboticsFrame> = chunk.iter().map(|&idx| &frames[idx]).collect();
            batches.push(self.pack_vla_batch(&refs, epoch_u32)?);
        }
        Ok(batches)
    }

    /// Stream an entire sharded VLA robotics epoch directly into a zero-copy `ShmTensorRing`.
    pub fn feed_vla_epoch_to_ring(
        &self,
        frames: &[VlaRoboticsFrame],
        epoch: u64,
        producer: &mut ShmTensorProducer,
        timeout: Duration,
    ) -> Result<usize> {
        let epoch_u32 = u32::try_from(epoch)
            .map_err(|_| DbError::InvalidArgument(format!("epoch {epoch} exceeds u32::MAX")))?;
        let shard = self.shard_indices(frames.len(), epoch);
        let mut pushed = 0usize;
        for chunk in shard.chunks(self.config.batch_size) {
            if self.config.drop_last && chunk.len() < self.config.batch_size {
                break;
            }
            let refs: Vec<&VlaRoboticsFrame> = chunk.iter().map(|&idx| &frames[idx]).collect();
            let batch = self.pack_vla_batch(&refs, epoch_u32)?;
            producer.push_multimodal_batch(&batch, timeout)?;
            pushed += 1;
        }
        Ok(pushed)
    }

    /// Convenience helper returning all rank assignments across `0..world_size` for verification.
    pub fn verify_world_partition(
        total_samples: usize,
        world_size: usize,
        seed: u64,
        epoch: u64,
    ) -> Result<BTreeMap<usize, Vec<usize>>> {
        let mut out = BTreeMap::new();
        for rank in 0..world_size {
            let feeder = Self::new(FeederConfig::new(rank, world_size, seed, 1))?;
            out.insert(rank, feeder.shard_indices(total_samples, epoch));
        }
        Ok(out)
    }
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 6. O(log N) Priority Experience Replay (PER) SumTree (`PerSumTree`) + `PER01` Checkpoints
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// Binary checkpoint magic for `PerSumTree` (`"PER01"`).
pub const PER_CHECKPOINT_MAGIC: [u8; 5] = *b"PER01";
/// Binary checkpoint format version for `PerSumTree`.
pub const PER_CHECKPOINT_VERSION: u8 = 1;
/// Fixed byte header size of a `PER01` checkpoint before active slot entries.
pub const PER_CHECKPOINT_HEADER_SIZE: usize = 72;
/// Fixed byte size per active entry `(slot_idx: u64, sample_id: u64, leaf_weight: f64)`.
pub const PER_CHECKPOINT_ENTRY_SIZE: usize = 24;
/// Maximum allowed capacity for a single `PerSumTree` (DoS / OOM safety guard: 16M entries).
pub const MAX_PER_CAPACITY: usize = 16_777_216;
/// Maximum allowed `batch_size` for a single `PerSumTree::sample_batch` call (OOM safety guard).
pub const MAX_PER_SAMPLE_BATCH: usize = 1_048_576;
/// Upper bound on transformed leaf weight so `sum_tree` totals can never overflow to `f64::INFINITY`.
const MAX_PER_LEAF_WEIGHT: f64 = 1e150;
/// Default periodic exact bottom-up tree recalibration interval (in mutations).
pub const DEFAULT_PER_RECALIBRATE_INTERVAL: u64 = 4_096;

/// Configuration for `PerSumTree`.
#[derive(Debug, Clone, PartialEq)]
pub struct PerSumTreeConfig {
    /// Fixed ring-buffer capacity (`1..=MAX_PER_CAPACITY`).
    pub capacity: usize,
    /// Priority exponent `alpha >= 0.0` in `w_i = (p_i + eps)^alpha` (default `0.6`; `0.0` = uniform).
    pub alpha: f64,
    /// Additive smoothing constant `eps >= 0.0` preventing zero priority (default `1e-6`).
    pub eps: f64,
    /// Strictly positive floor `min_priority > 0.0` clamped on leaf weights (default `1e-9`).
    pub min_priority: f64,
    /// Number of leaf mutations between automatic exact bottom-up recalibrations (0 disables auto).
    pub recalibrate_interval: u64,
}

impl PerSumTreeConfig {
    /// Create a validated default PER configuration (`alpha = 0.6`, `eps = 1e-6`, `min_priority = 1e-9`).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            alpha: 0.6,
            eps: 1e-6,
            min_priority: 1e-9,
            recalibrate_interval: DEFAULT_PER_RECALIBRATE_INTERVAL,
        }
    }

    pub fn with_alpha(mut self, alpha: f64) -> Self {
        self.alpha = alpha;
        self
    }

    pub fn with_eps(mut self, eps: f64) -> Self {
        self.eps = eps;
        self
    }

    pub fn with_min_priority(mut self, min_priority: f64) -> Self {
        self.min_priority = min_priority;
        self
    }

    pub fn with_recalibrate_interval(mut self, interval: u64) -> Self {
        self.recalibrate_interval = interval;
        self
    }

    fn validate(&self) -> Result<()> {
        if self.capacity == 0 || self.capacity > MAX_PER_CAPACITY {
            return Err(DbError::InvalidArgument(format!(
                "PerSumTree capacity {} must be in 1..={MAX_PER_CAPACITY}",
                self.capacity
            )));
        }
        if !self.alpha.is_finite() || self.alpha < 0.0 || self.alpha > 16.0 {
            return Err(DbError::InvalidArgument(format!(
                "PerSumTree alpha {} must be finite and in [0.0, 16.0]",
                self.alpha
            )));
        }
        if !self.eps.is_finite() || self.eps < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "PerSumTree eps {} must be finite and >= 0.0",
                self.eps
            )));
        }
        if !self.min_priority.is_finite()
            || self.min_priority <= 0.0
            || self.min_priority > MAX_PER_LEAF_WEIGHT
        {
            return Err(DbError::InvalidArgument(format!(
                "PerSumTree min_priority {} must be finite and strictly > 0.0",
                self.min_priority
            )));
        }
        Ok(())
    }
}

/// Output of stratified priority sampling from `PerSumTree`.
#[derive(Debug, Clone, PartialEq)]
pub struct PerSampleBatch {
    /// Sampled rollout/experience IDs (length `batch_size`).
    pub sample_ids: Vec<u64>,
    /// Effective SumTree leaf priority weights `w_i = max((p_i + eps)^alpha, min_priority)`.
    pub priorities: Vec<f64>,
    /// Exact normalized importance-sampling weights `w_i = (N * P(i))^(-beta) / max_j w_j` in `(0, 1]`.
    pub importance_weights: Vec<f64>,
    /// Exact total priority mass `sum_k w_k` at sample time.
    pub total_priority: f64,
    /// Annealing exponent `beta` used for IS weights.
    pub beta: f64,
}

/// Production `O(log N)` Priority Experience Replay (PER) Binary Segment SumTree + MinTree.
///
/// Guarantees:
/// - **Exact `O(log N)`** `push`, `update_priority`, and stratified `sample_batch` (`O(B log N)`).
/// - **Fail-closed priority validation**: rejects `NaN`, `Inf`, and negative priorities with
///   `DbError::InvalidArgument`; clamps effective leaf weights strictly `>= min_priority > 0.0`.
/// - **Zero catastrophic floating-point drift**: every upward propagation recomputes
///   `parent = left + right` (pairwise summation) rather than delta-addition, plus periodic
///   full bottom-up `recalibrate()` over all leaves.
/// - **Exact global IS weights**: pairs a `MinTree` with the `SumTree` so
///   `w_i = (N * P(i))^(-beta) / max_{j in 0..N} (N * P(j))^(-beta)` is computed stably in
///   log-space as `exp(-beta * (ln(leaf_i) - ln(min_leaf)))` in `(0, 1]` without overflow.
/// - **Crash-safe `PER01` + CRC32C binary checkpoints** preserving exact ring slot positions.
#[derive(Debug, Clone)]
pub struct PerSumTree {
    capacity: usize,
    leaf_offset: usize,
    sum_tree: Vec<f64>,
    min_tree: Vec<f64>,
    slot_sample_ids: Vec<Option<u64>>,
    id_to_slot: HashMap<u64, usize>,
    write_cursor: usize,
    len: usize,
    alpha: f64,
    eps: f64,
    min_priority: f64,
    recalibrate_interval: u64,
    mutations_since_recalibrate: u64,
    recalibration_count: u64,
}

impl PerSumTree {
    /// Construct a new empty `PerSumTree` from a validated `PerSumTreeConfig`.
    pub fn with_config(config: PerSumTreeConfig) -> Result<Self> {
        config.validate()?;
        let leaf_offset = config.capacity.next_power_of_two();
        let tree_len = leaf_offset
            .checked_mul(2)
            .ok_or_else(|| DbError::InvalidArgument("PerSumTree size overflow".into()))?;
        Ok(Self {
            capacity: config.capacity,
            leaf_offset,
            sum_tree: vec![0.0; tree_len],
            min_tree: vec![f64::INFINITY; tree_len],
            slot_sample_ids: vec![None; config.capacity],
            id_to_slot: HashMap::with_capacity(config.capacity.min(4096)),
            write_cursor: 0,
            len: 0,
            alpha: config.alpha,
            eps: config.eps,
            min_priority: config.min_priority,
            recalibrate_interval: config.recalibrate_interval,
            mutations_since_recalibrate: 0,
            recalibration_count: 0,
        })
    }

    /// Convenience constructor using explicit `(capacity, alpha, eps, min_priority)`.
    pub fn new(capacity: usize, alpha: f64, eps: f64, min_priority: f64) -> Result<Self> {
        Self::with_config(
            PerSumTreeConfig::new(capacity)
                .with_alpha(alpha)
                .with_eps(eps)
                .with_min_priority(min_priority),
        )
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn alpha(&self) -> f64 {
        self.alpha
    }

    #[inline]
    pub fn eps(&self) -> f64 {
        self.eps
    }

    #[inline]
    pub fn min_priority_floor(&self) -> f64 {
        self.min_priority
    }

    #[inline]
    pub fn total_priority(&self) -> f64 {
        self.sum_tree[1]
    }

    #[inline]
    pub fn min_leaf_priority(&self) -> Option<f64> {
        if self.len == 0 {
            None
        } else {
            Some(self.min_tree[1])
        }
    }

    #[inline]
    pub fn recalibration_count(&self) -> u64 {
        self.recalibration_count
    }

    #[inline]
    pub fn contains(&self, sample_id: u64) -> bool {
        self.id_to_slot.contains_key(&sample_id)
    }

    /// Look up the effective stored leaf priority weight `w_i` for `sample_id` in `O(1)`.
    pub fn get_priority(&self, sample_id: u64) -> Option<f64> {
        let &slot = self.id_to_slot.get(&sample_id)?;
        Some(self.sum_tree[self.leaf_offset + slot])
    }

    /// Validate a non-negative finite raw priority and compute `max((priority + eps)^alpha, min_priority)`.
    fn compute_leaf_weight(&self, priority: f64) -> Result<f64> {
        if !priority.is_finite() || priority < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "PER priority {priority} must be finite and >= 0.0"
            )));
        }
        let shifted = priority + self.eps;
        if !shifted.is_finite() {
            return Err(DbError::InvalidArgument(format!(
                "PER priority {priority} + eps {} overflowed f64",
                self.eps
            )));
        }
        let pow = if self.alpha == 0.0 {
            1.0
        } else if self.alpha == 1.0 {
            shifted
        } else {
            shifted.powf(self.alpha)
        };
        if !pow.is_finite() || pow < 0.0 || pow > MAX_PER_LEAF_WEIGHT {
            return Err(DbError::InvalidArgument(format!(
                "PER transformed priority {pow} out of finite safe range"
            )));
        }
        let clamped = pow.max(self.min_priority);
        if !clamped.is_finite() || clamped <= 0.0 {
            return Err(DbError::InvalidArgument(
                "PER clamped priority must be finite and > 0.0".into(),
            ));
        }
        Ok(clamped)
    }

    /// Update leaf `slot` to `weight` and propagate exact sums and minimums upward in `O(log N)`.
    #[inline]
    fn set_leaf_weight(&mut self, slot: usize, weight: f64) {
        let mut idx = self.leaf_offset + slot;
        self.sum_tree[idx] = weight;
        self.min_tree[idx] = weight;
        idx >>= 1;
        while idx >= 1 {
            let left = idx << 1;
            let right = left | 1;
            self.sum_tree[idx] = self.sum_tree[left] + self.sum_tree[right];
            self.min_tree[idx] = self.min_tree[left].min(self.min_tree[right]);
            idx >>= 1;
        }
    }

    #[inline]
    fn maybe_recalibrate(&mut self) {
        self.mutations_since_recalibrate = self.mutations_since_recalibrate.saturating_add(1);
        if self.recalibrate_interval > 0
            && self.mutations_since_recalibrate >= self.recalibrate_interval
        {
            self.recalibrate();
        }
    }

    /// Exact `O(N)` bottom-up rebuild of all internal nodes in `sum_tree` and `min_tree`.
    ///
    /// Eliminates any accumulated floating-point rounding drift and verifies tree invariants.
    pub fn recalibrate(&mut self) {
        for slot in 0..self.capacity {
            let leaf_idx = self.leaf_offset + slot;
            if self.slot_sample_ids[slot].is_none() {
                self.sum_tree[leaf_idx] = 0.0;
                self.min_tree[leaf_idx] = f64::INFINITY;
            }
        }
        for leaf_idx in (self.leaf_offset + self.capacity)..(self.leaf_offset * 2) {
            self.sum_tree[leaf_idx] = 0.0;
            self.min_tree[leaf_idx] = f64::INFINITY;
        }
        for idx in (1..self.leaf_offset).rev() {
            let left = idx << 1;
            let right = left | 1;
            self.sum_tree[idx] = self.sum_tree[left] + self.sum_tree[right];
            self.min_tree[idx] = self.min_tree[left].min(self.min_tree[right]);
        }
        self.mutations_since_recalibrate = 0;
        self.recalibration_count = self.recalibration_count.saturating_add(1);
    }

    /// Compute the exact Neumaier compensated sum over all active leaves (for drift diagnostics).
    pub fn exact_leaf_sum(&self) -> f64 {
        let mut sum = 0.0f64;
        let mut comp = 0.0f64;
        for slot in 0..self.capacity {
            if self.slot_sample_ids[slot].is_some() {
                let x = self.sum_tree[self.leaf_offset + slot];
                let t = sum + x;
                if sum.abs() >= x.abs() {
                    comp += (sum - t) + x;
                } else {
                    comp += (x - t) + sum;
                }
                sum = t;
            }
        }
        sum + comp
    }

    /// Push `(sample_id, priority)` in `O(log N)`.
    ///
    /// - If `sample_id` is already present, updates its priority in place and returns `Ok(None)`.
    /// - Otherwise writes to the ring buffer slot `write_cursor`, returning `Ok(Some(evicted_id))`
    ///   when capacity was full and an older sample was evicted.
    /// - Rejects `NaN`, `Inf`, and negative `priority` fail-closed with `DbError::InvalidArgument`.
    pub fn push(&mut self, sample_id: u64, priority: f64) -> Result<Option<u64>> {
        let weight = self.compute_leaf_weight(priority)?;
        if let Some(&existing_slot) = self.id_to_slot.get(&sample_id) {
            let old_w = self.sum_tree[self.leaf_offset + existing_slot];
            let est_total = (self.sum_tree[1] - old_w) + weight;
            if !est_total.is_finite() {
                return Err(DbError::InvalidArgument(
                    "PER SumTree total priority overflow".into(),
                ));
            }
            self.set_leaf_weight(existing_slot, weight);
            self.maybe_recalibrate();
            return Ok(None);
        }

        let slot = self.write_cursor;
        let old_w = self.sum_tree[self.leaf_offset + slot];
        let est_total = (self.sum_tree[1] - old_w) + weight;
        if !est_total.is_finite() {
            return Err(DbError::InvalidArgument(
                "PER SumTree total priority overflow".into(),
            ));
        }

        let evicted = self.slot_sample_ids[slot].take();
        if let Some(old_id) = evicted {
            self.id_to_slot.remove(&old_id);
        } else {
            self.len += 1;
        }

        self.slot_sample_ids[slot] = Some(sample_id);
        self.id_to_slot.insert(sample_id, slot);
        self.write_cursor = (slot + 1) % self.capacity;
        self.set_leaf_weight(slot, weight);
        self.maybe_recalibrate();
        Ok(evicted)
    }

    /// Push a signed TD-error / advantage residual using `p_i = |td_error|`.
    pub fn push_td_error(&mut self, sample_id: u64, td_error: f64) -> Result<Option<u64>> {
        if !td_error.is_finite() {
            return Err(DbError::InvalidArgument(format!(
                "PER td_error {td_error} must be finite"
            )));
        }
        self.push(sample_id, td_error.abs())
    }

    /// Update an existing sample's priority in `O(log N)`.
    ///
    /// Always validates `new_priority` fail-closed before lookup. Returns `Ok(true)` if the sample
    /// was active and updated, or `Ok(false)` if it was already evicted from the ring buffer.
    pub fn update_priority(&mut self, sample_id: u64, new_priority: f64) -> Result<bool> {
        let weight = self.compute_leaf_weight(new_priority)?;
        let Some(&slot) = self.id_to_slot.get(&sample_id) else {
            return Ok(false);
        };
        let old_w = self.sum_tree[self.leaf_offset + slot];
        let est_total = (self.sum_tree[1] - old_w) + weight;
        if !est_total.is_finite() {
            return Err(DbError::InvalidArgument(
                "PER SumTree total priority overflow".into(),
            ));
        }
        self.set_leaf_weight(slot, weight);
        self.maybe_recalibrate();
        Ok(true)
    }

    /// Update an existing sample from a signed TD-error (`|td_error|`).
    pub fn update_td_error(&mut self, sample_id: u64, td_error: f64) -> Result<bool> {
        if !td_error.is_finite() {
            return Err(DbError::InvalidArgument(format!(
                "PER td_error {td_error} must be finite"
            )));
        }
        self.update_priority(sample_id, td_error.abs())
    }

    /// Atomically validate and apply a batch of `(sample_id, new_priority)` updates in `O(K log N)`.
    ///
    /// Validates ALL priorities before mutating the tree so invalid inputs leave state untouched.
    /// Returns the number of active samples updated.
    pub fn update_priorities(&mut self, updates: &[(u64, f64)]) -> Result<usize> {
        let mut weights = Vec::with_capacity(updates.len());
        for &(sample_id, priority) in updates {
            let weight = self.compute_leaf_weight(priority)?;
            weights.push((sample_id, weight));
        }
        let mut updated = 0usize;
        for (sample_id, weight) in weights {
            if let Some(&slot) = self.id_to_slot.get(&sample_id) {
                let old_w = self.sum_tree[self.leaf_offset + slot];
                let est_total = (self.sum_tree[1] - old_w) + weight;
                if !est_total.is_finite() {
                    return Err(DbError::InvalidArgument(
                        "PER SumTree total priority overflow".into(),
                    ));
                }
                self.set_leaf_weight(slot, weight);
                self.maybe_recalibrate();
                updated += 1;
            }
        }
        Ok(updated)
    }

    /// `O(log N)` prefix-sum tree descent guaranteed to land on an active occupied slot.
    fn find_prefix_slot(&self, mut target: f64) -> usize {
        debug_assert!(self.len > 0 && self.sum_tree[1] > 0.0);
        let mut idx = 1usize;
        while idx < self.leaf_offset {
            let left = idx << 1;
            let right = left | 1;
            let left_sum = self.sum_tree[left];
            let right_sum = self.sum_tree[right];
            if target < left_sum && left_sum > 0.0 {
                idx = left;
            } else if right_sum > 0.0 {
                target -= left_sum;
                idx = right;
            } else {
                // Floating-point boundary guard: right subtree is empty, so left MUST be non-empty.
                idx = left;
            }
        }
        idx - self.leaf_offset
    }

    /// Stratified `O(B log N)` sampling across `[0, total_priority]` with exact normalized IS weights.
    ///
    /// Computes:
    /// - `P(i) = w_i / total_priority`
    /// - `w_is(i) = (N * P(i))^(-beta) / max_{j in 0..N} (N * P(j))^(-beta)`
    ///   `= exp(-beta * (ln(w_i) - ln(min_w)))` in `(0, 1]`.
    pub fn sample_batch(
        &self,
        batch_size: usize,
        beta: f64,
        rng: &mut SplitMix64,
    ) -> Result<PerSampleBatch> {
        if batch_size == 0 || batch_size > MAX_PER_SAMPLE_BATCH {
            return Err(DbError::InvalidArgument(format!(
                "PER sample_batch batch_size {batch_size} must be in 1..={MAX_PER_SAMPLE_BATCH}"
            )));
        }
        if self.len == 0 {
            return Err(DbError::InvalidArgument(
                "cannot sample from an empty PerSumTree".into(),
            ));
        }
        if !beta.is_finite() || beta < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "PER beta {beta} must be finite and >= 0.0"
            )));
        }

        let total = self.sum_tree[1];
        let min_w = self.min_tree[1];
        if !total.is_finite() || total <= 0.0 || !min_w.is_finite() || min_w <= 0.0 {
            return Err(DbError::Corruption(
                "PER SumTree internal state is non-positive or non-finite".into(),
            ));
        }

        let ln_min_w = min_w.ln();
        let segment = total / (batch_size as f64);
        let mut sample_ids = Vec::with_capacity(batch_size);
        let mut priorities = Vec::with_capacity(batch_size);
        let mut importance_weights = Vec::with_capacity(batch_size);

        for i in 0..batch_size {
            let lo = segment * (i as f64);
            let hi = if i + 1 == batch_size {
                total
            } else {
                segment * ((i + 1) as f64)
            };
            let u = rng.next_f64_unit();
            let target = (lo + u * (hi - lo)).clamp(0.0, total);
            let slot = self.find_prefix_slot(target);
            let sample_id = self.slot_sample_ids[slot].ok_or_else(|| {
                DbError::Corruption(format!("PER SumTree landed on empty slot {slot}"))
            })?;
            let leaf_w = self.sum_tree[self.leaf_offset + slot];
            let is_w = if beta == 0.0 {
                1.0
            } else {
                let log_ratio = leaf_w.ln() - ln_min_w;
                let exponent = (-beta * log_ratio).min(0.0);
                exponent.exp().clamp(f64::MIN_POSITIVE, 1.0)
            };
            sample_ids.push(sample_id);
            priorities.push(leaf_w);
            importance_weights.push(is_w);
        }

        Ok(PerSampleBatch {
            sample_ids,
            priorities,
            importance_weights,
            total_priority: total,
            beta,
        })
    }

    /// Convenience seeded wrapper around `sample_batch`.
    pub fn sample_batch_seeded(
        &self,
        batch_size: usize,
        beta: f64,
        seed: u64,
    ) -> Result<PerSampleBatch> {
        let mut rng = SplitMix64::new(seed);
        self.sample_batch(batch_size, beta, &mut rng)
    }

    /// Serialize `PerSumTree` state into a compact crash-safe `PER01` + CRC32C binary checkpoint.
    pub fn to_checkpoint_bytes(&self) -> Vec<u8> {
        let total_len =
            PER_CHECKPOINT_HEADER_SIZE + self.len * PER_CHECKPOINT_ENTRY_SIZE + size_of::<u32>();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&PER_CHECKPOINT_MAGIC);
        out.push(PER_CHECKPOINT_VERSION);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(self.capacity as u64).to_le_bytes());
        out.extend_from_slice(&(self.len as u64).to_le_bytes());
        out.extend_from_slice(&(self.write_cursor as u64).to_le_bytes());
        out.extend_from_slice(&self.alpha.to_bits().to_le_bytes());
        out.extend_from_slice(&self.eps.to_bits().to_le_bytes());
        out.extend_from_slice(&self.min_priority.to_bits().to_le_bytes());
        out.extend_from_slice(&self.recalibrate_interval.to_le_bytes());
        out.extend_from_slice(&self.recalibration_count.to_le_bytes());
        debug_assert_eq!(out.len(), PER_CHECKPOINT_HEADER_SIZE);

        for slot in 0..self.capacity {
            if let Some(sample_id) = self.slot_sample_ids[slot] {
                let leaf_w = self.sum_tree[self.leaf_offset + slot];
                out.extend_from_slice(&(slot as u64).to_le_bytes());
                out.extend_from_slice(&sample_id.to_le_bytes());
                out.extend_from_slice(&leaf_w.to_bits().to_le_bytes());
            }
        }
        let checksum = crc32c(&out);
        out.extend_from_slice(&checksum.to_le_bytes());
        out
    }

    /// Restore a `PerSumTree` from a `PER01` + CRC32C binary checkpoint with strict validation.
    pub fn from_checkpoint_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_checkpoint_bytes_with_max_capacity(bytes, MAX_PER_CAPACITY)
    }

    /// Restore a `PerSumTree` from a `PER01` + CRC32C binary checkpoint with an explicit maximum
    /// capacity ceiling and sparse OOM-amplification protection.
    pub fn from_checkpoint_bytes_with_max_capacity(
        bytes: &[u8],
        max_capacity: usize,
    ) -> Result<Self> {
        let min_len = PER_CHECKPOINT_HEADER_SIZE + size_of::<u32>();
        if bytes.len() < min_len {
            return Err(DbError::Corruption(format!(
                "truncated PER01 checkpoint: {} bytes < minimum {min_len}",
                bytes.len()
            )));
        }
        if bytes[..5] != PER_CHECKPOINT_MAGIC {
            return Err(DbError::Corruption(format!(
                "corrupt PER01 magic: {:?}",
                &bytes[..5]
            )));
        }
        let version = bytes[5];
        if version != PER_CHECKPOINT_VERSION {
            return Err(DbError::Corruption(format!(
                "unsupported PER01 checkpoint version {version}"
            )));
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(DbError::Corruption(format!(
                "unsupported PER01 checkpoint flags 0x{flags:04x}"
            )));
        }

        let payload = &bytes[..bytes.len() - 4];
        let expected_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        let actual_crc = crc32c(payload);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "PER01 checkpoint CRC32C mismatch: expected 0x{expected_crc:08x}, computed 0x{actual_crc:08x}"
            )));
        }

        let read_u64 = |off: usize| -> u64 {
            u64::from_le_bytes(payload[off..off + 8].try_into().unwrap())
        };
        let capacity_u64 = read_u64(8);
        let len_u64 = read_u64(16);
        let write_cursor_u64 = read_u64(24);
        let alpha = f64::from_bits(read_u64(32));
        let eps = f64::from_bits(read_u64(40));
        let min_priority = f64::from_bits(read_u64(48));
        let recalibrate_interval = read_u64(56);
        let recalibration_count = read_u64(64);

        let capacity = usize::try_from(capacity_u64)
            .map_err(|_| DbError::Corruption("PER01 capacity overflows usize".into()))?;
        let len = usize::try_from(len_u64)
            .map_err(|_| DbError::Corruption("PER01 len overflows usize".into()))?;
        let write_cursor = usize::try_from(write_cursor_u64)
            .map_err(|_| DbError::Corruption("PER01 write_cursor overflows usize".into()))?;

        let cap_limit = max_capacity.min(MAX_PER_CAPACITY);
        if capacity == 0 || capacity > cap_limit {
            return Err(DbError::PayloadTooLarge(format!(
                "invalid PER01 capacity {capacity} (limit {cap_limit})"
            )));
        }
        if len > capacity || write_cursor >= capacity {
            return Err(DbError::Corruption(format!(
                "invalid PER01 geometry len={len} write_cursor={write_cursor} capacity={capacity}"
            )));
        }
        // Reject sparse OOM-amplification bombs (e.g. 76-byte checkpoint claiming capacity = 16M, len = 0)
        // while allowing standard default-capacity trees (<= 65,536) and populated large trees.
        let sparse_cap = 65_536usize
            .max(len.saturating_mul(64))
            .min(cap_limit);
        if capacity > sparse_cap {
            return Err(DbError::PayloadTooLarge(format!(
                "PER01 sparse checkpoint capacity {capacity} exceeds OOM safety ceiling {sparse_cap} for len={len}"
            )));
        }
        // Ring-buffer invariant: before the ring fills once, slots 0..len are contiguous and write_cursor == len.
        if len < capacity && write_cursor != len {
            return Err(DbError::Corruption(format!(
                "PER01 non-full tree requires write_cursor ({write_cursor}) == len ({len})"
            )));
        }

        let expected_payload_len = PER_CHECKPOINT_HEADER_SIZE
            .checked_add(
                len.checked_mul(PER_CHECKPOINT_ENTRY_SIZE)
                    .ok_or_else(|| DbError::Corruption("PER01 entry table size overflow".into()))?,
            )
            .ok_or_else(|| DbError::Corruption("PER01 payload size overflow".into()))?;
        if payload.len() != expected_payload_len {
            return Err(DbError::Corruption(format!(
                "PER01 payload size mismatch: expected {expected_payload_len}, got {}",
                payload.len()
            )));
        }

        let cfg = PerSumTreeConfig {
            capacity,
            alpha,
            eps,
            min_priority,
            recalibrate_interval,
        };
        cfg.validate()
            .map_err(|e| DbError::Corruption(format!("invalid PER01 config: {e}")))?;

        let mut tree = Self::with_config(cfg)?;
        tree.write_cursor = write_cursor;
        tree.len = len;

        for i in 0..len {
            let off = PER_CHECKPOINT_HEADER_SIZE + i * PER_CHECKPOINT_ENTRY_SIZE;
            let slot_u64 = u64::from_le_bytes(payload[off..off + 8].try_into().unwrap());
            let sample_id = u64::from_le_bytes(payload[off + 8..off + 16].try_into().unwrap());
            let leaf_w = f64::from_bits(u64::from_le_bytes(
                payload[off + 16..off + 24].try_into().unwrap(),
            ));
            let slot = usize::try_from(slot_u64)
                .map_err(|_| DbError::Corruption("PER01 slot index overflows usize".into()))?;
            if slot >= capacity {
                return Err(DbError::Corruption(format!(
                    "PER01 slot index {slot} >= capacity {capacity}"
                )));
            }
            if len < capacity && slot >= len {
                return Err(DbError::Corruption(format!(
                    "PER01 non-full tree slot index {slot} >= len {len}"
                )));
            }
            if !leaf_w.is_finite() || leaf_w < min_priority || leaf_w > MAX_PER_LEAF_WEIGHT {
                return Err(DbError::Corruption(format!(
                    "PER01 invalid leaf weight {leaf_w} at slot {slot} (must be in [{min_priority}, {MAX_PER_LEAF_WEIGHT}])"
                )));
            }
            if tree.slot_sample_ids[slot].is_some() {
                return Err(DbError::Corruption(format!(
                    "PER01 duplicate slot index {slot}"
                )));
            }
            if tree.id_to_slot.contains_key(&sample_id) {
                return Err(DbError::Corruption(format!(
                    "PER01 duplicate sample_id {sample_id}"
                )));
            }
            tree.slot_sample_ids[slot] = Some(sample_id);
            tree.id_to_slot.insert(sample_id, slot);
            tree.sum_tree[tree.leaf_offset + slot] = leaf_w;
            tree.min_tree[tree.leaf_offset + slot] = leaf_w;
        }

        tree.recalibrate();
        tree.recalibration_count = recalibration_count;
        if tree.len > 0 && (!tree.sum_tree[1].is_finite() || tree.sum_tree[1] <= 0.0) {
            return Err(DbError::Corruption(
                "PER01 reconstructed total_priority is non-finite or non-positive".into(),
            ));
        }
        Ok(tree)
    }

    /// Crash-safely persist a `PER01` checkpoint to disk via atomic temp-file + `sync_all` + rename.
    pub fn save_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        validate_ring_path(path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("per.ckpt");
        #[cfg(unix)]
        let seq = SHM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(unix))]
        let seq = 0u64;
        let tmp_path = parent.join(format!(".{fname}.{}.{}.tmp", std::process::id(), seq));

        let data = self.to_checkpoint_bytes();
        let write_res: Result<()> = (|| {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                let flags = shm_sys::O_NOFOLLOW | shm_sys::O_NONBLOCK;
                if flags != 0 {
                    opts.custom_flags(flags);
                }
            }
            let mut f = opts.open(&tmp_path)?;
            io::Write::write_all(&mut f, &data)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }

    /// Load and validate a `PER01` checkpoint from disk.
    pub fn load_checkpoint(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        validate_ring_path(path)?;
        let bytes = fs::read(path)?;
        Self::from_checkpoint_bytes(&bytes)
    }
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 7. Live Hot+Cold GRPO Group-Balanced Distributed Rollout Sampler & Resumable Cursors (`TDBCUR01`)
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// Cursor token prefix for TrajectDB distributed training stream cursors.
pub const STREAM_CURSOR_PREFIX: &str = "TDBCUR01";
/// Maximum accepted cursor token length (DoS guard).
pub const MAX_STREAM_CURSOR_BYTES: usize = 16_384;
/// Default variance threshold below which a GRPO group is considered zero-variance (all-pass/all-fail).
const ZERO_VARIANCE_TOLERANCE: f64 = 1e-12;

/// Group id of one GRPO advantage cohort: the prompt group refined by policy checkpoint
/// `(generation_id, policy_version)`.
///
/// Rollouts from different checkpoints must never share an advantage baseline, so every feed
/// that normalizes rewards (live stream, shared-memory export) derives its group key from this
/// shared function. When no checkpoint is known (empty generation and version 0) the base id is
/// returned unchanged.
pub fn grpo_checkpoint_group_id(
    base_group_id: u64,
    generation_id: &str,
    policy_version: u64,
) -> u64 {
    if generation_id.is_empty() && policy_version == 0 {
        return base_group_id;
    }
    let mut buf = Vec::with_capacity(32 + generation_id.len());
    buf.extend_from_slice(b"tdb-grpo-checkpoint-group-v1\0");
    buf.extend_from_slice(&base_group_id.to_le_bytes());
    buf.extend_from_slice(&policy_version.to_le_bytes());
    buf.extend_from_slice(&(generation_id.len() as u64).to_le_bytes());
    buf.extend_from_slice(generation_id.as_bytes());
    let h = blake3_hash(&buf);
    u64::from_le_bytes(h[..8].try_into().unwrap())
}

/// Single RLVR rollout record ingested into `GrpoStreamSampler` (hot memtable or cold columnar tier).
#[derive(Debug, Clone, PartialEq)]
pub struct GrpoRolloutRecord {
    pub rollout_id: u64,
    pub rollout_group_id: u64,
    pub tenant_id: String,
    /// Policy generation the rollout was sampled from (empty when unknown).
    pub generation_id: String,
    pub policy_version: u64,
    pub token_ids: Vec<i64>,
    pub attention_mask: Vec<u8>,
    pub reward: f32,
}

impl GrpoRolloutRecord {
    fn validate(&self) -> Result<()> {
        if self.tenant_id.is_empty() {
            return Err(DbError::InvalidArgument(
                "GrpoRolloutRecord tenant_id must not be empty".into(),
            ));
        }
        if !self.reward.is_finite() {
            return Err(DbError::InvalidArgument(format!(
                "GrpoRolloutRecord {} reward {} must be finite",
                self.rollout_id, self.reward
            )));
        }
        if self.token_ids.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "GrpoRolloutRecord {} token_ids must not be empty",
                self.rollout_id
            )));
        }
        if !self.attention_mask.is_empty() && self.attention_mask.len() != self.token_ids.len() {
            return Err(DbError::InvalidArgument(format!(
                "GrpoRolloutRecord {} attention_mask len {} != token_ids len {}",
                self.rollout_id,
                self.attention_mask.len(),
                self.token_ids.len()
            )));
        }
        Ok(())
    }
}

/// Flushed columnar batch of RLVR rollouts stored in the cold tier of `GrpoStreamSampler`
/// (zero intermediate Parquet dumps!).
#[derive(Debug, Clone, PartialEq)]
pub struct ColdRolloutBatch {
    pub rollout_ids: Vec<u64>,
    pub rollout_group_ids: Vec<u64>,
    pub tenant_ids: Vec<String>,
    pub generation_ids: Vec<String>,
    pub policy_versions: Vec<u64>,
    pub rewards: Vec<f32>,
    /// Start/end offsets into `token_ids_flat` and `attention_mask_flat` (length `len() + 1`).
    pub token_offsets: Vec<usize>,
    pub token_ids_flat: Vec<i64>,
    pub attention_mask_flat: Vec<u8>,
}

impl ColdRolloutBatch {
    /// Pack a slice of `GrpoRolloutRecord`s directly into a contiguous columnar `ColdRolloutBatch`.
    pub fn from_records(records: &[GrpoRolloutRecord]) -> Result<Self> {
        let n = records.len();
        let total_tokens: usize = records.iter().map(|r| r.token_ids.len()).sum();
        let mut rollout_ids = Vec::with_capacity(n);
        let mut rollout_group_ids = Vec::with_capacity(n);
        let mut tenant_ids = Vec::with_capacity(n);
        let mut generation_ids = Vec::with_capacity(n);
        let mut policy_versions = Vec::with_capacity(n);
        let mut rewards = Vec::with_capacity(n);
        let mut token_offsets = Vec::with_capacity(n + 1);
        let mut token_ids_flat = Vec::with_capacity(total_tokens);
        let mut attention_mask_flat = Vec::with_capacity(total_tokens);
        token_offsets.push(0);

        for r in records {
            r.validate()?;
            rollout_ids.push(r.rollout_id);
            rollout_group_ids.push(r.rollout_group_id);
            tenant_ids.push(r.tenant_id.clone());
            generation_ids.push(r.generation_id.clone());
            policy_versions.push(r.policy_version);
            rewards.push(r.reward);
            token_ids_flat.extend_from_slice(&r.token_ids);
            if r.attention_mask.is_empty() {
                attention_mask_flat.extend(std::iter::repeat_n(1u8, r.token_ids.len()));
            } else {
                attention_mask_flat.extend_from_slice(&r.attention_mask);
            }
            token_offsets.push(token_ids_flat.len());
        }

        Ok(Self {
            rollout_ids,
            rollout_group_ids,
            tenant_ids,
            generation_ids,
            policy_versions,
            rewards,
            token_offsets,
            token_ids_flat,
            attention_mask_flat,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.rollout_ids.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rollout_ids.is_empty()
    }

    /// Validate structural invariants of a `ColdRolloutBatch` before ingestion.
    pub fn validate(&self) -> Result<()> {
        let n = self.rollout_ids.len();
        if self.rollout_group_ids.len() != n
            || self.tenant_ids.len() != n
            || self.generation_ids.len() != n
            || self.policy_versions.len() != n
            || self.rewards.len() != n
            || self.token_offsets.len() != n + 1
        {
            return Err(DbError::InvalidArgument(
                "ColdRolloutBatch column lengths do not match".into(),
            ));
        }
        if self.token_ids_flat.len() != self.attention_mask_flat.len() {
            return Err(DbError::InvalidArgument(
                "ColdRolloutBatch token_ids_flat and attention_mask_flat lengths differ".into(),
            ));
        }
        if self.token_offsets[0] != 0 || self.token_offsets[n] != self.token_ids_flat.len() {
            return Err(DbError::InvalidArgument(
                "ColdRolloutBatch token_offsets boundaries invalid".into(),
            ));
        }
        for i in 0..n {
            if self.tenant_ids[i].is_empty() {
                return Err(DbError::InvalidArgument(format!(
                    "ColdRolloutBatch row {i} has empty tenant_id"
                )));
            }
            if !self.rewards[i].is_finite() {
                return Err(DbError::InvalidArgument(format!(
                    "ColdRolloutBatch row {i} reward is non-finite"
                )));
            }
            let s = self.token_offsets[i];
            let e = self.token_offsets[i + 1];
            if e <= s || e > self.token_ids_flat.len() {
                return Err(DbError::InvalidArgument(format!(
                    "ColdRolloutBatch row {i} has empty or out-of-bounds token slice [{s}..{e})"
                )));
            }
        }
        Ok(())
    }

    fn row_as_record(&self, idx: usize) -> GrpoRolloutRecord {
        let s = self.token_offsets[idx];
        let e = self.token_offsets[idx + 1];
        GrpoRolloutRecord {
            rollout_id: self.rollout_ids[idx],
            rollout_group_id: self.rollout_group_ids[idx],
            tenant_id: self.tenant_ids[idx].clone(),
            generation_id: self.generation_ids[idx].clone(),
            policy_version: self.policy_versions[idx],
            token_ids: self.token_ids_flat[s..e].to_vec(),
            attention_mask: self.attention_mask_flat[s..e].to_vec(),
            reward: self.rewards[idx],
        }
    }
}

/// Configuration for `GrpoStreamSampler` multi-rank sampling.
#[derive(Debug, Clone)]
pub struct GrpoSamplerConfig {
    /// Strict tenant scope: ONLY rollouts matching this `tenant_id` are ever visible.
    pub tenant_id: String,
    /// Minimum policy version inclusive (`rollout.policy_version >= min_policy_version`).
    pub min_policy_version: u64,
    /// Minimum completions required per `rollout_group_id` (e.g. `G = 4, 8, 16`).
    pub min_group_size: usize,
    /// Optional cap on completions taken per group (deterministically lowest `rollout_id`s).
    pub max_group_size: Option<usize>,
    /// Skip all-pass / all-fail groups with zero reward variance (`var_g <= 1e-12`).
    pub skip_zero_variance_groups: bool,
    /// Numerical stability epsilon in `std_g = sqrt(var_g) + eps` (default `1e-8`).
    pub advantage_eps: f64,
    /// Number of complete GRPO groups packed into each micro-batch (`>= 1`).
    pub groups_per_batch: usize,
    /// Token ID used when dynamically right-padding variable-length completions.
    pub pad_token_id: i64,
    /// Optional maximum token sequence length clamp.
    pub max_seq_len: Option<usize>,
    /// Optional 32-byte HMAC-SHA256 signing key for `TDBCUR01` cursor tokens.
    pub cursor_signing_key: Option<[u8; 32]>,
}

impl GrpoSamplerConfig {
    pub fn new(tenant_id: impl Into<String>, min_group_size: usize, groups_per_batch: usize) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            min_policy_version: 0,
            min_group_size,
            max_group_size: None,
            skip_zero_variance_groups: true,
            advantage_eps: 1e-8,
            groups_per_batch,
            pad_token_id: 0,
            max_seq_len: None,
            cursor_signing_key: None,
        }
    }

    pub fn with_min_policy_version(mut self, version: u64) -> Self {
        self.min_policy_version = version;
        self
    }

    pub fn with_max_group_size(mut self, max_g: Option<usize>) -> Self {
        self.max_group_size = max_g;
        self
    }

    pub fn with_skip_zero_variance_groups(mut self, skip: bool) -> Self {
        self.skip_zero_variance_groups = skip;
        self
    }

    pub fn with_advantage_eps(mut self, eps: f64) -> Self {
        self.advantage_eps = eps;
        self
    }

    pub fn with_pad_token_id(mut self, pad_token_id: i64) -> Self {
        self.pad_token_id = pad_token_id;
        self
    }

    pub fn with_max_seq_len(mut self, max_seq_len: Option<usize>) -> Self {
        self.max_seq_len = max_seq_len;
        self
    }

    pub fn with_cursor_signing_key(mut self, key: [u8; 32]) -> Self {
        self.cursor_signing_key = Some(key);
        self
    }

    fn validate(&self) -> Result<()> {
        if self.tenant_id.is_empty() {
            return Err(DbError::InvalidArgument(
                "GrpoSamplerConfig tenant_id must not be empty".into(),
            ));
        }
        if self.min_group_size < 2 {
            return Err(DbError::InvalidArgument(format!(
                "GrpoSamplerConfig min_group_size {} must be >= 2 for group advantage normalization",
                self.min_group_size
            )));
        }
        if let Some(max_g) = self.max_group_size
            && max_g < self.min_group_size
        {
            return Err(DbError::InvalidArgument(format!(
                "GrpoSamplerConfig max_group_size {max_g} < min_group_size {}",
                self.min_group_size
            )));
        }
        if !self.advantage_eps.is_finite() || self.advantage_eps <= 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "GrpoSamplerConfig advantage_eps {} must be finite and > 0.0",
                self.advantage_eps
            )));
        }
        if self.groups_per_batch == 0 {
            return Err(DbError::InvalidArgument(
                "GrpoSamplerConfig groups_per_batch must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Fault-tolerant resumable distributed cursor (`TDBCUR01` Base64/JSON + CRC32C + optional HMAC-SHA256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributedStreamCursor {
    pub epoch: u64,
    pub rank: u32,
    pub world_size: u32,
    /// Next micro-batch sequence number to emit upon resume.
    pub seq_cursor: u64,
    /// Exact number of complete GRPO groups already consumed on this rank.
    pub groups_consumed: u64,
    pub seed: u64,
    pub tenant_id: String,
    pub min_policy_version: u64,
    /// BLAKE3-derived fingerprint of this rank's deterministically ordered group partition.
    pub partition_fingerprint: u64,
}

#[inline]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl DistributedStreamCursor {
    /// Encode cursor into a checksummed (and optionally HMAC-SHA256 signed) `TDBCUR01` opaque token.
    pub fn encode_token(&self, signing_key: Option<&[u8; 32]>) -> String {
        let mut obj = BTreeMap::new();
        obj.insert("v".to_string(), JsonValue::Int(1));
        obj.insert("epoch".to_string(), JsonValue::String(self.epoch.to_string()));
        obj.insert("rank".to_string(), JsonValue::Int(self.rank as i64));
        obj.insert(
            "world_size".to_string(),
            JsonValue::Int(self.world_size as i64),
        );
        obj.insert(
            "seq_cursor".to_string(),
            JsonValue::String(self.seq_cursor.to_string()),
        );
        obj.insert(
            "groups_consumed".to_string(),
            JsonValue::String(self.groups_consumed.to_string()),
        );
        obj.insert("seed".to_string(), JsonValue::String(self.seed.to_string()));
        obj.insert(
            "tenant_id".to_string(),
            JsonValue::String(self.tenant_id.clone()),
        );
        obj.insert(
            "min_policy_version".to_string(),
            JsonValue::String(self.min_policy_version.to_string()),
        );
        obj.insert(
            "partition_fingerprint".to_string(),
            JsonValue::String(self.partition_fingerprint.to_string()),
        );
        let canon_json = JsonValue::Object(obj).to_canonical_string();
        let b64 = base64_encode(canon_json.as_bytes());
        let crc = crc32c_append(crc32c(b"TDBCUR01."), canon_json.as_bytes());
        if let Some(key) = signing_key {
            let mut mac_input = Vec::with_capacity(9 + canon_json.len());
            mac_input.extend_from_slice(b"TDBCUR01.");
            mac_input.extend_from_slice(canon_json.as_bytes());
            let mac = hmac_sha256(key, &mac_input);
            format!(
                "{STREAM_CURSOR_PREFIX}.{b64}.{crc:08x}.{}",
                hex_encode(&mac)
            )
        } else {
            format!("{STREAM_CURSOR_PREFIX}.{b64}.{crc:08x}")
        }
    }

    /// Decode and strictly verify a `TDBCUR01` cursor token (CRC32C + optional HMAC-SHA256).
    pub fn decode_token(token: &str, signing_key: Option<&[u8; 32]>) -> Result<Self> {
        if token.len() > MAX_STREAM_CURSOR_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "cursor token size {} exceeds {MAX_STREAM_CURSOR_BYTES} byte limit",
                token.len()
            )));
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 && parts.len() != 4 {
            return Err(DbError::Corruption(
                "malformed TDBCUR01 cursor token segment count".into(),
            ));
        }
        if parts[0] != STREAM_CURSOR_PREFIX {
            return Err(DbError::Corruption(format!(
                "invalid cursor token prefix {:?}",
                parts[0]
            )));
        }
        if parts[2].len() != 8 {
            return Err(DbError::Corruption(
                "invalid TDBCUR01 CRC32C hex length".into(),
            ));
        }
        let expected_crc = u32::from_str_radix(parts[2], 16)
            .map_err(|_| DbError::Corruption("invalid TDBCUR01 CRC32C hex".into()))?;
        let raw_json = base64_decode_bounded(parts[1], 12_288)
            .map_err(|e| DbError::Corruption(format!("invalid TDBCUR01 base64: {e}")))?;
        let actual_crc = crc32c_append(crc32c(b"TDBCUR01."), &raw_json);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "TDBCUR01 CRC32C mismatch: expected 0x{expected_crc:08x}, computed 0x{actual_crc:08x}"
            )));
        }

        match (signing_key, parts.get(3)) {
            (Some(key), Some(mac_hex)) => {
                let got_mac = hex_decode(mac_hex)
                    .map_err(|_| DbError::Corruption("invalid TDBCUR01 HMAC hex".into()))?;
                if got_mac.len() != 32 {
                    return Err(DbError::Corruption(
                        "invalid TDBCUR01 HMAC length (expected 32 bytes)".into(),
                    ));
                }
                let mut mac_input = Vec::with_capacity(9 + raw_json.len());
                mac_input.extend_from_slice(b"TDBCUR01.");
                mac_input.extend_from_slice(&raw_json);
                let expected_mac = hmac_sha256(key, &mac_input);
                if !ct_eq_bytes(&got_mac, &expected_mac) {
                    return Err(DbError::PermissionDenied(
                        "TDBCUR01 cursor HMAC-SHA256 signature verification failed".into(),
                    ));
                }
            }
            (Some(_), None) => {
                return Err(DbError::PermissionDenied(
                    "unsigned TDBCUR01 cursor rejected when signing key is enforced".into(),
                ));
            }
            (None, Some(mac_hex)) => {
                let got_mac = hex_decode(mac_hex)
                    .map_err(|_| DbError::Corruption("invalid TDBCUR01 trailing HMAC hex".into()))?;
                if got_mac.len() != 32 {
                    return Err(DbError::Corruption(
                        "invalid TDBCUR01 trailing HMAC length".into(),
                    ));
                }
            }
            (None, None) => {}
        }

        let json_str = std::str::from_utf8(&raw_json)
            .map_err(|_| DbError::Corruption("TDBCUR01 payload is not valid UTF-8".into()))?;
        let val = json::parse(json_str)
            .map_err(|e| DbError::Corruption(format!("TDBCUR01 JSON parse error: {e}")))?;
        let ver = val.get("v").and_then(|x| x.as_u64()).unwrap_or(0);
        if ver != 1 {
            return Err(DbError::Corruption(format!(
                "unsupported TDBCUR01 version {ver}"
            )));
        }
        let epoch = val
            .get("epoch")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing epoch".into()))?;
        let rank_u64 = val
            .get("rank")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing rank".into()))?;
        let world_size_u64 = val
            .get("world_size")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing world_size".into()))?;
        let seq_cursor = val
            .get("seq_cursor")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing seq_cursor".into()))?;
        let groups_consumed = val
            .get("groups_consumed")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing groups_consumed".into()))?;
        let seed = val
            .get("seed")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing seed".into()))?;
        let tenant_id = val
            .get("tenant_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing tenant_id".into()))?
            .to_string();
        let min_policy_version = val
            .get("min_policy_version")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing min_policy_version".into()))?;
        let partition_fingerprint = val
            .get("partition_fingerprint")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("TDBCUR01 missing partition_fingerprint".into()))?;

        let rank = u32::try_from(rank_u64)
            .map_err(|_| DbError::Corruption("TDBCUR01 rank overflows u32".into()))?;
        let world_size = u32::try_from(world_size_u64)
            .map_err(|_| DbError::Corruption("TDBCUR01 world_size overflows u32".into()))?;
        if world_size == 0 || rank >= world_size {
            return Err(DbError::Corruption(format!(
                "TDBCUR01 invalid rank {rank} for world_size {world_size}"
            )));
        }

        Ok(Self {
            epoch,
            rank,
            world_size,
            seq_cursor,
            groups_consumed,
            seed,
            tenant_id,
            min_policy_version,
            partition_fingerprint,
        })
    }
}

/// Telemetry emitted alongside `GrpoStreamSampler` batch generation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrpoSamplingStats {
    pub total_rollouts_scanned: usize,
    pub hot_rollouts_scanned: usize,
    pub cold_rollouts_scanned: usize,
    pub filtered_other_tenant: usize,
    pub filtered_stale_policy: usize,
    pub incomplete_groups_skipped: usize,
    pub zero_variance_groups_skipped: usize,
    pub eligible_groups_total: usize,
    pub rank_groups_assigned: usize,
    pub batches_emitted: usize,
}

/// One packed GRPO micro-batch containing complete prompt groups, exact normalized advantages,
/// 64-byte aligned zero-copy tensors, and a resumable `TDBCUR01` cursor token.
#[derive(Debug, Clone)]
pub struct GrpoMicroBatch {
    pub batch_seq: u64,
    pub epoch: u64,
    pub rank: u32,
    pub world_size: u32,
    pub tenant_id: String,
    pub group_count: usize,
    pub rollout_ids: Vec<u64>,
    pub policy_versions: Vec<u64>,
    pub packed: PackedRlvrBatch,
    pub next_cursor: DistributedStreamCursor,
    pub cursor_token: String,
}

impl GrpoMicroBatch {
    /// Encode this GRPO micro-batch directly as an Apache Arrow `RecordBatch` (for Arrow Flight `DoGet`).
    pub fn to_arrow_record_batch(&self) -> Result<RecordBatch> {
        pack_grpo_batch_to_arrow(self)
    }

    /// Encode this GRPO micro-batch into a self-contained `TDBDL1` binary wire frame with CRC32C
    /// and embedded `TDBCUR01` cursor token.
    pub fn to_dlpack_stream_frame(&self, final_frame: bool) -> Result<Vec<u8>> {
        let token_shape = [self.packed.batch_size as i64, self.packed.seq_len as i64];
        let mask_shape = [self.packed.batch_size as i64, self.packed.seq_len as i64];
        let row_shape = [self.packed.batch_size as i64];
        let rollout_id_buf = AlignedTensorBuffer::from_u64_slice(&self.rollout_ids)?;
        let policy_ver_buf = AlignedTensorBuffer::from_u64_slice(&self.policy_versions)?;

        let tensors = [
            NamedTensorRef {
                name: "token_ids",
                dtype: DLDataType::i64(),
                shape: &token_shape,
                bytes: self.packed.token_ids.as_slice(),
            },
            NamedTensorRef {
                name: "attention_mask",
                dtype: DLDataType::u8(),
                shape: &mask_shape,
                bytes: self.packed.attention_mask.as_slice(),
            },
            NamedTensorRef {
                name: "rewards",
                dtype: DLDataType::f32(),
                shape: &self.packed.rewards_shape,
                bytes: self.packed.rewards.as_slice(),
            },
            NamedTensorRef {
                name: "advantages",
                dtype: DLDataType::f32(),
                shape: &self.packed.advantages_shape,
                bytes: self.packed.advantages.as_slice(),
            },
            NamedTensorRef {
                name: "prompt_group_ids",
                dtype: DLDataType::u64(),
                shape: &row_shape,
                bytes: self.packed.prompt_group_ids.as_slice(),
            },
            NamedTensorRef {
                name: "rollout_ids",
                dtype: DLDataType::u64(),
                shape: &row_shape,
                bytes: rollout_id_buf.as_slice(),
            },
            NamedTensorRef {
                name: "policy_versions",
                dtype: DLDataType::u64(),
                shape: &row_shape,
                bytes: policy_ver_buf.as_slice(),
            },
        ];

        let mut flags = TDBDL1_FLAG_CRC32C | TDBDL1_FLAG_HAS_CURSOR;
        if final_frame {
            flags |= TDBDL1_FLAG_FINAL_FRAME;
        }
        let epoch_u32 = u32::try_from(self.epoch).map_err(|_| {
            DbError::InvalidArgument(format!(
                "GRPO batch epoch {} exceeds TDBDL1 u32::MAX limit",
                self.epoch
            ))
        })?;
        encode_dlpack_stream_frame(
            &tensors,
            epoch_u32,
            self.rank,
            self.world_size,
            self.batch_seq,
            flags,
            Some(&self.cursor_token),
        )
    }
}

/// Live Hot+Cold GRPO Group-Balanced Distributed Rollout Sampler.
///
/// Streams directly from BOTH live hot memtable buffers (`ingest_rollout`) and flushed columnar
/// batches (`ingest_batch` / `flush_hot_to_cold`) with ZERO Parquet intermediate dumps, enforcing
/// strict tenant isolation, bounded policy-version freshness, exact GRPO group advantage
/// normalization, deterministic zero-overlap multi-rank sharding, and `TDBCUR01` resumable cursors.
#[derive(Debug, Default, Clone)]
pub struct GrpoStreamSampler {
    hot_buffer: Vec<GrpoRolloutRecord>,
    cold_batches: Vec<ColdRolloutBatch>,
}

struct EligibleGroup {
    group_id: u64,
    members: Vec<(GrpoRolloutRecord, f32)>, // (record, exact normalized advantage)
}

struct RankEmitParams {
    rank: u32,
    world_size: u32,
    epoch: u64,
    seed: u64,
    start_groups_consumed: u64,
    start_seq_cursor: u64,
    expected_fingerprint: Option<u64>,
    max_batches: Option<usize>,
    max_wire_bytes: Option<usize>,
}

fn estimate_grpo_frame_wire_bytes(
    batch_size: usize,
    seq_len: usize,
    cursor_token_len: usize,
) -> Option<usize> {
    let tok_elems = batch_size.checked_mul(seq_len)?;
    let tensor_lens = [
        tok_elems.checked_mul(8)?,
        tok_elems,
        batch_size.checked_mul(4)?,
        batch_size.checked_mul(4)?,
        batch_size.checked_mul(8)?,
        batch_size.checked_mul(8)?,
        batch_size.checked_mul(8)?,
    ];
    let mut pos = TDBDL1_HEADER_SIZE
        .checked_add(tensor_lens.len().checked_mul(SHM_BUNDLE_DESC_SIZE)?)?
        .checked_add(cursor_token_len)?;
    for len in tensor_lens {
        pos = align_up(pos, TENSOR_ALIGNMENT)?.checked_add(len)?;
    }
    Some(pos)
}

impl GrpoStreamSampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn hot_len(&self) -> usize {
        self.hot_buffer.len()
    }

    pub fn cold_batch_count(&self) -> usize {
        self.cold_batches.len()
    }

    pub fn cold_len(&self) -> usize {
        self.cold_batches.iter().map(ColdRolloutBatch::len).sum()
    }

    pub fn total_rollouts(&self) -> usize {
        self.hot_len() + self.cold_len()
    }

    /// Ingest a single live rollout directly into the hot memtable buffer.
    pub fn ingest_rollout(&mut self, rollout: GrpoRolloutRecord) -> Result<()> {
        rollout.validate()?;
        self.hot_buffer.push(rollout);
        Ok(())
    }

    /// Ingest a slice/iterator of live rollouts into the hot memtable buffer atomically.
    pub fn ingest_rollouts(
        &mut self,
        rollouts: impl IntoIterator<Item = GrpoRolloutRecord>,
    ) -> Result<usize> {
        let mut staged = Vec::new();
        for r in rollouts {
            r.validate()?;
            staged.push(r);
        }
        let n = staged.len();
        self.hot_buffer.extend(staged);
        Ok(n)
    }

    /// Flush the live hot memtable buffer into a compact columnar cold batch (ZERO Parquet dump!).
    pub fn flush_hot_to_cold(&mut self) -> Result<usize> {
        if self.hot_buffer.is_empty() {
            return Ok(0);
        }
        let batch = ColdRolloutBatch::from_records(&self.hot_buffer)?;
        let count = batch.len();
        self.cold_batches.push(batch);
        self.hot_buffer.clear();
        Ok(count)
    }

    /// Ingest an already-flushed columnar batch directly into the cold tier.
    pub fn ingest_batch(&mut self, batch: ColdRolloutBatch) -> Result<usize> {
        batch.validate()?;
        let count = batch.len();
        if count > 0 {
            self.cold_batches.push(batch);
        }
        Ok(count)
    }

    /// Assemble canonically ordered, advantage-normalized GRPO groups across BOTH hot and cold tiers.
    fn collect_eligible_groups(
        &self,
        config: &GrpoSamplerConfig,
    ) -> Result<(Vec<EligibleGroup>, GrpoSamplingStats)> {
        config.validate()?;
        let mut stats = GrpoSamplingStats::default();
        // Deduplicate by rollout_id within tenant (hot record overrides older cold record if duplicated).
        let mut by_rollout_id: BTreeMap<u64, GrpoRolloutRecord> = BTreeMap::new();

        for batch in &self.cold_batches {
            for idx in 0..batch.len() {
                stats.total_rollouts_scanned += 1;
                stats.cold_rollouts_scanned += 1;
                if batch.tenant_ids[idx] != config.tenant_id {
                    stats.filtered_other_tenant += 1;
                    continue;
                }
                if batch.policy_versions[idx] < config.min_policy_version {
                    stats.filtered_stale_policy += 1;
                    continue;
                }
                let rec = batch.row_as_record(idx);
                by_rollout_id.insert(rec.rollout_id, rec);
            }
        }

        for rec in &self.hot_buffer {
            stats.total_rollouts_scanned += 1;
            stats.hot_rollouts_scanned += 1;
            if rec.tenant_id != config.tenant_id {
                stats.filtered_other_tenant += 1;
                continue;
            }
            if rec.policy_version < config.min_policy_version {
                stats.filtered_stale_policy += 1;
                continue;
            }
            by_rollout_id.insert(rec.rollout_id, rec.clone());
        }

        // A GRPO group never mixes policy checkpoints: normalize strictly within one
        // `(rollout_group_id, generation_id, policy_version)` cohort.
        let mut grouped: BTreeMap<(u64, String, u64), Vec<GrpoRolloutRecord>> = BTreeMap::new();
        for rec in by_rollout_id.into_values() {
            grouped
                .entry((
                    rec.rollout_group_id,
                    rec.generation_id.clone(),
                    rec.policy_version,
                ))
                .or_default()
                .push(rec);
        }

        let mut eligible = Vec::new();
        for ((base_group_id, generation_id, policy_version), mut members) in grouped {
            let group_id = grpo_checkpoint_group_id(base_group_id, &generation_id, policy_version);
            if members.len() < config.min_group_size {
                stats.incomplete_groups_skipped += 1;
                continue;
            }
            // Canonical sort within group by rollout_id ascending.
            members.sort_unstable_by_key(|r| r.rollout_id);
            if let Some(max_g) = config.max_group_size {
                members.truncate(max_g);
            }

            let g_f64 = members.len() as f64;
            let sum_r: f64 = members.iter().map(|r| r.reward as f64).sum();
            let mean_g = sum_r / g_f64;
            let var_g: f64 = members
                .iter()
                .map(|r| {
                    let diff = (r.reward as f64) - mean_g;
                    diff * diff
                })
                .sum::<f64>()
                / g_f64;

            if config.skip_zero_variance_groups && var_g <= ZERO_VARIANCE_TOLERANCE {
                stats.zero_variance_groups_skipped += 1;
                continue;
            }

            let denom = var_g.sqrt() + config.advantage_eps;
            let scored: Vec<(GrpoRolloutRecord, f32)> = members
                .into_iter()
                .map(|r| {
                    let adv = (((r.reward as f64) - mean_g) / denom) as f32;
                    (r, adv)
                })
                .collect();

            eligible.push(EligibleGroup {
                group_id,
                members: scored,
            });
        }

        stats.eligible_groups_total = eligible.len();
        Ok((eligible, stats))
    }

    fn partition_groups_for_rank(
        mut eligible: Vec<EligibleGroup>,
        tenant_id: &str,
        rank: u32,
        world_size: u32,
        epoch: u64,
        seed: u64,
    ) -> Result<(Vec<EligibleGroup>, u64)> {
        if world_size == 0 {
            return Err(DbError::InvalidArgument(
                "world_size must be >= 1".into(),
            ));
        }
        if rank >= world_size {
            return Err(DbError::InvalidArgument(format!(
                "rank {rank} must be < world_size {world_size}"
            )));
        }

        let tenant_hash_bytes = blake3_hash(tenant_id.as_bytes());
        let tenant_hash = u64::from_le_bytes(tenant_hash_bytes[..8].try_into().unwrap());
        let epoch_seed = seed
            ^ epoch
                .wrapping_add(1)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(17)
            ^ tenant_hash.rotate_right(11);
        let mut rng = SplitMix64::new(epoch_seed);
        for i in (1..eligible.len()).rev() {
            let j = rng.next_usize(i + 1);
            eligible.swap(i, j);
        }

        let total = eligible.len();
        let w = world_size as usize;
        let r = rank as usize;
        let base = total / w;
        let rem = total % w;
        let start = r * base + r.min(rem);
        let len = base + usize::from(r < rem);

        let rank_groups: Vec<EligibleGroup> = eligible.drain(start..start + len).collect();

        // Compute deterministic partition fingerprint over the ordered group IDs + member rollout IDs.
        let mut fp_buf = Vec::with_capacity(rank_groups.len() * 16 + 16);
        fp_buf.extend_from_slice(&(rank_groups.len() as u64).to_le_bytes());
        for g in &rank_groups {
            fp_buf.extend_from_slice(&g.group_id.to_le_bytes());
            fp_buf.extend_from_slice(&(g.members.len() as u64).to_le_bytes());
            for (rec, _) in &g.members {
                fp_buf.extend_from_slice(&rec.rollout_id.to_le_bytes());
            }
        }
        let fp_hash = blake3_hash(&fp_buf);
        let partition_fingerprint = u64::from_le_bytes(fp_hash[..8].try_into().unwrap());
        Ok((rank_groups, partition_fingerprint))
    }

    fn emit_rank_batches(
        &self,
        config: &GrpoSamplerConfig,
        params: RankEmitParams,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats)> {
        let (batches, stats, _has_more) = self.emit_rank_batches_paged(config, params)?;
        Ok((batches, stats))
    }

    fn emit_rank_batches_paged(
        &self,
        config: &GrpoSamplerConfig,
        params: RankEmitParams,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats, bool)> {
        let RankEmitParams {
            rank,
            world_size,
            epoch,
            seed,
            start_groups_consumed,
            start_seq_cursor,
            expected_fingerprint,
            max_batches,
            max_wire_bytes,
        } = params;
        if let Some(0) = max_batches {
            return Err(DbError::InvalidArgument(
                "GRPO max_batches must be >= 1 when specified".into(),
            ));
        }
        let epoch_u32 = u32::try_from(epoch).map_err(|_| {
            DbError::InvalidArgument(format!("GRPO epoch {epoch} exceeds u32::MAX"))
        })?;
        let (eligible, mut stats) = self.collect_eligible_groups(config)?;
        let (rank_groups, partition_fingerprint) = Self::partition_groups_for_rank(
            eligible,
            &config.tenant_id,
            rank,
            world_size,
            epoch,
            seed,
        )?;
        stats.rank_groups_assigned = rank_groups.len();

        if let Some(exp_fp) = expected_fingerprint
            && exp_fp != partition_fingerprint
        {
            return Err(DbError::InvalidArgument(format!(
                "TDBCUR01 partition fingerprint mismatch (cursor=0x{exp_fp:016x}, live=0x{partition_fingerprint:016x})"
            )));
        }

        let start_idx = usize::try_from(start_groups_consumed)
            .map_err(|_| DbError::InvalidArgument("cursor groups_consumed overflows usize".into()))?;
        if start_idx > rank_groups.len() {
            return Err(DbError::InvalidArgument(format!(
                "cursor groups_consumed {start_idx} exceeds rank partition size {}",
                rank_groups.len()
            )));
        }

        let mut feeder_cfg = FeederConfig::new(
            rank as usize,
            world_size as usize,
            seed,
            config.groups_per_batch,
        );
        feeder_cfg.pad_token_id = config.pad_token_id;
        feeder_cfg.max_seq_len = config.max_seq_len;
        let feeder = TrainingFeeder::new(feeder_cfg)?;

        let remaining = &rank_groups[start_idx..];
        let total_chunks = remaining.len().div_ceil(config.groups_per_batch);
        let init_cap = max_batches.map_or(total_chunks, |m| total_chunks.min(m));
        let mut batches = Vec::with_capacity(init_cap);
        let mut consumed = start_groups_consumed;
        let mut batch_seq = start_seq_cursor;
        let mut total_wire_bytes = 0usize;
        let mut has_more = false;

        for group_chunk in remaining.chunks(config.groups_per_batch) {
            if max_batches.is_some_and(|limit| batches.len() >= limit) {
                has_more = true;
                break;
            }

            let next_consumed = consumed.saturating_add(group_chunk.len() as u64);
            let next_seq = batch_seq.saturating_add(1);
            let next_cursor = DistributedStreamCursor {
                epoch,
                rank,
                world_size,
                seq_cursor: next_seq,
                groups_consumed: next_consumed,
                seed,
                tenant_id: config.tenant_id.clone(),
                min_policy_version: config.min_policy_version,
                partition_fingerprint,
            };
            let cursor_token = next_cursor.encode_token(config.cursor_signing_key.as_ref());

            if let Some(wire_cap) = max_wire_bytes {
                let rollout_count: usize = group_chunk.iter().map(|g| g.members.len()).sum();
                let raw_max_seq = group_chunk
                    .iter()
                    .flat_map(|g| g.members.iter())
                    .map(|(rec, _)| rec.token_ids.len())
                    .max()
                    .unwrap_or(0);
                let eff_seq_len = config
                    .max_seq_len
                    .map_or(raw_max_seq, |cap| raw_max_seq.min(cap));
                if eff_seq_len > 0 && rollout_count > 0 {
                    let est_bytes = estimate_grpo_frame_wire_bytes(
                        rollout_count,
                        eff_seq_len,
                        cursor_token.len(),
                    );
                    let Some(est) = est_bytes else {
                        if batches.is_empty() {
                            return Err(DbError::PayloadTooLarge(format!(
                                "single GRPO micro-batch frame exceeds {} byte HTTP stream cap; reduce batch_size",
                                wire_cap
                            )));
                        }
                        has_more = true;
                        break;
                    };
                    if batches.is_empty() {
                        if est > wire_cap {
                            return Err(DbError::PayloadTooLarge(format!(
                                "single GRPO micro-batch frame exceeds {} byte HTTP stream cap; reduce batch_size",
                                wire_cap
                            )));
                        }
                    } else if total_wire_bytes.saturating_add(est) > wire_cap {
                        has_more = true;
                        break;
                    }
                    total_wire_bytes = total_wire_bytes.saturating_add(est);
                }
            }

            let mut rlvr_rows: Vec<RlvrRollout> = Vec::new();
            let mut rollout_ids: Vec<u64> = Vec::new();
            let mut policy_versions: Vec<u64> = Vec::new();
            for g in group_chunk {
                for (rec, adv) in &g.members {
                    rollout_ids.push(rec.rollout_id);
                    policy_versions.push(rec.policy_version);
                    rlvr_rows.push(RlvrRollout {
                        rollout_id: rec.rollout_id,
                        prompt_group_id: grpo_checkpoint_group_id(
                            rec.rollout_group_id,
                            &rec.generation_id,
                            rec.policy_version,
                        ),
                        token_ids: rec.token_ids.clone(),
                        attention_mask: rec.attention_mask.clone(),
                        rewards: vec![rec.reward],
                        advantages: vec![*adv],
                    });
                }
            }
            let refs: Vec<&RlvrRollout> = rlvr_rows.iter().collect();
            let packed = feeder.pack_rlvr_batch(&refs, epoch_u32)?;

            consumed = next_consumed;
            batches.push(GrpoMicroBatch {
                batch_seq,
                epoch,
                rank,
                world_size,
                tenant_id: config.tenant_id.clone(),
                group_count: group_chunk.len(),
                rollout_ids,
                policy_versions,
                packed,
                next_cursor,
                cursor_token,
            });
            batch_seq = next_seq;
        }

        stats.batches_emitted = batches.len();
        Ok((batches, stats, has_more))
    }

    /// Deterministically sample all GRPO micro-batches for `(rank, world_size, epoch, seed)`.
    pub fn sample_rank_batches(
        &self,
        config: &GrpoSamplerConfig,
        rank: u32,
        world_size: u32,
        epoch: u64,
        seed: u64,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats)> {
        self.emit_rank_batches(
            config,
            RankEmitParams {
                rank,
                world_size,
                epoch,
                seed,
                start_groups_consumed: 0,
                start_seq_cursor: 0,
                expected_fingerprint: None,
                max_batches: None,
                max_wire_bytes: None,
            },
        )
    }

    /// Deterministically sample up to `max_batches` / `max_wire_bytes` GRPO micro-batches for
    /// `(rank, world_size, epoch, seed)`, returning whether more batches remain for the rank.
    #[allow(clippy::too_many_arguments)]
    pub fn sample_rank_batches_paged(
        &self,
        config: &GrpoSamplerConfig,
        rank: u32,
        world_size: u32,
        epoch: u64,
        seed: u64,
        max_batches: Option<usize>,
        max_wire_bytes: Option<usize>,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats, bool)> {
        self.emit_rank_batches_paged(
            config,
            RankEmitParams {
                rank,
                world_size,
                epoch,
                seed,
                start_groups_consumed: 0,
                start_seq_cursor: 0,
                expected_fingerprint: None,
                max_batches,
                max_wire_bytes,
            },
        )
    }

    /// Resume a rank's GRPO stream from a `DistributedStreamCursor` after preemption/restart,
    /// producing the **BIT-EXACT remaining stream** with 0 duplicates and 0 omissions.
    pub fn resume_rank_batches(
        &self,
        config: &GrpoSamplerConfig,
        cursor: &DistributedStreamCursor,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats)> {
        let (batches, stats, _has_more) =
            self.resume_rank_batches_paged(config, cursor, None, None)?;
        Ok((batches, stats))
    }

    /// Resume a rank's GRPO stream from a `DistributedStreamCursor` with optional page limits
    /// (`max_batches` and `max_wire_bytes`), returning whether more batches remain for the rank.
    pub fn resume_rank_batches_paged(
        &self,
        config: &GrpoSamplerConfig,
        cursor: &DistributedStreamCursor,
        max_batches: Option<usize>,
        max_wire_bytes: Option<usize>,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats, bool)> {
        config.validate()?;
        if cursor.tenant_id != config.tenant_id {
            return Err(DbError::PermissionDenied(format!(
                "cursor tenant {:?} does not match sampler tenant {:?}",
                cursor.tenant_id, config.tenant_id
            )));
        }
        if cursor.min_policy_version != config.min_policy_version {
            return Err(DbError::InvalidArgument(format!(
                "cursor min_policy_version {} != sampler min_policy_version {}",
                cursor.min_policy_version, config.min_policy_version
            )));
        }
        self.emit_rank_batches_paged(
            config,
            RankEmitParams {
                rank: cursor.rank,
                world_size: cursor.world_size,
                epoch: cursor.epoch,
                seed: cursor.seed,
                start_groups_consumed: cursor.groups_consumed,
                start_seq_cursor: cursor.seq_cursor,
                expected_fingerprint: Some(cursor.partition_fingerprint),
                max_batches,
                max_wire_bytes,
            },
        )
    }

    /// Verify a serialized `TDBCUR01` opaque cursor token and resume the remaining GRPO stream.
    pub fn resume_rank_batches_from_token(
        &self,
        config: &GrpoSamplerConfig,
        cursor_token: &str,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats)> {
        let cursor = DistributedStreamCursor::decode_token(
            cursor_token,
            config.cursor_signing_key.as_ref(),
        )?;
        self.resume_rank_batches(config, &cursor)
    }

    /// Resume a rank's GRPO stream from a `DistributedStreamCursor` while strictly verifying that
    /// `(tenant_id, epoch, rank, world_size, seed)` match caller expectations.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_rank_batches_checked(
        &self,
        config: &GrpoSamplerConfig,
        cursor: &DistributedStreamCursor,
        expected_tenant: &str,
        expected_epoch: u64,
        expected_rank: u32,
        expected_world_size: u32,
        expected_seed: u64,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats)> {
        config.validate()?;
        if config.tenant_id != expected_tenant || cursor.tenant_id != expected_tenant {
            return Err(DbError::PermissionDenied(format!(
                "cursor/config tenant mismatch: expected {:?}, config={:?}, cursor={:?}",
                expected_tenant, config.tenant_id, cursor.tenant_id
            )));
        }
        if cursor.epoch != expected_epoch {
            return Err(DbError::InvalidArgument(format!(
                "cursor epoch {} does not match expected epoch {expected_epoch}",
                cursor.epoch
            )));
        }
        if cursor.rank != expected_rank || cursor.world_size != expected_world_size {
            return Err(DbError::InvalidArgument(format!(
                "cursor rank/world_size ({}/{}) does not match expected ({expected_rank}/{expected_world_size})",
                cursor.rank, cursor.world_size
            )));
        }
        if cursor.seed != expected_seed {
            return Err(DbError::InvalidArgument(format!(
                "cursor seed {} does not match expected seed {expected_seed}",
                cursor.seed
            )));
        }
        self.resume_rank_batches(config, cursor)
    }

    /// Decode a `TDBCUR01` token and resume with strict `(tenant, epoch, rank, world_size, seed)` validation.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_rank_batches_from_token_checked(
        &self,
        config: &GrpoSamplerConfig,
        cursor_token: &str,
        expected_tenant: &str,
        expected_epoch: u64,
        expected_rank: u32,
        expected_world_size: u32,
        expected_seed: u64,
    ) -> Result<(Vec<GrpoMicroBatch>, GrpoSamplingStats)> {
        let cursor = DistributedStreamCursor::decode_token(
            cursor_token,
            config.cursor_signing_key.as_ref(),
        )?;
        self.resume_rank_batches_checked(
            config,
            &cursor,
            expected_tenant,
            expected_epoch,
            expected_rank,
            expected_world_size,
            expected_seed,
        )
    }

    /// Stream all GRPO micro-batches for a rank directly into a zero-copy `ShmTensorRing` (`TDBSHM01`).
    #[allow(clippy::too_many_arguments)]
    pub fn stream_rank_to_ring(
        &self,
        config: &GrpoSamplerConfig,
        rank: u32,
        world_size: u32,
        epoch: u64,
        seed: u64,
        producer: &mut ShmTensorProducer,
        timeout: Duration,
    ) -> Result<usize> {
        let (batches, _) = self.sample_rank_batches(config, rank, world_size, epoch, seed)?;
        for batch in &batches {
            producer.push_grpo_batch(batch, timeout)?;
        }
        Ok(batches.len())
    }

    /// Encode all GRPO micro-batches for a rank into a concatenated `TDBDL1` streaming wire payload
    /// (suitable for HTTP/2 chunked transfer or streaming file export).
    pub fn stream_rank_to_tdbdl1(
        &self,
        config: &GrpoSamplerConfig,
        rank: u32,
        world_size: u32,
        epoch: u64,
        seed: u64,
    ) -> Result<(Vec<u8>, Vec<GrpoMicroBatch>)> {
        let (batches, _) = self.sample_rank_batches(config, rank, world_size, epoch, seed)?;
        let mut wire = Vec::new();
        let total = batches.len();
        for (idx, batch) in batches.iter().enumerate() {
            let is_final = idx + 1 == total;
            let frame = batch.to_dlpack_stream_frame(is_final)?;
            wire.extend_from_slice(&frame);
        }
        Ok((wire, batches))
    }
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 8. Streaming Chunked Binary `TDBDL1` Wire Framing & GRPO Arrow RecordBatch Codec
// ══════════════════════════════════════════════════════════════════════════════════════════════════

/// Streaming wire frame magic bytes (`"TDBDL1"`, 6 bytes).
pub const TDBDL1_MAGIC: [u8; 6] = *b"TDBDL1";
/// Fixed 64-byte aligned `TDBDL1` frame header size.
pub const TDBDL1_HEADER_SIZE: usize = 64;
/// `TDBDL1` flag bit 0: Castagnoli CRC32C covers entire frame (header + descriptors + cursor + payloads).
pub const TDBDL1_FLAG_CRC32C: u16 = 1 << 0;
/// `TDBDL1` flag bit 1: frame embeds a UTF-8 `TDBCUR01` cursor token after the descriptor table.
pub const TDBDL1_FLAG_HAS_CURSOR: u16 = 1 << 1;
/// `TDBDL1` flag bit 2: final frame of the current epoch / stream partition.
pub const TDBDL1_FLAG_FINAL_FRAME: u16 = 1 << 2;

/// Exact 64-byte little-endian `TDBDL1` wire header for HTTP/2 chunked transfer & Arrow Flight streams.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TdbdlFrameHeader {
    pub magic: [u8; 6],
    pub flags: u16,
    pub epoch: u32,
    pub rank: u32,
    pub world_size: u32,
    pub num_tensors: u32,
    pub batch_seq: u64,
    pub payload_bytes: u64,
    pub crc32c: u32,
    pub cursor_len: u32,
    pub reserved0: u64,
    pub reserved1: u64,
}

const _: () = {
    assert!(size_of::<TdbdlFrameHeader>() == TDBDL1_HEADER_SIZE);
    assert!(offset_of!(TdbdlFrameHeader, magic) == 0);
    assert!(offset_of!(TdbdlFrameHeader, flags) == 6);
    assert!(offset_of!(TdbdlFrameHeader, epoch) == 8);
    assert!(offset_of!(TdbdlFrameHeader, rank) == 12);
    assert!(offset_of!(TdbdlFrameHeader, world_size) == 16);
    assert!(offset_of!(TdbdlFrameHeader, num_tensors) == 20);
    assert!(offset_of!(TdbdlFrameHeader, batch_seq) == 24);
    assert!(offset_of!(TdbdlFrameHeader, payload_bytes) == 32);
    assert!(offset_of!(TdbdlFrameHeader, crc32c) == 40);
    assert!(offset_of!(TdbdlFrameHeader, cursor_len) == 44);
    assert!(offset_of!(TdbdlFrameHeader, reserved0) == 48);
    assert!(offset_of!(TdbdlFrameHeader, reserved1) == 56);
};

fn write_tdbdl_header(hdr: &TdbdlFrameHeader, dst: &mut [u8]) {
    debug_assert!(dst.len() >= TDBDL1_HEADER_SIZE);
    dst[0..6].copy_from_slice(&hdr.magic);
    dst[6..8].copy_from_slice(&hdr.flags.to_le_bytes());
    dst[8..12].copy_from_slice(&hdr.epoch.to_le_bytes());
    dst[12..16].copy_from_slice(&hdr.rank.to_le_bytes());
    dst[16..20].copy_from_slice(&hdr.world_size.to_le_bytes());
    dst[20..24].copy_from_slice(&hdr.num_tensors.to_le_bytes());
    dst[24..32].copy_from_slice(&hdr.batch_seq.to_le_bytes());
    dst[32..40].copy_from_slice(&hdr.payload_bytes.to_le_bytes());
    dst[40..44].copy_from_slice(&hdr.crc32c.to_le_bytes());
    dst[44..48].copy_from_slice(&hdr.cursor_len.to_le_bytes());
    dst[48..56].copy_from_slice(&hdr.reserved0.to_le_bytes());
    dst[56..64].copy_from_slice(&hdr.reserved1.to_le_bytes());
}

fn read_tdbdl_header(src: &[u8]) -> Result<TdbdlFrameHeader> {
    if src.len() < TDBDL1_HEADER_SIZE {
        return Err(DbError::Corruption(format!(
            "truncated TDBDL1 header: {} bytes < {TDBDL1_HEADER_SIZE}",
            src.len()
        )));
    }
    let mut magic = [0u8; 6];
    magic.copy_from_slice(&src[0..6]);
    if magic != TDBDL1_MAGIC {
        return Err(DbError::Corruption(format!(
            "corrupt TDBDL1 magic: expected {:?}, got {:?}",
            TDBDL1_MAGIC, magic
        )));
    }
    Ok(TdbdlFrameHeader {
        magic,
        flags: u16::from_le_bytes(src[6..8].try_into().unwrap()),
        epoch: u32::from_le_bytes(src[8..12].try_into().unwrap()),
        rank: u32::from_le_bytes(src[12..16].try_into().unwrap()),
        world_size: u32::from_le_bytes(src[16..20].try_into().unwrap()),
        num_tensors: u32::from_le_bytes(src[20..24].try_into().unwrap()),
        batch_seq: u64::from_le_bytes(src[24..32].try_into().unwrap()),
        payload_bytes: u64::from_le_bytes(src[32..40].try_into().unwrap()),
        crc32c: u32::from_le_bytes(src[40..44].try_into().unwrap()),
        cursor_len: u32::from_le_bytes(src[44..48].try_into().unwrap()),
        reserved0: u64::from_le_bytes(src[48..56].try_into().unwrap()),
        reserved1: u64::from_le_bytes(src[56..64].try_into().unwrap()),
    })
}

fn write_bundle_desc(desc: &BundleTensorDesc, dst: &mut [u8]) {
    debug_assert!(dst.len() >= SHM_BUNDLE_DESC_SIZE);
    dst[0..32].copy_from_slice(&desc.name);
    dst[32] = desc.dtype.code;
    dst[33] = desc.dtype.bits;
    dst[34..36].copy_from_slice(&desc.dtype.lanes.to_le_bytes());
    dst[36..40].copy_from_slice(&desc.ndim.to_le_bytes());
    dst[40..48].copy_from_slice(&desc.data_offset.to_le_bytes());
    dst[48..56].copy_from_slice(&desc.byte_len.to_le_bytes());
    dst[56..64].copy_from_slice(&desc.reserved.to_le_bytes());
    for i in 0..MAX_TENSOR_NDIM {
        let s_off = 64 + i * 4;
        let st_off = 96 + i * 4;
        dst[s_off..s_off + 4].copy_from_slice(&desc.shape[i].to_le_bytes());
        dst[st_off..st_off + 4].copy_from_slice(&desc.strides[i].to_le_bytes());
    }
}

fn read_bundle_desc(src: &[u8]) -> BundleTensorDesc {
    debug_assert!(src.len() >= SHM_BUNDLE_DESC_SIZE);
    let mut name = [0u8; 32];
    name.copy_from_slice(&src[0..32]);
    let dtype = DLDataType {
        code: src[32],
        bits: src[33],
        lanes: u16::from_le_bytes(src[34..36].try_into().unwrap()),
    };
    let ndim = u32::from_le_bytes(src[36..40].try_into().unwrap());
    let data_offset = u64::from_le_bytes(src[40..48].try_into().unwrap());
    let byte_len = u64::from_le_bytes(src[48..56].try_into().unwrap());
    let reserved = u64::from_le_bytes(src[56..64].try_into().unwrap());
    let mut shape = [0u32; MAX_TENSOR_NDIM];
    let mut strides = [0u32; MAX_TENSOR_NDIM];
    for i in 0..MAX_TENSOR_NDIM {
        let s_off = 64 + i * 4;
        let st_off = 96 + i * 4;
        shape[i] = u32::from_le_bytes(src[s_off..s_off + 4].try_into().unwrap());
        strides[i] = u32::from_le_bytes(src[st_off..st_off + 4].try_into().unwrap());
    }
    BundleTensorDesc {
        name,
        dtype,
        ndim,
        data_offset,
        byte_len,
        reserved,
        shape,
        strides,
    }
}

fn compute_tdbdl_frame_crc32c(frame: &[u8]) -> u32 {
    debug_assert!(frame.len() >= TDBDL1_HEADER_SIZE);
    let mut crc = crc32c(&frame[0..40]);
    crc = crc32c_append(crc, &[0u8; 4]);
    crc32c_append(crc, &frame[44..])
}

/// Decoded zero-copy `TDBDL1` wire frame whose tensors point directly into one 64-byte aligned buffer.
pub struct DecodedDlpackStreamFrame {
    pub header: TdbdlFrameHeader,
    pub cursor_token: Option<String>,
    pub tensors: Vec<(String, ManagedDlTensor)>,
}

impl DecodedDlpackStreamFrame {
    pub fn len(&self) -> usize {
        self.tensors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tensors.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&ManagedDlTensor> {
        self.tensors
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }

    pub fn take(&mut self, name: &str) -> Option<ManagedDlTensor> {
        let pos = self.tensors.iter().position(|(k, _)| k == name)?;
        Some(self.tensors.swap_remove(pos).1)
    }
}

/// Inspect the 64-byte `TDBDL1` header prefix and return the total wire byte length of the frame.
pub fn next_dlpack_stream_frame_len(header_bytes: &[u8]) -> Result<usize> {
    let hdr = read_tdbdl_header(header_bytes)?;
    if hdr.payload_bytes > MAX_TENSOR_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TDBDL1 payload_bytes {} exceeds 4 GiB limit",
            hdr.payload_bytes
        )));
    }
    let total = (TDBDL1_HEADER_SIZE as u64)
        .checked_add(hdr.payload_bytes)
        .ok_or_else(|| DbError::Corruption("TDBDL1 frame size overflow".into()))?;
    usize::try_from(total).map_err(|_| DbError::Corruption("TDBDL1 frame size overflows usize".into()))
}

/// Encode named tensors into a 64-byte aligned, CRC32C-authenticated `TDBDL1` streaming wire frame.
#[allow(clippy::too_many_arguments)]
pub fn encode_dlpack_stream_frame(
    tensors: &[NamedTensorRef<'_>],
    epoch: u32,
    rank: u32,
    world_size: u32,
    batch_seq: u64,
    flags: u16,
    cursor_token: Option<&str>,
) -> Result<Vec<u8>> {
    if world_size == 0 || rank >= world_size {
        return Err(DbError::InvalidArgument(format!(
            "TDBDL1 invalid rank {rank} for world_size {world_size}"
        )));
    }
    if tensors.is_empty() || tensors.len() > MAX_BUNDLE_TENSORS {
        return Err(DbError::InvalidArgument(format!(
            "TDBDL1 num_tensors {} must be in 1..={MAX_BUNDLE_TENSORS}",
            tensors.len()
        )));
    }

    let cursor_bytes = cursor_token.unwrap_or("").as_bytes();
    if cursor_bytes.len() > MAX_STREAM_CURSOR_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TDBDL1 cursor token {} bytes exceeds {MAX_STREAM_CURSOR_BYTES} limit",
            cursor_bytes.len()
        )));
    }

    let desc_table_bytes = tensors.len() * SHM_BUNDLE_DESC_SIZE;
    let mut cursor_pos = TDBDL1_HEADER_SIZE
        .checked_add(desc_table_bytes)
        .and_then(|v| v.checked_add(cursor_bytes.len()))
        .ok_or_else(|| DbError::InvalidArgument("TDBDL1 metadata size overflow".into()))?;

    let mut descs = Vec::with_capacity(tensors.len());
    for t in tensors {
        let layout = validate_tensor_layout(t.dtype, t.shape, None, 0, t.bytes.len())?;
        cursor_pos = align_up(cursor_pos, TENSOR_ALIGNMENT)
            .ok_or_else(|| DbError::InvalidArgument("TDBDL1 alignment overflow".into()))?;
        let data_offset = cursor_pos;
        let byte_len = layout.byte_len as usize;
        cursor_pos = cursor_pos
            .checked_add(byte_len)
            .ok_or_else(|| DbError::InvalidArgument("TDBDL1 frame length overflow".into()))?;

        let name_buf = truncate_utf8_name_32(t.name);

        let mut shape_arr = [0u32; MAX_TENSOR_NDIM];
        let mut strides_arr = [0u32; MAX_TENSOR_NDIM];
        for (i, (&d, &s)) in layout.shape.iter().zip(layout.strides.iter()).enumerate() {
            shape_arr[i] = u32::try_from(d)
                .map_err(|_| DbError::InvalidArgument(format!("TDBDL1 shape dim {d} exceeds u32::MAX")))?;
            strides_arr[i] = u32::try_from(s)
                .map_err(|_| DbError::InvalidArgument(format!("TDBDL1 stride {s} exceeds u32::MAX")))?;
        }

        descs.push(BundleTensorDesc {
            name: name_buf,
            dtype: t.dtype,
            ndim: layout.shape.len() as u32,
            data_offset: data_offset as u64,
            byte_len: byte_len as u64,
            reserved: 0,
            shape: shape_arr,
            strides: strides_arr,
        });
    }

    let total_len = cursor_pos;
    let payload_bytes = (total_len - TDBDL1_HEADER_SIZE) as u64;
    if payload_bytes > MAX_TENSOR_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TDBDL1 payload {payload_bytes} bytes exceeds 4 GiB cap"
        )));
    }

    let mut eff_flags = flags | TDBDL1_FLAG_CRC32C;
    if !cursor_bytes.is_empty() {
        eff_flags |= TDBDL1_FLAG_HAS_CURSOR;
    } else {
        eff_flags &= !TDBDL1_FLAG_HAS_CURSOR;
    }

    let mut hdr = TdbdlFrameHeader {
        magic: TDBDL1_MAGIC,
        flags: eff_flags,
        epoch,
        rank,
        world_size,
        num_tensors: tensors.len() as u32,
        batch_seq,
        payload_bytes,
        crc32c: 0,
        cursor_len: cursor_bytes.len() as u32,
        reserved0: 0,
        reserved1: 0,
    };

    let mut out = vec![0u8; total_len];
    write_tdbdl_header(&hdr, &mut out[..TDBDL1_HEADER_SIZE]);
    for (i, desc) in descs.iter().enumerate() {
        let off = TDBDL1_HEADER_SIZE + i * SHM_BUNDLE_DESC_SIZE;
        write_bundle_desc(desc, &mut out[off..off + SHM_BUNDLE_DESC_SIZE]);
    }
    if !cursor_bytes.is_empty() {
        let c_off = TDBDL1_HEADER_SIZE + desc_table_bytes;
        out[c_off..c_off + cursor_bytes.len()].copy_from_slice(cursor_bytes);
    }
    for (desc, t) in descs.iter().zip(tensors.iter()) {
        let off = desc.data_offset as usize;
        let len = desc.byte_len as usize;
        if len > 0 {
            out[off..off + len].copy_from_slice(&t.bytes[..len]);
        }
    }

    hdr.crc32c = compute_tdbdl_frame_crc32c(&out);
    out[40..44].copy_from_slice(&hdr.crc32c.to_le_bytes());
    Ok(out)
}

/// Zero-copy decode of a `TDBDL1` frame already residing inside a 64-byte aligned `AlignedTensorBuffer`.
///
/// Every returned `ManagedDlTensor` shares the underlying `Arc<AlignedTensorBuffer>` with ZERO memcpy!
pub fn decode_dlpack_stream_frame_aligned(
    buf: Arc<AlignedTensorBuffer>,
) -> Result<DecodedDlpackStreamFrame> {
    let bytes = buf.as_slice();
    let hdr = read_tdbdl_header(bytes)?;
    if (hdr.flags & TDBDL1_FLAG_CRC32C) == 0 {
        return Err(DbError::Corruption(
            "TDBDL1 frame missing mandatory TDBDL1_FLAG_CRC32C flag".into(),
        ));
    }
    if hdr.world_size == 0 || hdr.rank >= hdr.world_size {
        return Err(DbError::Corruption(format!(
            "TDBDL1 invalid rank {} for world_size {}",
            hdr.rank, hdr.world_size
        )));
    }
    if hdr.payload_bytes > MAX_TENSOR_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "TDBDL1 payload_bytes {} exceeds 4 GiB limit",
            hdr.payload_bytes
        )));
    }
    let expected_total = (TDBDL1_HEADER_SIZE as u64)
        .checked_add(hdr.payload_bytes)
        .ok_or_else(|| DbError::Corruption("TDBDL1 frame total size overflow".into()))?;
    if bytes.len() as u64 != expected_total {
        return Err(DbError::Corruption(format!(
            "TDBDL1 frame length mismatch: header declares {expected_total} bytes, got {}",
            bytes.len()
        )));
    }

    let actual_crc = compute_tdbdl_frame_crc32c(bytes);
    if actual_crc != hdr.crc32c {
        return Err(DbError::Corruption(format!(
            "TDBDL1 CRC32C mismatch: expected 0x{:08x}, computed 0x{actual_crc:08x}",
            hdr.crc32c
        )));
    }

    let num_tensors = hdr.num_tensors as usize;
    if num_tensors == 0 || num_tensors > MAX_BUNDLE_TENSORS {
        return Err(DbError::Corruption(format!(
            "TDBDL1 invalid num_tensors {num_tensors}"
        )));
    }
    let desc_bytes = num_tensors * SHM_BUNDLE_DESC_SIZE;
    let cursor_len = hdr.cursor_len as usize;
    if cursor_len > MAX_STREAM_CURSOR_BYTES {
        return Err(DbError::Corruption(format!(
            "TDBDL1 cursor_len {cursor_len} exceeds limit"
        )));
    }
    let has_cursor_flag = (hdr.flags & TDBDL1_FLAG_HAS_CURSOR) != 0;
    if has_cursor_flag != (cursor_len > 0) {
        return Err(DbError::Corruption(format!(
            "TDBDL1 cursor flag mismatch (flag={has_cursor_flag}, cursor_len={cursor_len})"
        )));
    }
    let meta_end = TDBDL1_HEADER_SIZE
        .checked_add(desc_bytes)
        .and_then(|v| v.checked_add(cursor_len))
        .ok_or_else(|| DbError::Corruption("TDBDL1 metadata range overflow".into()))?;
    if meta_end > bytes.len() {
        return Err(DbError::Corruption(format!(
            "TDBDL1 metadata end {meta_end} exceeds frame len {}",
            bytes.len()
        )));
    }

    let cursor_token = if cursor_len > 0 {
        let c_start = TDBDL1_HEADER_SIZE + desc_bytes;
        let s = std::str::from_utf8(&bytes[c_start..c_start + cursor_len])
            .map_err(|_| DbError::Corruption("TDBDL1 embedded cursor is not valid UTF-8".into()))?;
        Some(s.to_string())
    } else {
        None
    };

    let mut tensors = Vec::with_capacity(num_tensors);
    let mut min_next_offset = meta_end;

    for i in 0..num_tensors {
        let d_off = TDBDL1_HEADER_SIZE + i * SHM_BUNDLE_DESC_SIZE;
        let desc = read_bundle_desc(&bytes[d_off..d_off + SHM_BUNDLE_DESC_SIZE]);
        let ndim = desc.ndim as usize;
        if ndim > MAX_TENSOR_NDIM {
            return Err(DbError::Corruption(format!(
                "TDBDL1 tensor {i} invalid ndim {ndim}"
            )));
        }
        let t_off = usize::try_from(desc.data_offset)
            .map_err(|_| DbError::Corruption("TDBDL1 data_offset overflow".into()))?;
        let t_len = usize::try_from(desc.byte_len)
            .map_err(|_| DbError::Corruption("TDBDL1 byte_len overflow".into()))?;
        if t_off < min_next_offset
            || !t_off.is_multiple_of(TENSOR_ALIGNMENT)
            || t_off
                .checked_add(t_len)
                .is_none_or(|end| end > bytes.len())
        {
            return Err(DbError::Corruption(format!(
                "TDBDL1 tensor {i} out-of-bounds, unaligned, or overlapping (off={t_off}, len={t_len}, min_off={min_next_offset}, frame={})",
                bytes.len()
            )));
        }
        let shape: Vec<i64> = desc.shape[..ndim].iter().map(|&d| d as i64).collect();
        let strides: Vec<i64> = desc.strides[..ndim].iter().map(|&s| s as i64).collect();
        let name_end = desc.name.iter().position(|&b| b == 0).unwrap_or(desc.name.len());
        let name = std::str::from_utf8(&desc.name[..name_end])
            .map_err(|_| DbError::Corruption(format!("TDBDL1 tensor {i} name is invalid UTF-8")))?
            .to_string();

        let layout = validate_tensor_layout(desc.dtype, &shape, Some(&strides), 0, t_len)?;
        let expected_c_strides = compute_c_strides(&shape)?;
        if strides != expected_c_strides {
            return Err(DbError::Corruption(format!(
                "TDBDL1 tensor {i} non-contiguous strides {strides:?} (expected C-contiguous {expected_c_strides:?})"
            )));
        }
        if layout.byte_len != desc.byte_len {
            return Err(DbError::Corruption(format!(
                "TDBDL1 tensor {i} byte_len {} != layout byte_len {}",
                desc.byte_len, layout.byte_len
            )));
        }

        let owner = DlTensorOwner::from_aligned(
            Arc::clone(&buf),
            desc.dtype,
            &shape,
            Some(&strides),
            desc.data_offset,
        )?;
        tensors.push((name, owner.into_managed()));
        min_next_offset = t_off + t_len;
    }

    Ok(DecodedDlpackStreamFrame {
        header: hdr,
        cursor_token,
        tensors,
    })
}

/// Decode a single `TDBDL1` wire frame from a byte slice into 64-byte aligned zero-copy `ManagedDlTensor`s.
pub fn decode_dlpack_stream_frame(frame: &[u8]) -> Result<DecodedDlpackStreamFrame> {
    let expected = next_dlpack_stream_frame_len(frame)?;
    if frame.len() != expected {
        return Err(DbError::Corruption(format!(
            "TDBDL1 frame size mismatch: expected {expected} bytes, got {}",
            frame.len()
        )));
    }
    let aligned = Arc::new(AlignedTensorBuffer::from_bytes(frame)?);
    decode_dlpack_stream_frame_aligned(aligned)
}

/// Decode the leading `TDBDL1` frame from a chunked byte stream, returning `(frame, bytes_consumed)`.
pub fn decode_dlpack_stream_frame_prefix(
    stream: &[u8],
) -> Result<(DecodedDlpackStreamFrame, usize)> {
    let frame_len = next_dlpack_stream_frame_len(stream)?;
    if stream.len() < frame_len {
        return Err(DbError::Corruption(format!(
            "truncated TDBDL1 stream: need {frame_len} bytes, have {}",
            stream.len()
        )));
    }
    let frame = decode_dlpack_stream_frame(&stream[..frame_len])?;
    Ok((frame, frame_len))
}

/// Decode a concatenated multi-frame `TDBDL1` stream (e.g. HTTP/2 chunked transfer body).
pub fn decode_dlpack_stream_frames(stream: &[u8]) -> Result<Vec<DecodedDlpackStreamFrame>> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < stream.len() {
        let (frame, consumed) = decode_dlpack_stream_frame_prefix(&stream[offset..])?;
        frames.push(frame);
        offset += consumed;
    }
    Ok(frames)
}

/// Pack a `GrpoMicroBatch` directly into an Apache Arrow `RecordBatch` for zero-copy Arrow Flight
/// SQL `DoGet` streaming to remote GPU training nodes.
pub fn pack_grpo_batch_to_arrow(batch: &GrpoMicroBatch) -> Result<RecordBatch> {
    let n = batch.packed.batch_size;
    if batch.rollout_ids.len() != n || batch.policy_versions.len() != n {
        return Err(DbError::InvalidArgument(
            "GrpoMicroBatch metadata lengths do not match packed batch_size".into(),
        ));
    }

    let mut meta = HashMap::new();
    meta.insert("tdb_batch_kind".to_string(), "grpo_rlvr".to_string());
    meta.insert("tenant_id".to_string(), batch.tenant_id.clone());
    meta.insert("batch_seq".to_string(), batch.batch_seq.to_string());
    meta.insert("epoch".to_string(), batch.epoch.to_string());
    meta.insert("rank".to_string(), batch.rank.to_string());
    meta.insert("world_size".to_string(), batch.world_size.to_string());
    meta.insert("group_count".to_string(), batch.group_count.to_string());
    meta.insert("seq_len".to_string(), batch.packed.seq_len.to_string());
    meta.insert("cursor_token".to_string(), batch.cursor_token.clone());

    let schema = Arc::new(Schema::new_with_metadata(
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
    ));

    let tok_row_bytes = batch
        .packed
        .seq_len
        .checked_mul(size_of::<i64>())
        .ok_or_else(|| DbError::InvalidArgument("GRPO token row byte width overflow".into()))?;
    let mask_row_bytes = batch.packed.seq_len;
    let tok_total = n
        .checked_mul(tok_row_bytes)
        .ok_or_else(|| DbError::InvalidArgument("GRPO token total bytes overflow".into()))?;
    let mask_total = n
        .checked_mul(mask_row_bytes)
        .ok_or_else(|| DbError::InvalidArgument("GRPO mask total bytes overflow".into()))?;

    let mut tok_builder = BinaryBuilder::with_capacity(n, tok_total);
    let mut mask_builder = BinaryBuilder::with_capacity(n, mask_total);
    let tok_raw = batch.packed.token_ids.as_slice();
    let mask_raw = batch.packed.attention_mask.as_slice();
    for i in 0..n {
        tok_builder.append_value(&tok_raw[i * tok_row_bytes..(i + 1) * tok_row_bytes]);
        mask_builder.append_value(&mask_raw[i * mask_row_bytes..(i + 1) * mask_row_bytes]);
    }

    let rollout_id_arr = UInt64Array::from(batch.rollout_ids.clone());
    let group_id_arr = UInt64Array::from(batch.packed.prompt_group_ids.as_u64_slice()?.to_vec());
    let policy_ver_arr = UInt64Array::from(batch.policy_versions.clone());
    let reward_arr = Float32Array::from(batch.packed.rewards.as_f32_slice()?.to_vec());
    let advantage_arr = Float32Array::from(batch.packed.advantages.as_f32_slice()?.to_vec());

    RecordBatch::try_new(
        schema,
        vec![
            Arc::new(rollout_id_arr),
            Arc::new(group_id_arr),
            Arc::new(policy_ver_arr),
            Arc::new(tok_builder.finish()),
            Arc::new(mask_builder.finish()),
            Arc::new(reward_arr),
            Arc::new(advantage_arr),
        ],
    )
    .map_err(|e| DbError::Storage(format!("GRPO Arrow RecordBatch build error: {e}")))
}

/// Reconstruct a `GrpoMicroBatch` from an Apache Arrow `RecordBatch` produced by `pack_grpo_batch_to_arrow`.
pub fn unpack_grpo_batch_from_arrow(
    batch: &RecordBatch,
    cursor_signing_key: Option<&[u8; 32]>,
) -> Result<GrpoMicroBatch> {
    let schema = batch.schema();
    let meta = schema.metadata();
    let kind = meta.get("tdb_batch_kind").map(String::as_str).unwrap_or("");
    if kind != "grpo_rlvr" {
        return Err(DbError::Corruption(format!(
            "unexpected Arrow tdb_batch_kind {kind:?} (expected \"grpo_rlvr\")"
        )));
    }
    if batch.num_columns() < 7 {
        return Err(DbError::Corruption(format!(
            "GRPO Arrow RecordBatch requires 7 columns, got {}",
            batch.num_columns()
        )));
    }

    let tenant_id = meta
        .get("tenant_id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DbError::Corruption("missing tenant_id in GRPO Arrow metadata".into()))?
        .clone();
    let batch_seq: u64 = meta
        .get("batch_seq")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| DbError::Corruption("missing batch_seq in GRPO Arrow metadata".into()))?;
    let epoch: u64 = meta
        .get("epoch")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| DbError::Corruption("missing epoch in GRPO Arrow metadata".into()))?;
    let rank: u32 = meta
        .get("rank")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| DbError::Corruption("missing rank in GRPO Arrow metadata".into()))?;
    let world_size: u32 = meta
        .get("world_size")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| DbError::Corruption("missing world_size in GRPO Arrow metadata".into()))?;
    if world_size == 0 || rank >= world_size {
        return Err(DbError::Corruption(format!(
            "GRPO Arrow metadata invalid rank {rank} for world_size {world_size}"
        )));
    }
    let epoch_u32 = u32::try_from(epoch).map_err(|_| {
        DbError::Corruption(format!("GRPO Arrow metadata epoch {epoch} exceeds u32::MAX"))
    })?;
    let group_count: usize = meta
        .get("group_count")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| DbError::Corruption("missing group_count in GRPO Arrow metadata".into()))?;
    let seq_len: usize = meta
        .get("seq_len")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| DbError::Corruption("missing seq_len in GRPO Arrow metadata".into()))?;
    let cursor_token = meta
        .get("cursor_token")
        .ok_or_else(|| DbError::Corruption("missing cursor_token in GRPO Arrow metadata".into()))?
        .clone();
    let next_cursor = DistributedStreamCursor::decode_token(&cursor_token, cursor_signing_key)?;
    let expected_next_seq = batch_seq
        .checked_add(1)
        .ok_or_else(|| DbError::Corruption("GRPO Arrow batch_seq overflow".into()))?;
    if next_cursor.tenant_id != tenant_id
        || next_cursor.epoch != epoch
        || next_cursor.rank != rank
        || next_cursor.world_size != world_size
        || next_cursor.seq_cursor != expected_next_seq
    {
        return Err(DbError::Corruption(format!(
            "GRPO Arrow metadata ({tenant_id}, epoch={epoch}, rank={rank}/{world_size}, next_seq={expected_next_seq}) mismatches authenticated cursor ({}, epoch={}, rank={}/{}, seq={})",
            next_cursor.tenant_id,
            next_cursor.epoch,
            next_cursor.rank,
            next_cursor.world_size,
            next_cursor.seq_cursor
        )));
    }

    let rid_col = batch
        .column(0)
        .as_any()
        .downcast_ref::<UInt64Array>()
        .ok_or_else(|| DbError::Corruption("GRPO column 0 (rollout_id) is not UInt64Array".into()))?;
    let gid_col = batch
        .column(1)
        .as_any()
        .downcast_ref::<UInt64Array>()
        .ok_or_else(|| {
            DbError::Corruption("GRPO column 1 (rollout_group_id) is not UInt64Array".into())
        })?;
    let pv_col = batch
        .column(2)
        .as_any()
        .downcast_ref::<UInt64Array>()
        .ok_or_else(|| {
            DbError::Corruption("GRPO column 2 (policy_version) is not UInt64Array".into())
        })?;
    let tok_col = batch
        .column(3)
        .as_any()
        .downcast_ref::<BinaryArray>()
        .ok_or_else(|| DbError::Corruption("GRPO column 3 (token_ids) is not BinaryArray".into()))?;
    let mask_col = batch
        .column(4)
        .as_any()
        .downcast_ref::<BinaryArray>()
        .ok_or_else(|| {
            DbError::Corruption("GRPO column 4 (attention_mask) is not BinaryArray".into())
        })?;
    let rew_col = batch
        .column(5)
        .as_any()
        .downcast_ref::<Float32Array>()
        .ok_or_else(|| DbError::Corruption("GRPO column 5 (reward) is not Float32Array".into()))?;
    let adv_col = batch
        .column(6)
        .as_any()
        .downcast_ref::<Float32Array>()
        .ok_or_else(|| {
            DbError::Corruption("GRPO column 6 (advantage) is not Float32Array".into())
        })?;

    if rid_col.null_count() != 0
        || gid_col.null_count() != 0
        || pv_col.null_count() != 0
        || tok_col.null_count() != 0
        || mask_col.null_count() != 0
        || rew_col.null_count() != 0
        || adv_col.null_count() != 0
    {
        return Err(DbError::Corruption(
            "GRPO Arrow RecordBatch contains null values".into(),
        ));
    }

    let n = batch.num_rows();
    if n == 0 || seq_len == 0 {
        return Err(DbError::Corruption(format!(
            "GRPO Arrow RecordBatch must be non-empty (rows={n}, seq_len={seq_len})"
        )));
    }
    if group_count == 0 || group_count > n {
        return Err(DbError::Corruption(format!(
            "GRPO Arrow group_count {group_count} out of range 1..={n}"
        )));
    }
    let tok_row_bytes = seq_len
        .checked_mul(size_of::<i64>())
        .ok_or_else(|| DbError::Corruption("GRPO token row byte width overflow".into()))?;

    // Validate EVERY row's actual byte lengths and finiteness BEFORE allocating ANY AlignedTensorBuffer!
    for i in 0..n {
        if tok_col.value(i).len() != tok_row_bytes || mask_col.value(i).len() != seq_len {
            return Err(DbError::Corruption(format!(
                "GRPO Arrow row {i} byte width mismatch"
            )));
        }
        if !rew_col.value(i).is_finite() || !adv_col.value(i).is_finite() {
            return Err(DbError::Corruption(format!(
                "GRPO Arrow row {i} contains non-finite reward/advantage"
            )));
        }
    }

    let tok_total = n
        .checked_mul(tok_row_bytes)
        .ok_or_else(|| DbError::Corruption("GRPO token buffer overflow".into()))?;
    let mask_total = n
        .checked_mul(seq_len)
        .ok_or_else(|| DbError::Corruption("GRPO mask buffer overflow".into()))?;
    let f32_total = n
        .checked_mul(size_of::<f32>())
        .ok_or_else(|| DbError::Corruption("GRPO f32 buffer overflow".into()))?;
    let u64_total = n
        .checked_mul(size_of::<u64>())
        .ok_or_else(|| DbError::Corruption("GRPO u64 buffer overflow".into()))?;
    if (tok_total as u64) > MAX_TENSOR_BYTES
        || (mask_total as u64) > MAX_TENSOR_BYTES
        || (f32_total as u64) > MAX_TENSOR_BYTES
        || (u64_total as u64) > MAX_TENSOR_BYTES
    {
        return Err(DbError::PayloadTooLarge(
            "GRPO Arrow tensor buffer exceeds MAX_TENSOR_BYTES".into(),
        ));
    }

    let mut token_ids = AlignedTensorBuffer::new_zeroed(tok_total)?;
    let mut attention_mask = AlignedTensorBuffer::new_zeroed(mask_total)?;
    let mut rewards = AlignedTensorBuffer::new_zeroed(f32_total)?;
    let mut advantages = AlignedTensorBuffer::new_zeroed(f32_total)?;
    let mut prompt_group_ids = AlignedTensorBuffer::new_zeroed(u64_total)?;
    let mut rollout_ids = Vec::with_capacity(n);
    let mut policy_versions = Vec::with_capacity(n);

    for i in 0..n {
        let t = tok_col.value(i);
        let m = mask_col.value(i);
        token_ids.as_mut_slice()[i * tok_row_bytes..(i + 1) * tok_row_bytes].copy_from_slice(t);
        attention_mask.as_mut_slice()[i * seq_len..(i + 1) * seq_len].copy_from_slice(m);
        rewards.as_mut_f32_slice()?[i] = rew_col.value(i);
        advantages.as_mut_f32_slice()?[i] = adv_col.value(i);
        prompt_group_ids.as_mut_u64_slice()?[i] = gid_col.value(i);
        rollout_ids.push(rid_col.value(i));
        policy_versions.push(pv_col.value(i));
    }

    Ok(GrpoMicroBatch {
        batch_seq,
        epoch,
        rank,
        world_size,
        tenant_id,
        group_count,
        rollout_ids,
        policy_versions,
        packed: PackedRlvrBatch {
            batch_size: n,
            seq_len,
            epoch: epoch_u32,
            rank,
            world_size,
            token_ids: Arc::new(token_ids),
            attention_mask: Arc::new(attention_mask),
            rewards: Arc::new(rewards),
            rewards_shape: vec![n as i64],
            advantages: Arc::new(advantages),
            advantages_shape: vec![n as i64],
            prompt_group_ids: Arc::new(prompt_group_ids),
        },
        next_cursor,
        cursor_token,
    })
}

/// Serialize a `GrpoMicroBatch` to official Apache Arrow IPC stream bytes.
pub fn grpo_batch_to_arrow_ipc(batch: &GrpoMicroBatch) -> Result<Vec<u8>> {
    let rb = pack_grpo_batch_to_arrow(batch)?;
    let mut out = Vec::new();
    {
        let mut writer = ArrowIpcStreamWriter::try_new(&mut out, &rb.schema())
            .map_err(|e| DbError::Storage(format!("GRPO Arrow IPC writer error: {e}")))?;
        writer
            .write(&rb)
            .map_err(|e| DbError::Storage(format!("GRPO Arrow IPC write error: {e}")))?;
        writer
            .finish()
            .map_err(|e| DbError::Storage(format!("GRPO Arrow IPC finish error: {e}")))?;
    }
    Ok(out)
}

/// Decode a `GrpoMicroBatch` from official Apache Arrow IPC stream bytes.
pub fn grpo_batch_from_arrow_ipc(
    bytes: &[u8],
    cursor_signing_key: Option<&[u8; 32]>,
) -> Result<GrpoMicroBatch> {
    let mut reader = ArrowIpcStreamReader::try_new(Cursor::new(bytes), None)
        .map_err(|e| DbError::Storage(format!("GRPO Arrow IPC reader error: {e}")))?;
    let rb = reader
        .next()
        .ok_or_else(|| DbError::Corruption("empty GRPO Arrow IPC stream".into()))?
        .map_err(|e| DbError::Corruption(format!("GRPO Arrow IPC decode error: {e}")))?;
    unpack_grpo_batch_from_arrow(&rb, cursor_signing_key)
}

// ══════════════════════════════════════════════════════════════════════════════════════════════════
// 9. Unit Tests (`cargo test --locked --lib -- dlpack_feeder`)
// ══════════════════════════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dlpack_aligned_buffer_and_deleter_zero_copy() {
        let before = active_dlpack_tensors();
        let data = vec![1.5f32, -2.25, 3.75, 42.0, 0.125, -99.5];
        let buf = Arc::new(AlignedTensorBuffer::from_f32_slice(&data).unwrap());
        assert!(buf.is_64_byte_aligned());
        let expected_addr = buf.as_ptr() as usize;

        let owner = DlTensorOwner::from_aligned(
            Arc::clone(&buf),
            DLDataType::f32(),
            &[2, 3],
            None,
            0,
        )
        .unwrap();
        let raw = owner.into_dlpack();
        assert_eq!(Arc::strong_count(&buf), 2);
        assert_eq!(active_dlpack_tensors(), before + 1);

        // Drop our local Arc; tensor memory must stay valid via manager_ctx!
        drop(buf);
        // SAFETY: `raw` is live until we call its deleter.
        unsafe {
            assert_eq!((*raw).dl_tensor.data as usize, expected_addr);
            assert_eq!((*raw).dl_tensor.ndim, 2);
            let s = std::slice::from_raw_parts((*raw).dl_tensor.data as *const f32, 6);
            assert_eq!(s, &data[..]);
            let del = (*raw).deleter.expect("deleter present");
            del(raw);
        }
        assert_eq!(active_dlpack_tensors(), before);
    }

    #[test]
    fn test_layout_validation_rejects_overflow_and_aliasing() {
        // Negative dimension
        assert!(validate_tensor_layout(DLDataType::f32(), &[-1, 4], None, 0, 1024).is_err());
        // Overflow in numel
        assert!(
            validate_tensor_layout(DLDataType::f32(), &[i64::MAX, 2], None, 0, usize::MAX).is_err()
        );
        // > 4 GiB DoS cap
        assert!(validate_tensor_layout(
            DLDataType::u8(),
            &[(MAX_TENSOR_BYTES as i64) + 1],
            None,
            0,
            usize::MAX
        )
        .is_err());
        // Zero-stride aliasing abuse
        assert!(validate_tensor_layout(
            DLDataType::f32(),
            &[4, 4],
            Some(&[0, 1]),
            0,
            1024
        )
        .is_err());
        // Overlapping non-zero strides
        assert!(validate_tensor_layout(
            DLDataType::f32(),
            &[4, 4],
            Some(&[2, 1]),
            0,
            1024
        )
        .is_err());
        // Valid transposed (column-major) non-overlapping strides
        let ok = validate_tensor_layout(
            DLDataType::f32(),
            &[4, 3],
            Some(&[1, 4]),
            0,
            48,
        )
        .unwrap();
        assert_eq!(ok.byte_len, 48);
    }

    #[test]
    fn test_splitmix_rank_sharding_exact_partition() {
        let total = 107usize;
        let world = 8usize;
        let parts = TrainingFeeder::verify_world_partition(total, world, 0xCAFE_BABE, 3).unwrap();
        let mut seen = BTreeSet::new();
        for idxs in parts.values() {
            assert!(idxs.len() == 13 || idxs.len() == 14);
            for &id in idxs {
                assert!(seen.insert(id), "duplicate index {id}");
            }
        }
        assert_eq!(seen.len(), total);
    }
}
