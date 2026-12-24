"""Zero-Copy PyTorch / JAX / vLLM / NumPy DLPack v1.0 Bridge for TrajectDB.

Pure Python 3.9+ stdlib-only implementation (`ctypes`, `mmap`, `struct`, `os`) — ZERO external
dependencies required!

Features:
- Official `dmlc/dlpack` v1.0 C-ABI structures (`DLDevice`, `DLDataType`, `DLTensor`,
  `DLManagedTensor`, `DLPackVersion`, `DLManagedTensorVersioned`).
- Direct zero-copy `mmap` consumer for TrajectDB's lock-free SPSC `ShmTensorRing` (`TDBSHM01`),
  verifying Castagnoli CRC32C checksums and supporting out-of-order consumer slot retirement.
- Official Python Array API / DLPack protocol (`__dlpack__` & `__dlpack_device__`) returning
  real `PyCapsule("dltensor")` and DLPack v1.0 `PyCapsule("dltensor_versioned")` handles pointing
  directly into the shared-memory `mmap` address (ZERO memcpy!) with safe `PyCapsule` destructors
  and reference-counted `DLManagedTensor.deleter` callbacks.
- `TrajectDataLoader` iterator yielding batches seamlessly to `torch.from_dlpack()`,
  `jax.dlpack.from_dlpack()`, `numpy.from_dlpack()`, or zero-copy `memoryview`.
- Optional `NativeDlpackRingConsumer` binding directly to `libtrajectdb.{dylib,so}` C-ABI exports.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import io
import json
import math
import mmap
import os
import re
import stat
import struct
import threading
import time
import urllib.parse
import urllib.request
import weakref
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

__all__ = [
    "DLPACK_MAJOR_VERSION",
    "DLPACK_MINOR_VERSION",
    "DLPACK_FLAG_BITMASK_READ_ONLY",
    "DLPACK_FLAG_BITMASK_IS_COPIED",
    "DLPACK_FLAG_BITMASK_IS_SUBBYTE_TYPE_PADDED",
    "KDL_CPU",
    "KDL_CUDA",
    "KDL_CUDA_HOST",
    "KDL_METAL",
    "KDL_INT",
    "KDL_UINT",
    "KDL_FLOAT",
    "KDL_BFLOAT",
    "KDL_BOOL",
    "DLDevice",
    "DLDataType",
    "DLTensor",
    "DLPackVersion",
    "DLManagedTensor",
    "DLManagedTensorVersioned",
    "ShmRingStats",
    "ShmRingReader",
    "ShmTensorView",
    "ShmTensorBatch",
    "TrajectDataLoader",
    "NativeDlpackRingConsumer",
    "crc32c",
    "active_dlpack_exports",
    "consume_dlpack_capsule",
    # v1.10.0 Distributed RLVR / TDBDL1 / PyTorch / JAX Grain / Ray Data Connectors
    "TDBDL1_MAGIC",
    "TDBDL1_HEADER_SIZE",
    "TDBDL1_FLAG_CRC32C",
    "TDBDL1_FLAG_HAS_CURSOR",
    "TDBDL1_FLAG_FINAL_FRAME",
    "STREAM_CURSOR_PREFIX",
    "TdbdlTensorView",
    "TdbdlFrameBatch",
    "encode_dlpack_stream_frame",
    "decode_dlpack_stream_frame",
    "iter_dlpack_stream_frames",
    "verify_cursor_token",
    "TrajectDbRlvrIterableDataset",
    "TrajectDbGrainSource",
    "RayReadTask",
    "TrajectDbRayDatasource",
]

# ── Official DLPack v1.0 Constants ───────────────────────────────────────────────────────────────

DLPACK_MAJOR_VERSION = 1
DLPACK_MINOR_VERSION = 0

DLPACK_FLAG_BITMASK_READ_ONLY = 1 << 0
DLPACK_FLAG_BITMASK_IS_COPIED = 1 << 1
DLPACK_FLAG_BITMASK_IS_SUBBYTE_TYPE_PADDED = 1 << 2

KDL_CPU = 1
KDL_CUDA = 2
KDL_CUDA_HOST = 3
KDL_OPENCL = 4
KDL_VULKAN = 7
KDL_METAL = 8
KDL_ROCM = 10

KDL_INT = 0
KDL_UINT = 1
KDL_FLOAT = 2
KDL_OPAQUE_HANDLE = 3
KDL_BFLOAT = 4
KDL_COMPLEX = 5
KDL_BOOL = 6

# ── Shared-Memory Ring Constants (exact binary parity with `src/storage/dlpack_feeder.rs`) ───────

SHM_RING_MAGIC = b"TDBSHM01"
SHM_RING_VERSION = 1
SHM_RING_HEADER_SIZE = 4096
SHM_SLOT_HEADER_SIZE = 128
SHM_BUNDLE_DESC_SIZE = 128
MAX_TENSOR_NDIM = 8
MAX_TENSOR_BYTES = 4 * 1024 * 1024 * 1024
MAX_BUNDLE_TENSORS = 32
MAX_SHM_RING_SLOTS = 65536
TENSOR_ALIGNMENT = 64
_U32_MAX = (1 << 32) - 1
_U64_MAX = (1 << 64) - 1
_HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_UINT_DEC_RE = re.compile(r"^[0-9]+$")
_READ_EXACT_CHUNK_BYTES = 1024 * 1024  # 1 MiB max per stream.read() call

SHM_RING_FLAG_CRC32C = 1 << 0

SLOT_KIND_SINGLE_TENSOR = 0
SLOT_KIND_RLVR_BATCH = 1
SLOT_KIND_VLA_BATCH = 2
SLOT_KIND_NAMED_BUNDLE = 3

# Header atomic offsets (matching `ShmRingHeader` cache-line layout)
_OFF_WRITE_SEQ = 64
_OFF_PRODUCER_CLOSED = 72
_OFF_TOTAL_BYTES_WRITTEN = 80
_OFF_TOTAL_BATCHES_PUSHED = 88
_OFF_READ_SEQ = 128
_OFF_TOTAL_BATCHES_POPPED = 136

_RING_GEOM_STRUCT = struct.Struct("<8sIIQQQQ")
_SLOT_HEADER_STRUCT = struct.Struct("<BBHIIIQQIIIIIIQ8I8I")
_BUNDLE_DESC_STRUCT = struct.Struct("<32sBBHIQQQ8I8I")

assert _SLOT_HEADER_STRUCT.size == SHM_SLOT_HEADER_SIZE
assert _BUNDLE_DESC_STRUCT.size == SHM_BUNDLE_DESC_SIZE


# ── Pure-Python Castagnoli CRC32C (bit-exact parity with Rust hardware CRC32C) ───────────────────

def _build_crc32c_table() -> Tuple[int, ...]:
    poly = 0x82F63B78
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c_append(initial: int, data: Union[bytes, bytearray, memoryview]) -> int:
    """Incrementally extend a Castagnoli CRC32C checksum (bit-exact parity with Rust `crc32c_append`)."""
    tbl = _CRC32C_TABLE
    crc = (initial ^ 0xFFFFFFFF) & 0xFFFFFFFF
    mv = memoryview(data).cast("B")
    try:
        for b in mv:
            crc = tbl[(crc ^ b) & 0xFF] ^ (crc >> 8)
    finally:
        mv.release()
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def crc32c(data: Union[bytes, bytearray, memoryview]) -> int:
    """Compute Castagnoli CRC32C checksum matching TrajectDB's hardware SSE4.2/ARMv8-CRC."""
    return crc32c_append(0, data)


def _validate_tensor_layout(
    dtype: "DLDataType",
    shape: Tuple[int, ...],
    strides: Tuple[int, ...],
    available_bytes: int,
    abs_off: int,
) -> None:
    """Strict layout validation with full parity against Rust `validate_tensor_layout`."""
    if len(shape) > MAX_TENSOR_NDIM:
        raise ValueError(f"tensor ndim {len(shape)} exceeds MAX_TENSOR_NDIM ({MAX_TENSOR_NDIM})")
    if len(strides) != len(shape):
        raise ValueError(f"strides length {len(strides)} does not match ndim {len(shape)}")

    code = int(dtype.code)
    bits = int(dtype.bits)
    lanes = int(dtype.lanes)
    if code < 0 or code > KDL_BOOL:
        raise ValueError(f"unknown DLDataType code {code}")
    if bits <= 0 or lanes <= 0:
        raise ValueError(f"invalid DLDataType bits={bits} lanes={lanes}")
    total_bits = bits * lanes
    if total_bits % 8 != 0:
        raise ValueError(f"sub-byte DLDataType ({total_bits} bits) is not byte-aligned")
    itemsize = total_bits // 8
    if itemsize <= 0:
        raise ValueError(f"invalid DLDataType itemsize {itemsize}")

    if abs_off < 0 or (abs_off % TENSOR_ALIGNMENT) != 0:
        raise ValueError(
            f"tensor offset {abs_off} is not {TENSOR_ALIGNMENT}-byte aligned"
        )
    if available_bytes < 0 or available_bytes > MAX_TENSOR_BYTES:
        raise ValueError(f"tensor available_bytes {available_bytes} out of bounds")

    numel = 1
    for axis, dim in enumerate(shape):
        if dim < 0:
            raise ValueError(f"negative tensor dimension {dim} at axis {axis}")
        numel *= dim
        if numel > _U64_MAX:
            raise ValueError("tensor shape numel overflow")

    logical_bytes = numel * itemsize
    if logical_bytes > MAX_TENSOR_BYTES:
        raise ValueError(
            f"tensor logical size {logical_bytes} bytes exceeds 4 GiB cap ({MAX_TENSOR_BYTES})"
        )

    active_axes: List[Tuple[int, int]] = []
    for axis, (dim, stride) in enumerate(zip(shape, strides)):
        if stride < 0:
            raise ValueError(f"negative stride {stride} at axis {axis}")
        if dim > 1:
            if stride == 0:
                raise ValueError(
                    f"zero-stride aliasing abuse rejected at axis {axis} (dim={dim})"
                )
            active_axes.append((stride, dim))

    active_axes.sort(key=lambda pair: pair[0])
    max_elem_idx = 0
    for stride, dim in active_axes:
        if stride <= max_elem_idx:
            raise ValueError(
                f"overlapping/aliasing tensor strides rejected (stride={stride} <= reachable={max_elem_idx})"
            )
        span = (dim - 1) * stride
        max_elem_idx += span
        if max_elem_idx > _U64_MAX:
            raise ValueError("stride extent overflow")

    if numel == 0:
        required_span_bytes = 0
    else:
        span_elems = max_elem_idx + 1
        if span_elems > _U64_MAX:
            raise ValueError("tensor span overflow")
        required_span_bytes = span_elems * itemsize
        if required_span_bytes > MAX_TENSOR_BYTES:
            raise ValueError(
                f"strided tensor span {required_span_bytes} bytes exceeds 4 GiB cap ({MAX_TENSOR_BYTES})"
            )

    if required_span_bytes > available_bytes:
        raise ValueError(
            f"tensor required span {required_span_bytes} bytes exceeds available {available_bytes} bytes"
        )


# ── Official DLPack v1.0 ctypes Structures ───────────────────────────────────────────────────────

class DLDevice(ctypes.Structure):
    _fields_ = [
        ("device_type", ctypes.c_int32),
        ("device_id", ctypes.c_int32),
    ]


class DLDataType(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint8),
        ("bits", ctypes.c_uint8),
        ("lanes", ctypes.c_uint16),
    ]

    @property
    def itemsize(self) -> int:
        return (int(self.bits) * int(self.lanes)) // 8

    @property
    def struct_format(self) -> str:
        c, b, lanes = int(self.code), int(self.bits), int(self.lanes)
        if lanes != 1:
            raise ValueError(f"unsupported DLDataType lanes={lanes} for struct format (expected 1)")
        if c == KDL_FLOAT:
            fmt = {16: "e", 32: "f", 64: "d"}.get(b)
            if fmt is not None:
                return fmt
        elif c == KDL_INT:
            fmt = {8: "b", 16: "h", 32: "i", 64: "q"}.get(b)
            if fmt is not None:
                return fmt
        elif c == KDL_UINT:
            fmt = {8: "B", 16: "H", 32: "I", 64: "Q"}.get(b)
            if fmt is not None:
                return fmt
        elif c == KDL_BOOL and b == 8:
            return "?"
        raise ValueError(f"unsupported DLDataType for struct format: code={c}, bits={b}, lanes={lanes}")

    @property
    def name(self) -> str:
        c, b = int(self.code), int(self.bits)
        if c == KDL_FLOAT:
            return f"float{b}"
        if c == KDL_BFLOAT:
            return f"bfloat{b}"
        if c == KDL_INT:
            return f"int{b}"
        if c == KDL_UINT:
            return f"uint{b}"
        if c == KDL_BOOL:
            return "bool"
        return f"dltype({c},{b},{int(self.lanes)})"


class DLTensor(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("device", DLDevice),
        ("ndim", ctypes.c_int32),
        ("dtype", DLDataType),
        ("shape", ctypes.POINTER(ctypes.c_int64)),
        ("strides", ctypes.POINTER(ctypes.c_int64)),
        ("byte_offset", ctypes.c_uint64),
    ]


class DLPackVersion(ctypes.Structure):
    _fields_ = [
        ("major", ctypes.c_uint32),
        ("minor", ctypes.c_uint32),
    ]


class DLManagedTensor(ctypes.Structure):
    pass


_DELETER_FUNC = ctypes.CFUNCTYPE(None, ctypes.POINTER(DLManagedTensor))

DLManagedTensor._fields_ = [
    ("dl_tensor", DLTensor),
    ("manager_ctx", ctypes.c_void_p),
    ("deleter", _DELETER_FUNC),
]


class DLManagedTensorVersioned(ctypes.Structure):
    pass


_VERSIONED_DELETER_FUNC = ctypes.CFUNCTYPE(None, ctypes.POINTER(DLManagedTensorVersioned))

DLManagedTensorVersioned._fields_ = [
    ("version", DLPackVersion),
    ("manager_ctx", ctypes.c_void_p),
    ("deleter", _VERSIONED_DELETER_FUNC),
    ("flags", ctypes.c_uint64),
    ("dl_tensor", DLTensor),
]


# ── CPython PyCapsule C-API Bindings (safe across Python 3.9 - 3.15!) ────────────────────────────

# NOTE: PyCapsule_Destructor receives a borrowed `PyObject*` whose ob_refcnt is ALREADY 0 during
# capsule_dealloc! Declaring the argument as `c_void_p` (NOT `py_object`) avoids any Py_INCREF /
# Py_DECREF refcount resurrection bug on Python 3.12-3.15.
_PYCAPSULE_DESTRUCTOR = ctypes.CFUNCTYPE(None, ctypes.c_void_p)

_pyapi = ctypes.pythonapi

_PyCapsule_New = _pyapi.PyCapsule_New
_PyCapsule_New.argtypes = [ctypes.c_void_p, ctypes.c_char_p, _PYCAPSULE_DESTRUCTOR]
_PyCapsule_New.restype = ctypes.py_object

# Raw-pointer variants used inside capsule destructors (ob_refcnt == 0 safe)
_PyCapsule_IsValid_Raw = _pyapi.PyCapsule_IsValid
_PyCapsule_IsValid_Raw.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
_PyCapsule_IsValid_Raw.restype = ctypes.c_int

_PyCapsule_GetPointer_Raw = _pyapi.PyCapsule_GetPointer
_PyCapsule_GetPointer_Raw.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
_PyCapsule_GetPointer_Raw.restype = ctypes.c_void_p

# Safe Python-object variants for explicit consumer inspection/testing (PYFUNCTYPE keeps GIL held!)
_PyCapsule_IsValid_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_int, ctypes.py_object, ctypes.c_char_p
)(ctypes.cast(_pyapi.PyCapsule_IsValid, ctypes.c_void_p).value)

_PyCapsule_GetPointer_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_void_p, ctypes.py_object, ctypes.c_char_p
)(ctypes.cast(_pyapi.PyCapsule_GetPointer, ctypes.c_void_p).value)

_PyCapsule_GetName_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_char_p, ctypes.py_object
)(ctypes.cast(_pyapi.PyCapsule_GetName, ctypes.c_void_p).value)

_PyCapsule_SetName_Obj = ctypes.PYFUNCTYPE(
    ctypes.c_int, ctypes.py_object, ctypes.c_char_p
)(ctypes.cast(_pyapi.PyCapsule_SetName, ctypes.c_void_p).value)

# Persistent C string buffers because PyCapsule_New stores the `const char*` without copying!
_NAME_DLTENSOR = ctypes.create_string_buffer(b"dltensor")
_NAME_USED_DLTENSOR = ctypes.create_string_buffer(b"used_dltensor")
_NAME_DLTENSOR_VERSIONED = ctypes.create_string_buffer(b"dltensor_versioned")
_NAME_USED_DLTENSOR_VERSIONED = ctypes.create_string_buffer(b"used_dltensor_versioned")


# ── Global Export Registry & Module-Level Trampoline Callbacks (Zero Leak / Zero Double-Free) ────

_EXPORTS_LOCK = threading.Lock()
_NEXT_EXPORT_ID = 1
_LIVE_DLPACK_EXPORTS: Dict[int, "_ExportHolder"] = {}


def active_dlpack_exports() -> int:
    """Return the number of currently live Python DLPack exports awaiting deleter invocation."""
    with _EXPORTS_LOCK:
        return len(_LIVE_DLPACK_EXPORTS)


class _ExportHolder:
    """Pins ctypes structs, shape/strides arrays, and the underlying ring lease until deleter runs."""

    __slots__ = ("managed", "shape_arr", "strides_arr", "lease", "copied_buf", "released")

    def __init__(
        self,
        managed: Union[DLManagedTensor, DLManagedTensorVersioned],
        shape_arr: Any,
        strides_arr: Any,
        lease: Optional["_SlotLease"],
        copied_buf: Optional[Any],
    ) -> None:
        self.managed = managed
        self.shape_arr = shape_arr
        self.strides_arr = strides_arr
        self.lease = lease
        self.copied_buf = copied_buf
        self.released = False

    def release(self) -> None:
        if not self.released:
            self.released = True
            if self.lease is not None:
                self.lease.release()
                self.lease = None
            self.copied_buf = None


def _release_export_token(token_id: int) -> None:
    if not token_id:
        return
    with _EXPORTS_LOCK:
        holder = _LIVE_DLPACK_EXPORTS.pop(token_id, None)
    if holder is not None:
        holder.release()


@_DELETER_FUNC
def _dlpack_deleter_trampoline(managed_ptr: Any) -> None:
    if not managed_ptr:
        return
    managed = managed_ptr.contents
    token = managed.manager_ctx
    if not token:
        return
    managed.manager_ctx = None
    managed.deleter = _DELETER_FUNC(0)
    managed.dl_tensor.data = None
    _release_export_token(int(token))


@_VERSIONED_DELETER_FUNC
def _dlpack_versioned_deleter_trampoline(managed_ptr: Any) -> None:
    if not managed_ptr:
        return
    managed = managed_ptr.contents
    token = managed.manager_ctx
    if not token:
        return
    managed.manager_ctx = None
    managed.deleter = _VERSIONED_DELETER_FUNC(0)
    managed.dl_tensor.data = None
    _release_export_token(int(token))


@_PYCAPSULE_DESTRUCTOR
def _capsule_destructor_legacy(cap_ptr: int) -> None:
    if not cap_ptr:
        return
    if _PyCapsule_IsValid_Raw(cap_ptr, _NAME_DLTENSOR):
        raw_ptr = _PyCapsule_GetPointer_Raw(cap_ptr, _NAME_DLTENSOR)
        if raw_ptr:
            managed_ptr = ctypes.cast(raw_ptr, ctypes.POINTER(DLManagedTensor))
            token = managed_ptr.contents.manager_ctx
            if token:
                managed_ptr.contents.manager_ctx = None
                managed_ptr.contents.deleter = _DELETER_FUNC(0)
                managed_ptr.contents.dl_tensor.data = None
                _release_export_token(int(token))


@_PYCAPSULE_DESTRUCTOR
def _capsule_destructor_versioned(cap_ptr: int) -> None:
    if not cap_ptr:
        return
    if _PyCapsule_IsValid_Raw(cap_ptr, _NAME_DLTENSOR_VERSIONED):
        raw_ptr = _PyCapsule_GetPointer_Raw(cap_ptr, _NAME_DLTENSOR_VERSIONED)
        if raw_ptr:
            managed_ptr = ctypes.cast(raw_ptr, ctypes.POINTER(DLManagedTensorVersioned))
            token = managed_ptr.contents.manager_ctx
            if token:
                managed_ptr.contents.manager_ctx = None
                managed_ptr.contents.deleter = _VERSIONED_DELETER_FUNC(0)
                managed_ptr.contents.dl_tensor.data = None
                _release_export_token(int(token))


# ── Shared-Memory Ring Reader & Reference-Counted Slot Lease ─────────────────────────────────────

class ShmRingStats:
    __slots__ = (
        "slot_count",
        "slot_stride_bytes",
        "write_seq",
        "read_seq",
        "pending_slots",
        "producer_closed",
        "total_bytes_written",
        "total_batches_pushed",
        "total_batches_popped",
    )

    def __init__(
        self,
        slot_count: int,
        slot_stride_bytes: int,
        write_seq: int,
        read_seq: int,
        producer_closed: bool,
        total_bytes_written: int,
        total_batches_pushed: int,
        total_batches_popped: int,
    ) -> None:
        self.slot_count = slot_count
        self.slot_stride_bytes = slot_stride_bytes
        self.write_seq = write_seq
        self.read_seq = read_seq
        self.pending_slots = max(0, write_seq - read_seq)
        self.producer_closed = producer_closed
        self.total_bytes_written = total_bytes_written
        self.total_batches_pushed = total_batches_pushed
        self.total_batches_popped = total_batches_popped


class _SlotLease:
    """Reference-counted lease pinning one `ShmTensorRing` slot across views and DLPack exports."""

    __slots__ = ("_reader", "_seq", "_lock", "_refcount")

    def __init__(self, reader: "ShmRingReader", seq: int, initial_refs: int = 1) -> None:
        self._reader = reader
        self._seq = seq
        self._lock = threading.Lock()
        self._refcount = initial_refs

    def acquire(self) -> "_SlotLease":
        with self._lock:
            if self._refcount <= 0:
                raise RuntimeError("attempted to acquire an already-released ShmSlotLease")
            self._refcount += 1
        return self

    def release(self) -> None:
        should_retire = False
        with self._lock:
            if self._refcount > 0:
                self._refcount -= 1
                if self._refcount == 0:
                    should_retire = True
        if should_retire:
            self._reader._retire_slot(self._seq)


def _validate_ring_path(path: str) -> None:
    if not path or "\x00" in path:
        raise ValueError("shared-memory ring path must be non-empty and contain no NUL bytes")
    norm = path.replace("\\", "/")
    parts = norm.split("/")
    if ".." in parts:
        raise PermissionError(f"path traversal ('..') rejected for ring path: {path}")
    # Walk ALL ancestor components rejecting symlinks (allowing macOS system `/tmp` and `/var`).
    is_abs = norm.startswith("/")
    cur = "/" if is_abs else ""
    non_empty = [p for p in parts if p and p != "."]
    if not non_empty:
        raise ValueError(f"shared-memory ring path must name a file: {path}")
    for comp in non_empty[:-1]:
        if cur in ("", "/"):
            cur = f"{cur}{comp}"
        else:
            cur = f"{cur}/{comp}"
        if cur in ("/tmp", "/var"):
            continue
        if os.path.islink(cur):
            raise PermissionError(f"symlink ancestor directory rejected for ring path: {cur}")
    if os.path.islink(path):
        raise PermissionError(f"symlink rejected for ring path: {path}")


class ShmRingReader:
    """Zero-copy `mmap` consumer for TrajectDB's POSIX shared-memory `ShmTensorRing`."""

    def __init__(self, path: str, *, verify_crc: bool = True) -> None:
        self._fd: int = -1
        self._mm: Optional[mmap.mmap] = None
        self._len: int = 0
        self._path: str = path
        self._lock = threading.RLock()
        self._closed_requested: bool = False
        self._active_leases: int = 0
        self._base_addr: int = 0
        self._mv_watchers: List[Tuple[Any, Callable[[], None]]] = []

        _validate_ring_path(path)
        flags = os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"ring path is not a regular file: {path}")
            if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                raise PermissionError(
                    f"ring file permissions {oct(stat.S_IMODE(st.st_mode))} violate owner-only 0600"
                )
            file_len = st.st_size
            if file_len < SHM_RING_HEADER_SIZE:
                raise ValueError(f"corrupt shm ring: size {file_len} < {SHM_RING_HEADER_SIZE}")
            if file_len > MAX_TENSOR_BYTES:
                raise ValueError(f"corrupt shm ring: size {file_len} exceeds {MAX_TENSOR_BYTES}")
            mm = mmap.mmap(fd, file_len, access=mmap.ACCESS_WRITE)
        except Exception:
            os.close(fd)
            raise

        self._fd = fd
        self._mm = mm
        self._len = file_len

        # Obtain the exact virtual memory base address without keeping an exported PEP-3118 view.
        probe = (ctypes.c_uint8 * 1).from_buffer(mm, 0)
        self._base_addr = ctypes.addressof(probe)
        del probe

        try:
            magic, version, hdr_size, slot_count, slot_stride, slot_hdr_size, ring_flags = (
                _RING_GEOM_STRUCT.unpack_from(mm, 0)
            )
            if magic != SHM_RING_MAGIC:
                raise ValueError(f"corrupt shm ring magic: {magic!r}")
            if version != SHM_RING_VERSION:
                raise ValueError(f"unsupported shm ring version: {version}")
            if hdr_size != SHM_RING_HEADER_SIZE or slot_hdr_size != SHM_SLOT_HEADER_SIZE:
                raise ValueError("corrupt shm ring header sizes")
            if slot_count < 2 or slot_count > MAX_SHM_RING_SLOTS:
                raise ValueError(f"invalid shm ring slot_count: {slot_count}")
            if slot_stride < SHM_SLOT_HEADER_SIZE + TENSOR_ALIGNMENT or (slot_stride % TENSOR_ALIGNMENT) != 0:
                raise ValueError(f"invalid shm ring slot_stride_bytes: {slot_stride}")
            expected_total = SHM_RING_HEADER_SIZE + slot_count * slot_stride
            if expected_total > file_len:
                raise ValueError(
                    f"truncated shm ring: header requires {expected_total} bytes, got {file_len}"
                )
            initial_read = self._load_u64(_OFF_READ_SEQ)
            if initial_read >= _U64_MAX:
                raise ValueError("corrupt shm ring: read_seq is at u64::MAX")
        except Exception:
            mm.close()
            os.close(fd)
            self._mm = None
            self._fd = -1
            raise

        self.slot_count = int(slot_count)
        self.slot_stride_bytes = int(slot_stride)
        self.crc_enabled = bool(ring_flags & SHM_RING_FLAG_CRC32C)
        self.verify_crc = bool(verify_crc and self.crc_enabled)

        self._claimed_seq = initial_read
        self._next_retire = initial_read
        self._retired: set[int] = set()

    @property
    def base_addr(self) -> int:
        """Virtual address of the mapped shared-memory region (for zero-copy pointer checks)."""
        return self._base_addr

    @property
    def mapping_len(self) -> int:
        return self._len

    def _load_u64(self, offset: int) -> int:
        return int(ctypes.c_uint64.from_address(self._base_addr + offset).value)

    def _store_u64(self, offset: int, val: int) -> None:
        ctypes.c_uint64.from_address(self._base_addr + offset).value = val

    def _register_mv_watcher(self, wref: Any, rel_fn: Callable[[], None]) -> None:
        with self._lock:
            self._mv_watchers.append((wref, rel_fn))

    def _sweep_mv_watchers(self) -> None:
        to_release: List[Callable[[], None]] = []
        with self._lock:
            if not self._mv_watchers:
                return
            remaining: List[Tuple[Any, Callable[[], None]]] = []
            for wref, rel_fn in self._mv_watchers:
                mv = wref()
                if mv is None:
                    to_release.append(rel_fn)
                    continue
                try:
                    _ = mv.nbytes
                    remaining.append((wref, rel_fn))
                except ValueError:
                    # `mv.release()` has already been invoked!
                    to_release.append(rel_fn)
            self._mv_watchers = remaining
        for rel_fn in to_release:
            rel_fn()

    def stats(self) -> ShmRingStats:
        self._sweep_mv_watchers()
        with self._lock:
            if self._mm is None:
                raise RuntimeError("ShmRingReader is closed")
            return ShmRingStats(
                slot_count=self.slot_count,
                slot_stride_bytes=self.slot_stride_bytes,
                write_seq=self._load_u64(_OFF_WRITE_SEQ),
                read_seq=self._load_u64(_OFF_READ_SEQ),
                producer_closed=self._load_u64(_OFF_PRODUCER_CLOSED) != 0,
                total_bytes_written=self._load_u64(_OFF_TOTAL_BYTES_WRITTEN),
                total_batches_pushed=self._load_u64(_OFF_TOTAL_BATCHES_PUSHED),
                total_batches_popped=self._load_u64(_OFF_TOTAL_BATCHES_POPPED),
            )

    def _retire_slot(self, seq: int) -> None:
        with self._lock:
            if self._active_leases > 0:
                self._active_leases -= 1
            if seq == self._next_retire:
                if self._next_retire < _U64_MAX:
                    self._next_retire += 1
                    while self._next_retire in self._retired:
                        self._retired.remove(self._next_retire)
                        if self._next_retire >= _U64_MAX:
                            break
                        self._next_retire += 1
                if self._mm is not None:
                    self._store_u64(_OFF_READ_SEQ, self._next_retire)
            elif seq > self._next_retire:
                self._retired.add(seq)
            if self._closed_requested and self._active_leases == 0:
                self._close_unlocked()

    def _close_unlocked(self) -> None:
        if self._mm is not None:
            try:
                self._mm.close()
            except BufferError:
                # An exported PEP-3118 memoryview sub-slice still pins this mapping; keep open.
                return
            self._mm = None
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1

    def close(self) -> None:
        """Close the ring mapping (safely deferred if exported DLPack/memoryview handles still reference slots)."""
        self._sweep_mv_watchers()
        with self._lock:
            self._closed_requested = True
            if self._active_leases == 0:
                self._close_unlocked()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "ShmRingReader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def try_pop_batch(self) -> Tuple[str, Optional["ShmTensorBatch"]]:
        """Non-blocking pop returning `('ready', batch)`, `('empty', None)`, or `('closed', None)`."""
        self._sweep_mv_watchers()
        with self._lock:
            if self._mm is None:
                return ("closed", None)
            write_seq = self._load_u64(_OFF_WRITE_SEQ)
            if self._claimed_seq >= write_seq:
                if self._load_u64(_OFF_PRODUCER_CLOSED) != 0 and self._claimed_seq >= self._load_u64(
                    _OFF_WRITE_SEQ
                ):
                    return ("closed", None)
                return ("empty", None)

            seq = self._claimed_seq
            if seq >= _U64_MAX:
                raise ValueError("corrupt shm ring: claimed_seq reached u64::MAX")
            slot_idx = seq % self.slot_count
            slot_off = SHM_RING_HEADER_SIZE + slot_idx * self.slot_stride_bytes

            fields = _SLOT_HEADER_STRUCT.unpack_from(self._mm, slot_off)
            d_code, d_bits, d_lanes = fields[0], fields[1], fields[2]
            ndim, slot_kind, expected_crc = fields[3], fields[4], fields[5]
            byte_len, batch_seq = fields[6], fields[7]
            epoch, rank, world_size = fields[8], fields[9], fields[10]
            payload_offset, tensor_count, _reserved0, slot_flags = (
                fields[11],
                fields[12],
                fields[13],
                fields[14],
            )
            shape_raw = fields[15:23]
            strides_raw = fields[23:31]

            if batch_seq != seq:
                raise ValueError(
                    f"corrupt slot {seq}: batch_seq mismatch (header has {batch_seq}, expected {seq})"
                )

            if (
                payload_offset < SHM_SLOT_HEADER_SIZE
                or (payload_offset % TENSOR_ALIGNMENT) != 0
                or byte_len > MAX_TENSOR_BYTES
                or payload_offset + byte_len > self.slot_stride_bytes
                or slot_off + payload_offset + byte_len > self._len
            ):
                raise ValueError(
                    f"corrupt slot {seq}: payload_offset={payload_offset}, byte_len={byte_len}"
                )

            if self.verify_crc and self.crc_enabled:
                if (slot_flags & SHM_RING_FLAG_CRC32C) == 0:
                    raise ValueError(
                        f"corrupt slot {seq}: SHM_RING_FLAG_CRC32C flag cleared on CRC-enabled ring"
                    )
                hdr_bytes = bytearray(self._mm[slot_off : slot_off + SHM_SLOT_HEADER_SIZE])
                hdr_bytes[12:16] = b"\x00\x00\x00\x00"
                hdr_crc = crc32c_append(0, hdr_bytes)
                base_mv = memoryview(self._mm)
                try:
                    payload_mv = base_mv[
                        slot_off + payload_offset : slot_off + payload_offset + byte_len
                    ]
                    try:
                        actual_crc = crc32c_append(hdr_crc, payload_mv)
                    finally:
                        payload_mv.release()
                finally:
                    base_mv.release()
                if actual_crc != expected_crc:
                    raise ValueError(
                        f"CRC32C mismatch on slot {seq}: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
                    )

            # Stage and strictly validate ALL tensors BEFORE constructing `_SlotLease`,
            # incrementing `_active_leases`, or advancing `_claimed_seq`!
            parsed_specs: List[Tuple[str, int, DLDataType, Tuple[int, ...], Tuple[int, ...], int]] = []
            if slot_kind == SLOT_KIND_SINGLE_TENSOR:
                if ndim > MAX_TENSOR_NDIM:
                    raise ValueError(f"corrupt slot ndim {ndim}")
                dtype = DLDataType(d_code, d_bits, d_lanes)
                shape = tuple(int(shape_raw[i]) for i in range(ndim))
                strides = tuple(int(strides_raw[i]) for i in range(ndim))
                abs_off = slot_off + payload_offset
                _validate_tensor_layout(dtype, shape, strides, int(byte_len), abs_off)
                parsed_specs.append(("tensor", abs_off, dtype, shape, strides, int(byte_len)))
            else:
                if tensor_count == 0 or tensor_count > MAX_BUNDLE_TENSORS:
                    raise ValueError(f"corrupt bundle tensor_count {tensor_count}")
                desc_bytes = tensor_count * SHM_BUNDLE_DESC_SIZE
                if desc_bytes > byte_len:
                    raise ValueError("corrupt bundle descriptor table exceeds slot byte_len")
                for i in range(tensor_count):
                    df = _BUNDLE_DESC_STRUCT.unpack_from(
                        self._mm, slot_off + payload_offset + i * SHM_BUNDLE_DESC_SIZE
                    )
                    raw_name = df[0]
                    t_name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    t_dtype = DLDataType(df[1], df[2], df[3])
                    t_ndim = int(df[4])
                    t_off = int(df[5])
                    t_len = int(df[6])
                    if (
                        t_ndim > MAX_TENSOR_NDIM
                        or t_off < payload_offset + desc_bytes
                        or (t_off % TENSOR_ALIGNMENT) != 0
                        or t_len > MAX_TENSOR_BYTES
                        or t_off + t_len > payload_offset + byte_len
                        or slot_off + t_off + t_len > self._len
                    ):
                        raise ValueError(f"corrupt bundle tensor {i} bounds")
                    t_shape = tuple(int(df[8 + j]) for j in range(t_ndim))
                    t_strides = tuple(int(df[16 + j]) for j in range(t_ndim))
                    abs_off = slot_off + t_off
                    _validate_tensor_layout(t_dtype, t_shape, t_strides, t_len, abs_off)
                    parsed_specs.append((t_name, abs_off, t_dtype, t_shape, t_strides, t_len))

            # All validations passed — now construct lease & views and advance `_claimed_seq`.
            lease = _SlotLease(self, seq, initial_refs=len(parsed_specs))
            self._active_leases += 1
            try:
                views = [
                    ShmTensorView(
                        name=t_name,
                        reader=self,
                        abs_off=t_abs_off,
                        data_ptr=self._base_addr + t_abs_off,
                        dtype=t_dtype,
                        shape=t_shape,
                        strides=t_strides,
                        nbytes=t_nbytes,
                        lease=lease,
                    )
                    for (t_name, t_abs_off, t_dtype, t_shape, t_strides, t_nbytes) in parsed_specs
                ]
            except Exception:
                self._active_leases -= 1
                raise

            self._claimed_seq = seq + 1
            popped = self._load_u64(_OFF_TOTAL_BATCHES_POPPED) + 1
            self._store_u64(_OFF_TOTAL_BATCHES_POPPED, popped)

            batch = ShmTensorBatch(
                batch_seq=int(batch_seq),
                epoch=int(epoch),
                rank=int(rank),
                world_size=int(world_size),
                slot_kind=int(slot_kind),
                crc32c=int(expected_crc),
                views=views,
            )
            return ("ready", batch)

    def pop_batch(self, timeout_s: float = 5.0) -> Optional["ShmTensorBatch"]:
        """Blocking pop returning the next zero-copy `ShmTensorBatch`, or `None` on producer EOF."""
        deadline = time.monotonic() + timeout_s
        spins = 0
        while True:
            status, batch = self.try_pop_batch()
            if status == "ready":
                return batch
            if status == "closed":
                return None
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out after {timeout_s:.3f}s waiting for ShmTensorRing slot {self._claimed_seq}"
                )
            if spins < 32:
                spins += 1
            else:
                time.sleep(0.0002)


# ── Zero-Copy DLPack v1.0 Tensor View & Batch Containers ─────────────────────────────────────────

class ShmTensorView:
    """Zero-copy tensor view backed directly by a TrajectDB `ShmTensorRing` `mmap` slot.

    Implements the official Python Array API / DLPack v1.0 protocol (`__dlpack__` and
    `__dlpack_device__`), working seamlessly with:
    - `torch.from_dlpack(view)`
    - `jax.dlpack.from_dlpack(view)`
    - `numpy.from_dlpack(view)`
    - `view.memoryview()` (zero-copy stdlib view)
    """

    __slots__ = (
        "name",
        "_reader",
        "_abs_off",
        "_data_ptr",
        "dtype",
        "shape",
        "strides",
        "nbytes",
        "_lease",
        "_released",
    )

    def __init__(
        self,
        *,
        name: str,
        reader: ShmRingReader,
        abs_off: int,
        data_ptr: int,
        dtype: DLDataType,
        shape: Tuple[int, ...],
        strides: Tuple[int, ...],
        nbytes: int,
        lease: _SlotLease,
    ) -> None:
        self.name = name
        self._reader = reader
        self._abs_off = int(abs_off)
        self._data_ptr = int(data_ptr)
        self.dtype = dtype
        self.shape = shape
        self.strides = strides
        self.nbytes = int(nbytes)
        self._lease: Optional[_SlotLease] = lease
        self._released = False

    @property
    def data_ptr(self) -> int:
        """Exact virtual memory address inside the `mmap` slot (zero-copy!)."""
        return self._data_ptr

    @property
    def itemsize(self) -> int:
        return self.dtype.itemsize

    @property
    def device(self) -> Tuple[int, int]:
        return (KDL_CPU, 0)

    def __dlpack_device__(self) -> Tuple[int, int]:
        return (KDL_CPU, 0)

    def __dlpack__(
        self,
        *,
        stream: Optional[Any] = None,
        max_version: Optional[Tuple[int, int]] = None,
        dl_device: Optional[Tuple[int, int]] = None,
        copy: Optional[bool] = None,
    ) -> Any:
        """Export this tensor as a zero-copy DLPack `PyCapsule` (`dltensor` or `dltensor_versioned`)."""
        global _NEXT_EXPORT_ID
        if self._released or self._lease is None:
            raise BufferError("ShmTensorView has already been released")
        if dl_device is not None and tuple(dl_device) != (KDL_CPU, 0):
            raise BufferError(
                f"cannot export CPU shared-memory tensor directly to device {dl_device}"
            )
        _ = stream  # CPU device requires no stream synchronization

        ndim = len(self.shape)
        shape_arr = (ctypes.c_int64 * ndim)(*self.shape) if ndim > 0 else None
        strides_arr = (ctypes.c_int64 * ndim)(*self.strides) if ndim > 0 else None
        shape_ptr = ctypes.cast(shape_arr, ctypes.POINTER(ctypes.c_int64)) if shape_arr is not None else None
        strides_ptr = (
            ctypes.cast(strides_arr, ctypes.POINTER(ctypes.c_int64)) if strides_arr is not None else None
        )

        copied_buf: Optional[Any] = None
        if copy:
            copied_buf = (ctypes.c_uint8 * max(1, self.nbytes))()
            if self.nbytes > 0:
                ctypes.memmove(ctypes.addressof(copied_buf), self._data_ptr, self.nbytes)
            export_ptr = ctypes.addressof(copied_buf) if self.nbytes > 0 else 0
            lease_ref: Optional[_SlotLease] = None
            flags = DLPACK_FLAG_BITMASK_IS_COPIED
        else:
            export_ptr = self._data_ptr if self.nbytes > 0 else 0
            lease_ref = self._lease.acquire()
            flags = DLPACK_FLAG_BITMASK_READ_ONLY

        dl_tensor = DLTensor(
            data=export_ptr,
            device=DLDevice(KDL_CPU, 0),
            ndim=ndim,
            dtype=DLDataType(self.dtype.code, self.dtype.bits, self.dtype.lanes),
            shape=shape_ptr,
            strides=strides_ptr,
            byte_offset=0,
        )

        use_versioned = max_version is not None and int(max_version[0]) >= 1

        with _EXPORTS_LOCK:
            token_id = _NEXT_EXPORT_ID
            _NEXT_EXPORT_ID += 1
            if use_versioned:
                managed: Union[DLManagedTensor, DLManagedTensorVersioned] = DLManagedTensorVersioned(
                    version=DLPackVersion(DLPACK_MAJOR_VERSION, DLPACK_MINOR_VERSION),
                    manager_ctx=ctypes.c_void_p(token_id),
                    deleter=_dlpack_versioned_deleter_trampoline,
                    flags=flags,
                    dl_tensor=dl_tensor,
                )
            else:
                managed = DLManagedTensor(
                    dl_tensor=dl_tensor,
                    manager_ctx=ctypes.c_void_p(token_id),
                    deleter=_dlpack_deleter_trampoline,
                )
            holder = _ExportHolder(managed, shape_arr, strides_arr, lease_ref, copied_buf)
            _LIVE_DLPACK_EXPORTS[token_id] = holder

        try:
            if use_versioned:
                return _PyCapsule_New(
                    ctypes.addressof(managed),
                    _NAME_DLTENSOR_VERSIONED,
                    _capsule_destructor_versioned,
                )
            return _PyCapsule_New(
                ctypes.addressof(managed),
                _NAME_DLTENSOR,
                _capsule_destructor_legacy,
            )
        except Exception:
            _release_export_token(token_id)
            raise

    def memoryview(self) -> memoryview:
        """Return a zero-copy Python `memoryview` directly over the `mmap` tensor payload.

        Slices `memoryview(reader._mm)` directly so CPython's PEP-3118 buffer export counter
        prevents premature `munmap`, and pins the slot lease until the returned view is released.
        """
        if self._released or self._lease is None:
            raise BufferError("ShmTensorView has already been released")
        if self.nbytes == 0:
            return memoryview(b"")
        mm = self._reader._mm
        if mm is None:
            raise BufferError("ShmRingReader mapping is closed")
        base_mv = memoryview(mm)
        try:
            mv = base_mv[self._abs_off : self._abs_off + self.nbytes]
        finally:
            base_mv.release()

        lease_ref = self._lease.acquire()
        released_flag = [False]
        flag_lock = threading.Lock()

        def _release_mv_lease() -> None:
            should_release = False
            with flag_lock:
                if not released_flag[0]:
                    released_flag[0] = True
                    should_release = True
            if should_release:
                lease_ref.release()

        weakref.finalize(mv, _release_mv_lease)
        self._reader._register_mv_watcher(weakref.ref(mv), _release_mv_lease)
        return mv

    def read_flat(self) -> Tuple[Any, ...]:
        """Decode flat elements directly from the `mmap` slot (stdlib-only helper for verification)."""
        if self.nbytes == 0:
            return ()
        fmt = self.dtype.struct_format
        count = self.nbytes // self.itemsize
        with self.memoryview() as mv:
            return struct.unpack(f"<{count}{fmt}", mv)

    def to_numpy(self) -> Any:
        import numpy as np  # type: ignore[import-not-found]

        return np.from_dlpack(self)

    def to_torch(self) -> Any:
        import torch  # type: ignore[import-not-found]

        return torch.from_dlpack(self)

    def to_jax(self) -> Any:
        import jax.dlpack  # type: ignore[import-not-found]

        return jax.dlpack.from_dlpack(self)

    def release(self) -> None:
        if not self._released:
            self._released = True
            if self._lease is not None:
                self._lease.release()
                self._lease = None
            self._reader._sweep_mv_watchers()

    def __del__(self) -> None:
        try:
            self.release()
        except Exception:
            pass

    def __enter__(self) -> "ShmTensorView":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class ShmTensorBatch:
    """Zero-copy batch of one or more named `ShmTensorView`s popped from a `ShmTensorRing` slot."""

    def __init__(
        self,
        *,
        batch_seq: int,
        epoch: int,
        rank: int,
        world_size: int,
        slot_kind: int,
        crc32c: int,
        views: Sequence[ShmTensorView],
    ) -> None:
        self.batch_seq = batch_seq
        self.epoch = epoch
        self.rank = rank
        self.world_size = world_size
        self.slot_kind = slot_kind
        self.crc32c = crc32c
        self._views: List[ShmTensorView] = list(views)
        self._by_name: Dict[str, ShmTensorView] = {v.name: v for v in self._views}

    @property
    def tensor(self) -> ShmTensorView:
        return self._views[0]

    def keys(self) -> List[str]:
        return [v.name for v in self._views]

    def items(self) -> List[Tuple[str, ShmTensorView]]:
        return [(v.name, v) for v in self._views]

    def __len__(self) -> int:
        return len(self._views)

    def __contains__(self, name: str) -> bool:
        return name in self._by_name

    def __getitem__(self, key: Union[str, int]) -> ShmTensorView:
        if isinstance(key, int):
            return self._views[key]
        return self._by_name[key]

    def release(self) -> None:
        """Release all `ShmTensorView` handles in this batch (exported DLPack tensors stay pinned)."""
        for v in self._views:
            v.release()

    def __enter__(self) -> "ShmTensorBatch":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class TrajectDataLoader:
    """Zero-copy streaming DataLoader iterating batches from a TrajectDB `ShmTensorRing`.

    Supports `framework=None` (yields `ShmTensorBatch` of `ShmTensorView`), `"torch"`,
    `"jax"`, or `"numpy"` (converts every tensor in each batch zero-copy via `from_dlpack`!).
    """

    def __init__(
        self,
        ring_path: str,
        *,
        timeout_s: float = 5.0,
        verify_crc: bool = True,
        framework: Optional[str] = None,
    ) -> None:
        if framework not in (None, "torch", "jax", "numpy"):
            raise ValueError(f"unsupported framework {framework!r}; expected None, 'torch', 'jax', or 'numpy'")
        self._reader = ShmRingReader(ring_path, verify_crc=verify_crc)
        self.timeout_s = float(timeout_s)
        self.framework = framework

    @property
    def reader(self) -> ShmRingReader:
        return self._reader

    def stats(self) -> ShmRingStats:
        return self._reader.stats()

    def close(self) -> None:
        self._reader.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "TrajectDataLoader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        batch = self._reader.pop_batch(timeout_s=self.timeout_s)
        if batch is None:
            raise StopIteration
        if self.framework is None:
            return batch
        try:
            converted: Dict[str, Any] = {}
            for name, view in batch.items():
                if self.framework == "torch":
                    converted[name] = view.to_torch()
                elif self.framework == "jax":
                    converted[name] = view.to_jax()
                elif self.framework == "numpy":
                    converted[name] = view.to_numpy()
            return converted
        finally:
            # Exported framework tensors now hold their own lease refs via DLPack manager_ctx.
            batch.release()


# ── Pure-Stdlib DLPack PyCapsule Consumer Helper (simulates torch/jax/numpy.from_dlpack) ─────────

def consume_dlpack_capsule(capsule: Any) -> Dict[str, Any]:
    """Consume a DLPack `PyCapsule` following the official DLPack consumer ownership protocol.

    Renames the capsule from `"dltensor"` -> `"used_dltensor"` (or `"dltensor_versioned"` ->
    `"used_dltensor_versioned"`), inspects `DLTensor` fields without copying any data bytes, and
    returns a dict with metadata, raw pointer, and a `release()` callback that invokes `deleter`.
    """
    raw_name = _PyCapsule_GetName_Obj(capsule)
    released = False
    release_lock = threading.Lock()
    if raw_name == b"dltensor":
        ptr = _PyCapsule_GetPointer_Obj(capsule, _NAME_DLTENSOR)
        if not ptr:
            raise ValueError("DLPack capsule carries a null pointer")
        if _PyCapsule_SetName_Obj(capsule, _NAME_USED_DLTENSOR) != 0:
            raise RuntimeError("PyCapsule_SetName failed")
        managed_ptr = ctypes.cast(ptr, ctypes.POINTER(DLManagedTensor))
        managed = managed_ptr.contents
        t = managed.dl_tensor
        version = None
        flags = 0

        def _release() -> None:
            nonlocal released
            with release_lock:
                if released:
                    return
                released = True
            if managed.deleter:
                managed.deleter(managed_ptr)

    elif raw_name == b"dltensor_versioned":
        ptr = _PyCapsule_GetPointer_Obj(capsule, _NAME_DLTENSOR_VERSIONED)
        if not ptr:
            raise ValueError("DLPack versioned capsule carries a null pointer")
        if _PyCapsule_SetName_Obj(capsule, _NAME_USED_DLTENSOR_VERSIONED) != 0:
            raise RuntimeError("PyCapsule_SetName failed")
        managed_v_ptr = ctypes.cast(ptr, ctypes.POINTER(DLManagedTensorVersioned))
        managed_v = managed_v_ptr.contents
        t = managed_v.dl_tensor
        version = (int(managed_v.version.major), int(managed_v.version.minor))
        flags = int(managed_v.flags)

        def _release() -> None:
            nonlocal released
            with release_lock:
                if released:
                    return
                released = True
            if managed_v.deleter:
                managed_v.deleter(managed_v_ptr)

    else:
        raise ValueError(f"capsule is not an active DLPack capsule (name={raw_name!r})")

    ndim = int(t.ndim)
    shape = tuple(int(t.shape[i]) for i in range(ndim)) if ndim > 0 and t.shape else ()
    strides = tuple(int(t.strides[i]) for i in range(ndim)) if ndim > 0 and t.strides else ()
    dtype = DLDataType(t.dtype.code, t.dtype.bits, t.dtype.lanes)
    numel = 1
    for d in shape:
        numel *= d
    nbytes = numel * dtype.itemsize
    effective_ptr = (int(t.data) + int(t.byte_offset)) if t.data else 0

    return {
        "data_ptr": effective_ptr,
        "device": (int(t.device.device_type), int(t.device.device_id)),
        "ndim": ndim,
        "dtype": dtype,
        "shape": shape,
        "strides": strides,
        "byte_offset": int(t.byte_offset),
        "nbytes": nbytes,
        "version": version,
        "flags": flags,
        "release": _release,
    }


# ── Optional Direct `libtrajectdb` C-ABI Consumer Binding ────────────────────────────────────────

class NativeDlpackRingConsumer:
    """Direct C-ABI binding to `libtrajectdb.{dylib,so}` (`tdb_dlpack_*` exported symbols)."""

    def __init__(self, lib_path: str, ring_path: str) -> None:
        self._handle: Optional[int] = None
        self._lib: Any = None
        lib = ctypes.CDLL(lib_path)
        lib.tdb_dlpack_abi_version.argtypes = []
        lib.tdb_dlpack_abi_version.restype = ctypes.c_uint32

        lib.tdb_dlpack_open_ring.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.tdb_dlpack_open_ring.restype = ctypes.c_void_p

        lib.tdb_dlpack_pop_tensor.argtypes = [ctypes.c_void_p]
        lib.tdb_dlpack_pop_tensor.restype = ctypes.POINTER(DLManagedTensor)

        lib.tdb_dlpack_close_ring.argtypes = [ctypes.c_void_p]
        lib.tdb_dlpack_close_ring.restype = None

        self._lib = lib
        self.abi_version = int(lib.tdb_dlpack_abi_version())
        raw_path = ring_path.encode("utf-8")
        handle = lib.tdb_dlpack_open_ring(raw_path, len(raw_path))
        if not handle:
            raise RuntimeError(f"tdb_dlpack_open_ring failed for {ring_path!r}")
        self._handle = int(handle)

    def pop_dlpack_capsule(self) -> Optional[Any]:
        """Pop the next zero-copy `DLManagedTensor*` from Rust and wrap it in a `PyCapsule('dltensor')`."""
        if not self._handle:
            return None
        ptr = self._lib.tdb_dlpack_pop_tensor(self._handle)
        if not ptr:
            return None
        raw_addr = ctypes.cast(ptr, ctypes.c_void_p).value
        try:
            return _PyCapsule_New(raw_addr, _NAME_DLTENSOR, _NATIVE_CAPSULE_DESTRUCTOR)
        except Exception:
            if ptr.contents.deleter:
                ptr.contents.deleter(ptr)
            raise

    def close(self) -> None:
        if self._handle and self._lib is not None:
            handle = self._handle
            self._handle = None
            self._lib.tdb_dlpack_close_ring(handle)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "NativeDlpackRingConsumer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


@_PYCAPSULE_DESTRUCTOR
def _NATIVE_CAPSULE_DESTRUCTOR(cap_ptr: int) -> None:
    if not cap_ptr:
        return
    if _PyCapsule_IsValid_Raw(cap_ptr, _NAME_DLTENSOR):
        raw_ptr = _PyCapsule_GetPointer_Raw(cap_ptr, _NAME_DLTENSOR)
        if raw_ptr:
            mp = ctypes.cast(raw_ptr, ctypes.POINTER(DLManagedTensor))
            if mp.contents.deleter:
                mp.contents.deleter(mp)


# ══════════════════════════════════════════════════════════════════════════════════════════════════
# v1.10.0 Streaming `TDBDL1` Wire Framing, `TDBCUR01` Cursors, and Zero-Dep Training Connectors
# (PyTorch `IterableDataset`, JAX `Grain` RandomAccessDataSource, Ray Data `Datasource`)
# ══════════════════════════════════════════════════════════════════════════════════════════════════

TDBDL1_MAGIC = b"TDBDL1"
TDBDL1_HEADER_SIZE = 64
TDBDL1_FLAG_CRC32C = 1 << 0
TDBDL1_FLAG_HAS_CURSOR = 1 << 1
TDBDL1_FLAG_FINAL_FRAME = 1 << 2
STREAM_CURSOR_PREFIX = "TDBCUR01"
MAX_STREAM_CURSOR_BYTES = 16384

_TDBDL1_HEADER_STRUCT = struct.Struct("<6sHIIIIQQIIQQ")
assert _TDBDL1_HEADER_STRUCT.size == TDBDL1_HEADER_SIZE


def _align_up(val: int, align: int = TENSOR_ALIGNMENT) -> int:
    rem = val % align
    return val if rem == 0 else val + (align - rem)


def _compute_c_strides(shape: Tuple[int, ...]) -> Tuple[int, ...]:
    if len(shape) > MAX_TENSOR_NDIM:
        raise ValueError(f"tensor ndim {len(shape)} exceeds MAX_TENSOR_NDIM ({MAX_TENSOR_NDIM})")
    strides = [0] * len(shape)
    running = 1
    for i in range(len(shape) - 1, -1, -1):
        dim = int(shape[i])
        if dim < 0:
            raise ValueError(f"negative tensor dimension {dim} at axis {i}")
        strides[i] = running
        if dim > 0:
            running *= dim
    return tuple(strides)


def _truncate_utf8_name_32(name: str) -> bytes:
    """Truncate a UTF-8 tensor name to <= 32 bytes on a valid UTF-8 codepoint boundary."""
    clean = name.split("\x00", 1)[0]
    encoded = clean.encode("utf-8")
    if len(encoded) <= 32:
        return encoded.ljust(32, b"\x00")
    end = 32
    while end > 0:
        try:
            encoded[:end].decode("utf-8")
            break
        except UnicodeDecodeError:
            end -= 1
    return encoded[:end].ljust(32, b"\x00")


def _parse_cursor_uint(obj: Dict[str, Any], field: str, max_val: int) -> int:
    if field not in obj:
        raise ValueError(f"TDBCUR01 missing required field {field!r}")
    raw = obj[field]
    if isinstance(raw, bool):
        raise ValueError(f"TDBCUR01 field {field!r} must be an unsigned integer, not bool")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        if not _UINT_DEC_RE.match(raw):
            raise ValueError(f"TDBCUR01 field {field!r} has invalid integer string {raw!r}")
        val = int(raw, 10)
    else:
        raise ValueError(f"TDBCUR01 field {field!r} has invalid type {type(raw).__name__}")
    if val < 0 or val > max_val:
        raise ValueError(f"TDBCUR01 field {field!r}={val} out of range 0..={max_val}")
    return val


def verify_cursor_token(
    token: str,
    signing_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Verify a TrajectDB `TDBCUR01` cursor token (format + Base64 + CRC32C + optional HMAC-SHA256 + JSON)."""
    if not isinstance(token, str) or not token:
        raise ValueError("cursor token must be a non-empty string")
    if len(token.encode("utf-8")) > MAX_STREAM_CURSOR_BYTES:
        raise ValueError(f"cursor token exceeds {MAX_STREAM_CURSOR_BYTES} byte limit")
    parts = token.split(".")
    if len(parts) not in (3, 4):
        raise ValueError("malformed TDBCUR01 cursor token segment count")
    if parts[0] != STREAM_CURSOR_PREFIX:
        raise ValueError(f"invalid cursor token prefix: {parts[0]!r}")
    if not _HEX8_RE.match(parts[2]):
        raise ValueError("invalid TDBCUR01 CRC32C hex")
    expected_crc = int(parts[2], 16)
    try:
        raw_json = base64.b64decode(parts[1].encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("invalid TDBCUR01 base64 payload") from exc
    if len(raw_json) > 12288:
        raise ValueError("TDBCUR01 decoded JSON exceeds 12288 byte limit")
    actual_crc = crc32c_append(crc32c(b"TDBCUR01."), raw_json)
    if actual_crc != expected_crc:
        raise ValueError(
            f"TDBCUR01 CRC32C mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
        )
    if len(parts) == 4 and not _HEX64_RE.match(parts[3]):
        raise ValueError("invalid TDBCUR01 HMAC hex")
    if signing_key is not None:
        if not isinstance(signing_key, (bytes, bytearray, memoryview)):
            raise ValueError("signing_key must be bytes-like")
        key_bytes = bytes(signing_key)
        if not key_bytes:
            raise ValueError("signing_key must not be empty")
        if len(parts) != 4:
            raise ValueError("unsigned TDBCUR01 cursor rejected when signing_key is provided")
        expected_mac = hmac.new(key_bytes, b"TDBCUR01." + raw_json, hashlib.sha256).digest()
        got_mac = bytes.fromhex(parts[3])
        if not hmac.compare_digest(got_mac, expected_mac):
            raise ValueError("TDBCUR01 cursor HMAC-SHA256 signature verification failed")

    try:
        obj = json.loads(raw_json.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"invalid TDBCUR01 JSON payload: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("TDBCUR01 payload must be a JSON object")
    raw_v = obj.get("v")
    if isinstance(raw_v, bool) or not isinstance(raw_v, int) or raw_v != 1:
        raise ValueError("unsupported TDBCUR01 payload version")

    world_size = _parse_cursor_uint(obj, "world_size", _U32_MAX)
    rank = _parse_cursor_uint(obj, "rank", _U32_MAX)
    if world_size < 1 or rank >= world_size:
        raise ValueError(f"invalid cursor rank={rank} for world_size={world_size}")

    tenant_id = obj.get("tenant_id")
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("cursor tenant_id must be a non-empty string")

    return {
        "v": 1,
        "epoch": _parse_cursor_uint(obj, "epoch", _U64_MAX),
        "rank": rank,
        "world_size": world_size,
        "seq_cursor": _parse_cursor_uint(obj, "seq_cursor", _U64_MAX),
        "groups_consumed": _parse_cursor_uint(obj, "groups_consumed", _U64_MAX),
        "seed": _parse_cursor_uint(obj, "seed", _U64_MAX),
        "tenant_id": tenant_id,
        "min_policy_version": _parse_cursor_uint(obj, "min_policy_version", _U64_MAX),
        "partition_fingerprint": _parse_cursor_uint(obj, "partition_fingerprint", _U64_MAX),
        "signed": len(parts) == 4,
    }


class TdbdlTensorView:
    """Zero-copy 64-byte aligned DLPack v1.0 tensor view backed by a decoded `TDBDL1` frame buffer."""

    __slots__ = (
        "name",
        "_raw_buf",
        "_buf_offset",
        "_data_ptr",
        "dtype",
        "shape",
        "strides",
        "nbytes",
        "_released",
    )

    def __init__(
        self,
        *,
        name: str,
        raw_buf: Any,
        buf_offset: int,
        data_ptr: int,
        dtype: DLDataType,
        shape: Tuple[int, ...],
        strides: Tuple[int, ...],
        nbytes: int,
    ) -> None:
        self.name = name
        self._raw_buf: Optional[Any] = raw_buf
        self._buf_offset = int(buf_offset)
        self._data_ptr = int(data_ptr)
        self.dtype = dtype
        self.shape = shape
        self.strides = strides
        self.nbytes = int(nbytes)
        self._released = False

    @property
    def data_ptr(self) -> int:
        return self._data_ptr

    @property
    def itemsize(self) -> int:
        return self.dtype.itemsize

    @property
    def device(self) -> Tuple[int, int]:
        return (KDL_CPU, 0)

    def __dlpack_device__(self) -> Tuple[int, int]:
        return (KDL_CPU, 0)

    def __dlpack__(
        self,
        *,
        stream: Optional[Any] = None,
        max_version: Optional[Tuple[int, int]] = None,
        dl_device: Optional[Tuple[int, int]] = None,
        copy: Optional[bool] = None,
    ) -> Any:
        global _NEXT_EXPORT_ID
        if self._released or self._raw_buf is None:
            raise BufferError("TdbdlTensorView has already been released")
        if dl_device is not None and tuple(dl_device) != (KDL_CPU, 0):
            raise BufferError(
                f"cannot export CPU TDBDL1 tensor directly to device {dl_device}"
            )
        _ = stream

        ndim = len(self.shape)
        shape_arr = (ctypes.c_int64 * ndim)(*self.shape) if ndim > 0 else None
        strides_arr = (ctypes.c_int64 * ndim)(*self.strides) if ndim > 0 else None
        shape_ptr = (
            ctypes.cast(shape_arr, ctypes.POINTER(ctypes.c_int64)) if shape_arr is not None else None
        )
        strides_ptr = (
            ctypes.cast(strides_arr, ctypes.POINTER(ctypes.c_int64))
            if strides_arr is not None
            else None
        )

        if copy:
            pinned_buf: Any = (ctypes.c_uint8 * max(1, self.nbytes))()
            if self.nbytes > 0:
                ctypes.memmove(ctypes.addressof(pinned_buf), self._data_ptr, self.nbytes)
            export_ptr = ctypes.addressof(pinned_buf) if self.nbytes > 0 else 0
            flags = DLPACK_FLAG_BITMASK_IS_COPIED
        else:
            pinned_buf = self._raw_buf
            export_ptr = self._data_ptr if self.nbytes > 0 else 0
            flags = DLPACK_FLAG_BITMASK_READ_ONLY

        dl_tensor = DLTensor(
            data=export_ptr,
            device=DLDevice(KDL_CPU, 0),
            ndim=ndim,
            dtype=DLDataType(self.dtype.code, self.dtype.bits, self.dtype.lanes),
            shape=shape_ptr,
            strides=strides_ptr,
            byte_offset=0,
        )
        use_versioned = max_version is not None and int(max_version[0]) >= 1

        with _EXPORTS_LOCK:
            token_id = _NEXT_EXPORT_ID
            _NEXT_EXPORT_ID += 1
            if use_versioned:
                managed: Union[DLManagedTensor, DLManagedTensorVersioned] = DLManagedTensorVersioned(
                    version=DLPackVersion(DLPACK_MAJOR_VERSION, DLPACK_MINOR_VERSION),
                    manager_ctx=ctypes.c_void_p(token_id),
                    deleter=_dlpack_versioned_deleter_trampoline,
                    flags=flags,
                    dl_tensor=dl_tensor,
                )
            else:
                managed = DLManagedTensor(
                    dl_tensor=dl_tensor,
                    manager_ctx=ctypes.c_void_p(token_id),
                    deleter=_dlpack_deleter_trampoline,
                )
            holder = _ExportHolder(managed, shape_arr, strides_arr, None, pinned_buf)
            _LIVE_DLPACK_EXPORTS[token_id] = holder

        try:
            if use_versioned:
                return _PyCapsule_New(
                    ctypes.addressof(managed),
                    _NAME_DLTENSOR_VERSIONED,
                    _capsule_destructor_versioned,
                )
            return _PyCapsule_New(
                ctypes.addressof(managed),
                _NAME_DLTENSOR,
                _capsule_destructor_legacy,
            )
        except Exception:
            _release_export_token(token_id)
            raise

    def memoryview(self) -> memoryview:
        if self._released or self._raw_buf is None:
            raise BufferError("TdbdlTensorView has already been released")
        if self.nbytes == 0:
            return memoryview(b"")
        base_mv = memoryview(self._raw_buf).cast("B")
        try:
            return base_mv[self._buf_offset : self._buf_offset + self.nbytes]
        finally:
            base_mv.release()

    def read_flat(self) -> Tuple[Any, ...]:
        if self.nbytes == 0:
            return ()
        fmt = self.dtype.struct_format
        count = self.nbytes // self.itemsize
        with self.memoryview() as mv:
            return struct.unpack(f"<{count}{fmt}", mv)

    def to_numpy(self) -> Any:
        import numpy as np  # type: ignore[import-not-found]

        return np.from_dlpack(self)

    def to_torch(self) -> Any:
        import torch  # type: ignore[import-not-found]

        return torch.from_dlpack(self)

    def to_jax(self) -> Any:
        import jax.dlpack  # type: ignore[import-not-found]

        return jax.dlpack.from_dlpack(self)

    def release(self) -> None:
        if not self._released:
            self._released = True
            self._raw_buf = None

    def __enter__(self) -> "TdbdlTensorView":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class TdbdlFrameBatch:
    """Decoded `TDBDL1` streaming batch of 64-byte aligned zero-copy `TdbdlTensorView`s."""

    def __init__(
        self,
        *,
        batch_seq: int,
        epoch: int,
        rank: int,
        world_size: int,
        flags: int,
        crc32c_val: int,
        cursor_token: Optional[str],
        views: Sequence[TdbdlTensorView],
    ) -> None:
        self.batch_seq = int(batch_seq)
        self.epoch = int(epoch)
        self.rank = int(rank)
        self.world_size = int(world_size)
        self.flags = int(flags)
        self.crc32c = int(crc32c_val)
        self.cursor_token = cursor_token
        self.is_final = bool(flags & TDBDL1_FLAG_FINAL_FRAME)
        self._views: List[TdbdlTensorView] = list(views)
        self._by_name: Dict[str, TdbdlTensorView] = {v.name: v for v in self._views}

    @property
    def tensor(self) -> TdbdlTensorView:
        return self._views[0]

    def keys(self) -> List[str]:
        return [v.name for v in self._views]

    def items(self) -> List[Tuple[str, TdbdlTensorView]]:
        return [(v.name, v) for v in self._views]

    def __len__(self) -> int:
        return len(self._views)

    def __contains__(self, name: str) -> bool:
        return name in self._by_name

    def __getitem__(self, key: Union[str, int]) -> TdbdlTensorView:
        if isinstance(key, int):
            return self._views[key]
        return self._by_name[key]

    def release(self) -> None:
        for v in self._views:
            v.release()

    def __enter__(self) -> "TdbdlFrameBatch":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def _convert_batch_framework(
    batch: Union[ShmTensorBatch, TdbdlFrameBatch],
    framework: Optional[str],
    *,
    release_batch: bool = True,
) -> Any:
    if framework is None:
        return batch
    try:
        converted: Dict[str, Any] = {}
        for name, view in batch.items():
            if framework == "torch":
                converted[name] = view.to_torch()
            elif framework == "jax":
                converted[name] = view.to_jax()
            elif framework == "numpy":
                converted[name] = view.to_numpy()
            else:
                raise ValueError(
                    f"unsupported framework {framework!r}; expected None, 'torch', 'jax', or 'numpy'"
                )
        return converted
    finally:
        if release_batch:
            batch.release()


def encode_dlpack_stream_frame(
    tensors: Sequence[Tuple[str, DLDataType, Tuple[int, ...], Union[bytes, bytearray, memoryview]]],
    *,
    epoch: int = 0,
    rank: int = 0,
    world_size: int = 1,
    batch_seq: int = 0,
    flags: int = TDBDL1_FLAG_CRC32C,
    cursor_token: Optional[str] = None,
) -> bytes:
    """Encode named tensors into a 64-byte aligned, CRC32C-authenticated `TDBDL1` wire frame."""
    if world_size < 1 or world_size > _U32_MAX or rank < 0 or rank >= world_size:
        raise ValueError(f"TDBDL1 invalid rank {rank} for world_size {world_size}")
    if epoch < 0 or epoch > _U32_MAX:
        raise ValueError(f"TDBDL1 epoch {epoch} out of u32 range")
    if batch_seq < 0 or batch_seq > _U64_MAX:
        raise ValueError(f"TDBDL1 batch_seq {batch_seq} out of u64 range")
    if flags < 0 or flags > 0xFFFF:
        raise ValueError(f"TDBDL1 flags {flags} out of u16 range")
    if not tensors or len(tensors) > MAX_BUNDLE_TENSORS:
        raise ValueError(f"TDBDL1 num_tensors {len(tensors)} must be in 1..={MAX_BUNDLE_TENSORS}")

    cursor_bytes = cursor_token.encode("utf-8") if cursor_token else b""
    if len(cursor_bytes) > MAX_STREAM_CURSOR_BYTES:
        raise ValueError("TDBDL1 cursor token exceeds limit")

    desc_table_bytes = len(tensors) * SHM_BUNDLE_DESC_SIZE
    cursor_pos = TDBDL1_HEADER_SIZE + desc_table_bytes + len(cursor_bytes)

    descs: List[bytes] = []
    payload_spans: List[Tuple[int, bytes]] = []
    for name, dtype, shape, raw_data in tensors:
        data_bytes = bytes(raw_data)
        shape_t = tuple(int(d) for d in shape)
        strides = _compute_c_strides(shape_t)
        cursor_pos = _align_up(cursor_pos, TENSOR_ALIGNMENT)
        _validate_tensor_layout(dtype, shape_t, strides, len(data_bytes), cursor_pos)
        numel = 1
        for d in shape_t:
            numel *= d
        logical_bytes = numel * dtype.itemsize
        if len(data_bytes) != logical_bytes:
            raise ValueError(
                f"TDBDL1 tensor {name!r} byte length {len(data_bytes)} != logical size {logical_bytes}"
            )
        data_offset = cursor_pos
        byte_len = len(data_bytes)
        cursor_pos += byte_len

        name_raw = _truncate_utf8_name_32(name)
        shape_padded = list(shape_t) + [0] * (MAX_TENSOR_NDIM - len(shape_t))
        strides_padded = list(strides) + [0] * (MAX_TENSOR_NDIM - len(strides))
        descs.append(
            _BUNDLE_DESC_STRUCT.pack(
                name_raw,
                int(dtype.code),
                int(dtype.bits),
                int(dtype.lanes),
                len(shape_t),
                data_offset,
                byte_len,
                0,
                *shape_padded,
                *strides_padded,
            )
        )
        payload_spans.append((data_offset, data_bytes))

    total_len = cursor_pos
    payload_bytes = total_len - TDBDL1_HEADER_SIZE
    if payload_bytes > MAX_TENSOR_BYTES:
        raise ValueError(f"TDBDL1 payload {payload_bytes} exceeds 4 GiB cap")

    eff_flags = int(flags) | TDBDL1_FLAG_CRC32C
    if cursor_bytes:
        eff_flags |= TDBDL1_FLAG_HAS_CURSOR
    else:
        eff_flags &= ~TDBDL1_FLAG_HAS_CURSOR

    out = bytearray(total_len)
    _TDBDL1_HEADER_STRUCT.pack_into(
        out,
        0,
        TDBDL1_MAGIC,
        eff_flags,
        int(epoch),
        int(rank),
        int(world_size),
        len(tensors),
        int(batch_seq),
        payload_bytes,
        0,
        len(cursor_bytes),
        0,
        0,
    )
    for i, d_bytes in enumerate(descs):
        off = TDBDL1_HEADER_SIZE + i * SHM_BUNDLE_DESC_SIZE
        out[off : off + SHM_BUNDLE_DESC_SIZE] = d_bytes
    if cursor_bytes:
        c_off = TDBDL1_HEADER_SIZE + desc_table_bytes
        out[c_off : c_off + len(cursor_bytes)] = cursor_bytes
    for data_offset, data_bytes in payload_spans:
        if data_bytes:
            out[data_offset : data_offset + len(data_bytes)] = data_bytes

    checksum = crc32c(out)
    struct.pack_into("<I", out, 40, checksum)
    return bytes(out)


def decode_dlpack_stream_frame(
    data: Union[bytes, bytearray, memoryview],
    *,
    verify_crc: bool = True,
) -> Tuple[TdbdlFrameBatch, int]:
    """Decode one `TDBDL1` frame from `data`, returning `(TdbdlFrameBatch, bytes_consumed)`.

    Validates magic, CRC32C, descriptor bounds, 64-byte alignment, and non-overlapping layouts,
    placing the frame into a single 64-byte aligned backing buffer for zero-copy DLPack export.
    """
    mv = memoryview(data).cast("B")
    try:
        if len(mv) < TDBDL1_HEADER_SIZE:
            raise ValueError(f"truncated TDBDL1 header: {len(mv)} < {TDBDL1_HEADER_SIZE}")
        (
            magic,
            flags,
            epoch,
            rank,
            world_size,
            num_tensors,
            batch_seq,
            payload_bytes,
            expected_crc,
            cursor_len,
            _reserved0,
            _reserved1,
        ) = _TDBDL1_HEADER_STRUCT.unpack_from(mv, 0)

        if magic != TDBDL1_MAGIC:
            raise ValueError(f"corrupt TDBDL1 magic: {magic!r}")
        if world_size < 1 or rank >= world_size:
            raise ValueError(f"TDBDL1 invalid rank {rank} for world_size {world_size}")
        if payload_bytes > MAX_TENSOR_BYTES:
            raise ValueError(f"TDBDL1 payload_bytes {payload_bytes} exceeds 4 GiB limit")
        total_len = TDBDL1_HEADER_SIZE + int(payload_bytes)
        if len(mv) < total_len:
            raise ValueError(f"truncated TDBDL1 frame: need {total_len} bytes, got {len(mv)}")

        if verify_crc:
            if (flags & TDBDL1_FLAG_CRC32C) == 0:
                raise ValueError("TDBDL1 frame missing mandatory TDBDL1_FLAG_CRC32C flag")
            hdr_zeroed = bytearray(mv[:TDBDL1_HEADER_SIZE])
            hdr_zeroed[40:44] = b"\x00\x00\x00\x00"
            actual_crc = crc32c_append(crc32c(hdr_zeroed), mv[TDBDL1_HEADER_SIZE:total_len])
            if actual_crc != expected_crc:
                raise ValueError(
                    f"TDBDL1 CRC32C mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
                )

        if num_tensors == 0 or num_tensors > MAX_BUNDLE_TENSORS:
            raise ValueError(f"TDBDL1 invalid num_tensors {num_tensors}")
        if cursor_len > MAX_STREAM_CURSOR_BYTES:
            raise ValueError(f"TDBDL1 cursor_len {cursor_len} exceeds limit")
        has_cursor_flag = bool(flags & TDBDL1_FLAG_HAS_CURSOR)
        if has_cursor_flag != (cursor_len > 0):
            raise ValueError("TDBDL1 cursor flag mismatch")

        desc_bytes = num_tensors * SHM_BUNDLE_DESC_SIZE
        meta_end = TDBDL1_HEADER_SIZE + desc_bytes + cursor_len
        if meta_end > total_len:
            raise ValueError("TDBDL1 metadata exceeds frame length")

        cursor_token: Optional[str] = None
        if cursor_len > 0:
            c_start = TDBDL1_HEADER_SIZE + desc_bytes
            cursor_token = bytes(mv[c_start : c_start + cursor_len]).decode("utf-8")

        parsed_specs: List[Tuple[str, int, DLDataType, Tuple[int, ...], Tuple[int, ...], int]] = []
        min_next_off = meta_end
        for i in range(num_tensors):
            df = _BUNDLE_DESC_STRUCT.unpack_from(mv, TDBDL1_HEADER_SIZE + i * SHM_BUNDLE_DESC_SIZE)
            raw_name = df[0]
            t_name = raw_name.split(b"\x00", 1)[0].decode("utf-8")
            t_dtype = DLDataType(df[1], df[2], df[3])
            t_ndim = int(df[4])
            t_off = int(df[5])
            t_len = int(df[6])
            if (
                t_ndim > MAX_TENSOR_NDIM
                or t_off < min_next_off
                or (t_off % TENSOR_ALIGNMENT) != 0
                or t_len > MAX_TENSOR_BYTES
                or t_off + t_len > total_len
            ):
                raise ValueError(f"TDBDL1 tensor {i} bounds/alignment/overlap violation")
            t_shape = tuple(int(df[8 + j]) for j in range(t_ndim))
            t_strides = tuple(int(df[16 + j]) for j in range(t_ndim))
            _validate_tensor_layout(t_dtype, t_shape, t_strides, t_len, t_off)
            expected_strides = _compute_c_strides(t_shape)
            if t_strides != expected_strides:
                raise ValueError(
                    f"TDBDL1 tensor {i} non-contiguous strides {t_strides} (expected {expected_strides})"
                )
            numel = 1
            for d in t_shape:
                numel *= d
            logical_bytes = numel * t_dtype.itemsize
            if t_len != logical_bytes:
                raise ValueError(
                    f"TDBDL1 tensor {i} byte_len {t_len} != logical size {logical_bytes}"
                )
            parsed_specs.append((t_name, t_off, t_dtype, t_shape, t_strides, t_len))
            min_next_off = t_off + t_len

        # Single 64-byte aligned buffer backing all tensors in this frame for zero-copy DLPack export.
        raw_buf = (ctypes.c_uint8 * (total_len + TENSOR_ALIGNMENT))()
        raw_addr = ctypes.addressof(raw_buf)
        pad = (TENSOR_ALIGNMENT - (raw_addr % TENSOR_ALIGNMENT)) % TENSOR_ALIGNMENT
        aligned_base = raw_addr + pad
        dst_mv = memoryview(raw_buf).cast("B")
        try:
            dst_mv[pad : pad + total_len] = mv[:total_len]
        finally:
            dst_mv.release()

        views = [
            TdbdlTensorView(
                name=t_name,
                raw_buf=raw_buf,
                buf_offset=pad + t_off,
                data_ptr=aligned_base + t_off,
                dtype=t_dtype,
                shape=t_shape,
                strides=t_strides,
                nbytes=t_len,
            )
            for (t_name, t_off, t_dtype, t_shape, t_strides, t_len) in parsed_specs
        ]
        batch = TdbdlFrameBatch(
            batch_seq=batch_seq,
            epoch=epoch,
            rank=rank,
            world_size=world_size,
            flags=flags,
            crc32c_val=expected_crc,
            cursor_token=cursor_token,
            views=views,
        )
        return (batch, total_len)
    finally:
        mv.release()


def _read_exact(stream: Any, n: int) -> bytes:
    if n < 0:
        raise ValueError(f"_read_exact n must be >= 0, got {n}")
    chunks: List[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(min(remaining, _READ_EXACT_CHUNK_BYTES))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def iter_dlpack_stream_frames(
    source: Union[bytes, bytearray, memoryview, Any],
    *,
    verify_crc: bool = True,
) -> Iterator[TdbdlFrameBatch]:
    """Stream-decode a sequence of `TDBDL1` frames from bytes or any `.read(n)` binary stream."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        mv = memoryview(source).cast("B")
        try:
            off = 0
            total = len(mv)
            while off < total:
                batch, consumed = decode_dlpack_stream_frame(mv[off:], verify_crc=verify_crc)
                off += consumed
                yield batch
        finally:
            mv.release()
        return

    while True:
        hdr_bytes = _read_exact(source, TDBDL1_HEADER_SIZE)
        if not hdr_bytes:
            break
        if len(hdr_bytes) < TDBDL1_HEADER_SIZE:
            raise ValueError(
                f"truncated TDBDL1 header at EOF: got {len(hdr_bytes)} < {TDBDL1_HEADER_SIZE}"
            )
        magic, _flags, _e, _r, _w, _nt, _bs, payload_bytes, _crc, _cl, _r0, _r1 = (
            _TDBDL1_HEADER_STRUCT.unpack_from(hdr_bytes, 0)
        )
        if magic != TDBDL1_MAGIC:
            raise ValueError(f"corrupt TDBDL1 stream magic: {magic!r}")
        if payload_bytes > MAX_TENSOR_BYTES:
            raise ValueError(f"TDBDL1 payload_bytes {payload_bytes} exceeds 4 GiB cap")
        body = _read_exact(source, int(payload_bytes))
        if len(body) < int(payload_bytes):
            raise ValueError(
                f"truncated TDBDL1 frame body: expected {payload_bytes}, got {len(body)}"
            )
        batch, _ = decode_dlpack_stream_frame(hdr_bytes + body, verify_crc=verify_crc)
        yield batch


def _index_tdbdl1_frames(data: Union[bytes, bytearray, memoryview]) -> List[Tuple[int, int]]:
    """Scan a `TDBDL1` byte buffer in `O(num_frames)` returning `[(offset, frame_len), ...]`."""
    mv = memoryview(data).cast("B")
    try:
        offsets: List[Tuple[int, int]] = []
        off = 0
        total = len(mv)
        while off < total:
            if total - off < TDBDL1_HEADER_SIZE:
                raise ValueError(f"truncated TDBDL1 header at offset {off}")
            magic, _f, _e, _r, _w, _nt, _bs, payload_bytes, _crc, _cl, _r0, _r1 = (
                _TDBDL1_HEADER_STRUCT.unpack_from(mv, off)
            )
            if magic != TDBDL1_MAGIC:
                raise ValueError(f"corrupt TDBDL1 magic at offset {off}: {magic!r}")
            if payload_bytes > MAX_TENSOR_BYTES:
                raise ValueError(f"TDBDL1 payload_bytes {payload_bytes} exceeds 4 GiB cap")
            frame_len = TDBDL1_HEADER_SIZE + int(payload_bytes)
            if off + frame_len > total:
                raise ValueError(f"truncated TDBDL1 frame at offset {off}")
            offsets.append((off, frame_len))
            off += frame_len
        return offsets
    finally:
        mv.release()


def _snapshot_shm_batch_to_tdbdl1(batch: ShmTensorBatch) -> bytes:
    tensors: List[Tuple[str, DLDataType, Tuple[int, ...], bytes]] = []
    for name, view in batch.items():
        with view.memoryview() as mv:
            tensors.append((name, view.dtype, view.shape, bytes(mv)))
    return encode_dlpack_stream_frame(
        tensors,
        epoch=batch.epoch,
        rank=batch.rank,
        world_size=batch.world_size,
        batch_seq=batch.batch_seq,
        flags=TDBDL1_FLAG_CRC32C,
        cursor_token=None,
    )


# ── Optional PyTorch IterableDataset Base Class (Zero Required Dependencies!) ────────────────────

try:
    from torch.utils.data import IterableDataset as _TorchIterableDataset  # type: ignore[import-not-found]
    from torch.utils.data import get_worker_info as _torch_get_worker_info  # type: ignore[import-not-found]

    _HAS_TORCH = True
except ImportError:
    class _TorchIterableDataset:  # type: ignore[no-redef]
        """Pure-Python fallback base class when PyTorch is not installed."""

        pass

    def _torch_get_worker_info() -> Any:
        return None

    _HAS_TORCH = False


class TrajectDbRlvrIterableDataset(_TorchIterableDataset):
    """Production PyTorch `IterableDataset` (with zero-dep pure-Python fallback) for TrajectDB RLVR.

    Works directly with `torch.utils.data.DataLoader(dataset, batch_size=None, num_workers=N)` and
    pure Python iteration alike. Reads from:
    - Local zero-copy POSIX `mmap` `TDBSHM01` shared-memory ring (`ring_path`), OR
    - Remote HTTP/HTTPS streaming `TDBDL1` / NDJSON / JSON endpoint (`endpoint`), OR
    - Local `TDBDL1` binary stream file (`endpoint="/path/to/stream.tdbdl1"`) or `stream_bytes`.

    Supports fault-tolerant `state_dict()` / `load_state_dict()` resumable checkpointing (with
    `TDBCUR01` cursor tokens) and live PER priority updates via `update_priorities(ids, priorities)`.
    """

    def __init__(
        self,
        *,
        ring_path: Optional[Union[str, Sequence[str], Dict[int, str]]] = None,
        endpoint: Optional[str] = None,
        stream_bytes: Optional[Union[bytes, bytearray, memoryview]] = None,
        rank: int = 0,
        world_size: int = 1,
        epoch: int = 0,
        tenant_id: Optional[str] = None,
        cursor: Optional[str] = None,
        framework: Optional[str] = None,
        timeout_s: float = 5.0,
        verify_crc: bool = True,
        priority_endpoint: Optional[str] = None,
        priority_callback: Optional[Callable[[Sequence[int], Sequence[float]], Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        cursor_signing_key: Optional[bytes] = None,
        _worker_info_override: Optional[Tuple[int, int]] = None,
    ) -> None:
        super().__init__()
        if framework not in (None, "torch", "jax", "numpy"):
            raise ValueError(
                f"unsupported framework {framework!r}; expected None, 'torch', 'jax', or 'numpy'"
            )
        if world_size < 1 or rank < 0 or rank >= world_size:
            raise ValueError(f"invalid rank={rank} for world_size={world_size}")
        sources = sum(x is not None for x in (ring_path, endpoint, stream_bytes))
        if sources != 1:
            raise ValueError("specify exactly one of ring_path, endpoint, or stream_bytes")

        rank_i = int(rank)
        world_i = int(world_size)
        epoch_i = int(epoch)
        parsed_cur: Optional[Dict[str, Any]] = None
        if cursor is not None:
            parsed_cur = verify_cursor_token(cursor, signing_key=cursor_signing_key)
            self._validate_cursor_binding(
                parsed_cur,
                tenant_id=tenant_id,
                rank=rank_i,
                world_size=world_i,
                epoch=epoch_i,
            )

        self.ring_path = ring_path
        self.endpoint = endpoint
        self.stream_bytes = bytes(stream_bytes) if stream_bytes is not None else None
        self.rank = rank_i
        self.world_size = world_i
        self.epoch = epoch_i
        self.tenant_id = tenant_id
        self.framework = framework
        self.timeout_s = float(timeout_s)
        self.verify_crc = bool(verify_crc)
        self.priority_endpoint = priority_endpoint
        self.priority_callback = priority_callback
        self.headers = dict(headers) if headers else {}
        self._cursor_signing_key: Optional[bytes] = (
            bytes(cursor_signing_key) if cursor_signing_key is not None else None
        )
        self._worker_info_override = _worker_info_override

        self._cursor: Optional[str] = cursor
        self._cursor_epoch: int = epoch_i
        self._last_batch_seq: int = (
            max(-1, int(parsed_cur["seq_cursor"]) - 1) if parsed_cur is not None else -1
        )
        self._batches_yielded: int = 0
        self._pending_priority_updates: List[Tuple[int, float]] = []
        self._state_lock = threading.Lock()

    @staticmethod
    def _validate_cursor_binding(
        parsed_cur: Dict[str, Any],
        *,
        tenant_id: Optional[str],
        rank: int,
        world_size: int,
        epoch: int,
    ) -> None:
        if tenant_id is not None and parsed_cur["tenant_id"] != tenant_id:
            raise ValueError(
                f"cursor tenant_id {parsed_cur['tenant_id']!r} does not match dataset tenant_id {tenant_id!r}"
            )
        if parsed_cur["rank"] != rank:
            raise ValueError(
                f"cursor rank {parsed_cur['rank']} does not match dataset rank {rank}"
            )
        if parsed_cur["world_size"] != world_size:
            raise ValueError(
                f"cursor world_size {parsed_cur['world_size']} does not match dataset world_size {world_size}"
            )
        if parsed_cur["epoch"] != epoch:
            raise ValueError(
                f"cursor epoch {parsed_cur['epoch']} does not match dataset epoch {epoch}"
            )

    def set_epoch(self, epoch: int) -> None:
        """Advance to a new training epoch, resetting cursor/sequence resume state if epoch changed."""
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError(f"epoch must be a non-negative int, got {epoch!r}")
        with self._state_lock:
            if epoch != self.epoch or epoch != self._cursor_epoch:
                self.epoch = epoch
                self._cursor = None
                self._last_batch_seq = -1
                self._cursor_epoch = epoch

    @property
    def cursor(self) -> Optional[str]:
        with self._state_lock:
            return self._cursor

    @property
    def pending_priority_updates(self) -> List[Tuple[int, float]]:
        with self._state_lock:
            return list(self._pending_priority_updates)

    def drain_pending_priority_updates(self) -> List[Tuple[int, float]]:
        with self._state_lock:
            out = list(self._pending_priority_updates)
            self._pending_priority_updates.clear()
            return out

    def state_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable resumable checkpoint state dict (PyTorch StatefulDataLoader style)."""
        with self._state_lock:
            return {
                "version": 1,
                "epoch": self.epoch,
                "rank": self.rank,
                "world_size": self.world_size,
                "tenant_id": self.tenant_id,
                "cursor": self._cursor,
                "last_batch_seq": self._last_batch_seq,
                "batches_yielded": self._batches_yielded,
            }

    def load_state_dict(self, state: Dict[str, Any]) -> None:
        """Restore resumable stream position and `TDBCUR01` cursor from a saved `state_dict()`."""
        if not isinstance(state, dict) or int(state.get("version", 0)) != 1:
            raise ValueError("unsupported TrajectDbRlvrIterableDataset state_dict version")
        world_size = int(state.get("world_size", self.world_size))
        rank = int(state.get("rank", self.rank))
        epoch = int(state.get("epoch", self.epoch))
        if world_size < 1 or rank < 0 or rank >= world_size:
            raise ValueError(f"invalid state_dict rank={rank} world_size={world_size}")
        if rank != self.rank or world_size != self.world_size or epoch != self.epoch:
            raise ValueError(
                f"state_dict (rank={rank}, world_size={world_size}, epoch={epoch}) "
                f"does not match dataset (rank={self.rank}, world_size={self.world_size}, epoch={self.epoch})"
            )
        state_tenant = state.get("tenant_id")
        if self.tenant_id is not None and state_tenant is not None and state_tenant != self.tenant_id:
            raise ValueError(
                f"state_dict tenant_id {state_tenant!r} does not match dataset tenant_id {self.tenant_id!r}"
            )
        cursor = state.get("cursor")
        parsed_cur: Optional[Dict[str, Any]] = None
        if cursor is not None:
            parsed_cur = verify_cursor_token(cursor, signing_key=self._cursor_signing_key)
            self._validate_cursor_binding(
                parsed_cur,
                tenant_id=self.tenant_id,
                rank=self.rank,
                world_size=self.world_size,
                epoch=self.epoch,
            )
        last_batch_seq = int(state.get("last_batch_seq", -1))
        if parsed_cur is not None:
            last_batch_seq = max(last_batch_seq, int(parsed_cur["seq_cursor"]) - 1)
        with self._state_lock:
            if self.tenant_id is None and state_tenant is not None:
                self.tenant_id = state_tenant
            self._cursor = cursor
            self._cursor_epoch = self.epoch
            self._last_batch_seq = last_batch_seq
            self._batches_yielded = int(state.get("batches_yielded", 0))

    def update_priorities(
        self,
        sample_ids: Sequence[int],
        priorities: Sequence[float],
    ) -> Dict[str, Any]:
        """Push live updated TD-errors / priorities back to TrajectDB's PER SumTree."""
        ids_list = list(sample_ids)
        prios_list = list(priorities)
        if len(ids_list) != len(prios_list):
            raise ValueError(
                f"sample_ids len ({len(ids_list)}) != priorities len ({len(prios_list)})"
            )
        validated_ids: List[int] = []
        validated_prios: List[float] = []
        for sid, p in zip(ids_list, prios_list):
            if isinstance(sid, bool) or not isinstance(sid, int) or sid < 0:
                raise ValueError(f"invalid sample_id {sid!r}: expected non-negative int")
            pf = float(p)
            if not math.isfinite(pf) or pf < 0.0:
                raise ValueError(f"invalid PER priority {p!r}: must be finite and >= 0.0")
            validated_ids.append(sid)
            validated_prios.append(pf)

        if self.priority_callback is not None:
            res = self.priority_callback(validated_ids, validated_prios)
            return res if isinstance(res, dict) else {"updated": len(validated_ids), "result": res}

        target_url = self.priority_endpoint
        if target_url is None and self.endpoint and self.endpoint.startswith(("http://", "https://")):
            target_url = self.endpoint.rstrip("/") + "/priorities"

        if target_url is not None and target_url.startswith(("http://", "https://")):
            payload = json.dumps(
                {
                    "sample_ids": validated_ids,
                    "priorities": validated_prios,
                    "tenant_id": self.tenant_id,
                    "rank": self.rank,
                    "world_size": self.world_size,
                }
            ).encode("utf-8")
            req_headers = {"Content-Type": "application/json", **self.headers}
            req = urllib.request.Request(target_url, data=payload, headers=req_headers, method="POST")
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw = resp.read()
                if raw:
                    try:
                        return json.loads(raw.decode("utf-8"))
                    except Exception:
                        return {"status": resp.status, "updated": len(validated_ids)}
                return {"status": resp.status, "updated": len(validated_ids)}

        with self._state_lock:
            self._pending_priority_updates.extend(zip(validated_ids, validated_prios))
        return {"updated": len(validated_ids), "buffered": True}

    def _effective_worker(self) -> Tuple[int, int, int, int]:
        if self._worker_info_override is not None:
            wid, nworkers = self._worker_info_override
        else:
            wi = _torch_get_worker_info()
            if wi is not None:
                wid, nworkers = int(wi.id), int(wi.num_workers)
            else:
                wid, nworkers = 0, 1
        eff_world = self.world_size * nworkers
        eff_rank = self.rank * nworkers + wid
        return (wid, nworkers, eff_rank, eff_world)

    def _record_batch_progress(self, batch_seq: int, cursor_token: Optional[str]) -> None:
        with self._state_lock:
            if batch_seq > self._last_batch_seq:
                self._last_batch_seq = batch_seq
            if cursor_token is not None:
                self._cursor = cursor_token
            self._batches_yielded += 1

    def _iter_ring(self, wid: int, nworkers: int, eff_rank: int) -> Iterator[Any]:
        rp = self.ring_path
        assigned_paths: List[str] = []
        if isinstance(rp, str):
            if "{worker_id}" in rp or "{rank}" in rp:
                assigned_paths = [rp.format(worker_id=wid, rank=eff_rank)]
            elif nworkers > 1:
                raise ValueError(
                    "cannot share a single SPSC TDBSHM01 ring_path across num_workers > 1 "
                    "(use a '{worker_id}'/'{rank}' path template, a sequence of per-worker rings, "
                    "or a dict mapping effective rank -> ring_path)"
                )
            else:
                assigned_paths = [rp]
        elif isinstance(rp, dict):
            path = rp.get(eff_rank)
            if path is None and self.rank == 0 and self.world_size == 1:
                path = rp.get(wid)
            if path is not None:
                assigned_paths = [path]
        elif isinstance(rp, (list, tuple)):
            assigned_paths = list(rp[wid::nworkers])

        if not assigned_paths:
            return

        with self._state_lock:
            resume_after = self._last_batch_seq

        for resolved_path in assigned_paths:
            with TrajectDataLoader(
                resolved_path,
                timeout_s=self.timeout_s,
                verify_crc=self.verify_crc,
                framework=None,
            ) as loader:
                for batch in loader:
                    if batch.batch_seq <= resume_after:
                        batch.release()
                        continue
                    self._record_batch_progress(batch.batch_seq, None)
                    yield _convert_batch_framework(batch, self.framework)

    def _iter_tdbdl1_stream(self, stream_obj: Any, wid: int, nworkers: int) -> Iterator[Any]:
        resume_after = self._last_batch_seq
        idx = 0
        for batch in iter_dlpack_stream_frames(stream_obj, verify_crc=self.verify_crc):
            if nworkers > 1 and (idx % nworkers) != wid:
                batch.release()
                idx += 1
                continue
            idx += 1
            if batch.batch_seq <= resume_after:
                batch.release()
                continue
            self._record_batch_progress(batch.batch_seq, batch.cursor_token)
            yield _convert_batch_framework(batch, self.framework)

    def _iter_http_endpoint(self, eff_rank: int, eff_world: int) -> Iterator[Any]:
        assert self.endpoint is not None
        parsed = urllib.parse.urlparse(self.endpoint)
        base_q = dict(urllib.parse.parse_qsl(parsed.query))
        initial_url_cursor = base_q.pop("cursor", None) or base_q.pop("cursor_token", None)
        base_q["rank"] = str(eff_rank)
        base_q["world_size"] = str(eff_world)
        base_q["epoch"] = str(self.epoch)
        base_q["paginate"] = "1"
        if self.tenant_id:
            base_q["tenant_id"] = self.tenant_id
        with self._state_lock:
            cur = self._cursor or initial_url_cursor
            resume_after = self._last_batch_seq

        while True:
            q = dict(base_q)
            q.pop("cursor_token", None)
            if cur:
                q["cursor"] = cur
            else:
                q.pop("cursor", None)
            url = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(q)))
            req_headers = {
                "Accept": "application/octet-stream, application/x-ndjson, application/json",
                "X-TrajectDB-Paginate": "1",
                **self.headers,
            }
            if cur:
                req_headers["X-TrajectDB-Cursor"] = cur
            if self.tenant_id:
                req_headers["X-TrajectDB-Tenant"] = self.tenant_id

            req = urllib.request.Request(url, headers=req_headers, method="GET")
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                ctype = (resp.headers.get("Content-Type") or "").lower()
                hdr_has_more = (resp.headers.get("X-TrajectDB-Has-More") or "").strip().lower()
                hdr_cursor = (resp.headers.get("X-TrajectDB-Cursor") or "").strip() or None
                prefix = _read_exact(resp, len(TDBDL1_MAGIC))
                if not prefix:
                    return
                if prefix == TDBDL1_MAGIC:
                    chained = _PrefixedStream(prefix, resp)
                    page_resume_after = resume_after
                    page_max_seq = resume_after
                    saw_final = False
                    page_batches = 0
                    page_cursor = hdr_cursor
                    for batch in iter_dlpack_stream_frames(chained, verify_crc=self.verify_crc):
                        page_batches += 1
                        if batch.is_final:
                            saw_final = True
                        if batch.cursor_token:
                            page_cursor = batch.cursor_token
                        if batch.batch_seq <= page_resume_after:
                            batch.release()
                            continue
                        if batch.batch_seq > page_max_seq:
                            page_max_seq = batch.batch_seq
                        self._record_batch_progress(batch.batch_seq, batch.cursor_token)
                        yield _convert_batch_framework(batch, self.framework)
                    has_more = (hdr_has_more == "true") or (
                        hdr_has_more != "false" and not saw_final and page_batches > 0
                    )
                    if not has_more:
                        return
                    if not page_cursor or page_cursor == cur:
                        raise RuntimeError(
                            "GRPO HTTP stream indicated more pages without providing a new cursor"
                        )
                    resume_after = page_max_seq
                    cur = page_cursor
                else:
                    body = prefix + resp.read()
                    text = body.decode("utf-8").strip()
                    if not text:
                        return
                    page_resume_after = resume_after
                    page_max_seq = resume_after
                    json_has_more: Optional[bool] = None
                    json_cursor: Optional[str] = hdr_cursor
                    if "ndjson" in ctype or ("\n" in text and not text.startswith("[")):
                        records = [json.loads(line) for line in text.splitlines() if line.strip()]
                    else:
                        parsed_json = json.loads(text)
                        if isinstance(parsed_json, list):
                            records = parsed_json
                        elif isinstance(parsed_json, dict) and isinstance(parsed_json.get("batches"), list):
                            records = parsed_json["batches"]
                            if isinstance(parsed_json.get("has_more"), bool):
                                json_has_more = parsed_json["has_more"]
                            if isinstance(parsed_json.get("cursor_token"), str) and parsed_json["cursor_token"]:
                                json_cursor = parsed_json["cursor_token"]
                        else:
                            records = [parsed_json]
                    for i, rec in enumerate(records):
                        seq = int(rec.get("batch_seq", i)) if isinstance(rec, dict) else i
                        cur_tok = rec.get("cursor_token") if isinstance(rec, dict) else None
                        if cur_tok:
                            json_cursor = cur_tok
                        if seq <= page_resume_after:
                            continue
                        if seq > page_max_seq:
                            page_max_seq = seq
                        self._record_batch_progress(seq, cur_tok)
                        yield rec
                    has_more = (
                        json_has_more
                        if json_has_more is not None
                        else (hdr_has_more == "true")
                    )
                    if not has_more:
                        return
                    if not records or not json_cursor or json_cursor == cur:
                        raise RuntimeError(
                            "GRPO HTTP stream indicated more pages without providing a new cursor"
                        )
                    resume_after = page_max_seq
                    cur = json_cursor

    def __iter__(self) -> Iterator[Any]:
        with self._state_lock:
            if self.epoch != self._cursor_epoch:
                self._cursor = None
                self._last_batch_seq = -1
                self._cursor_epoch = self.epoch
        wid, nworkers, eff_rank, eff_world = self._effective_worker()
        if self.ring_path is not None:
            yield from self._iter_ring(wid, nworkers, eff_rank)
            return
        if self.stream_bytes is not None:
            yield from self._iter_tdbdl1_stream(self.stream_bytes, wid, nworkers)
            return
        assert self.endpoint is not None
        if self.endpoint.startswith(("http://", "https://")):
            yield from self._iter_http_endpoint(eff_rank, eff_world)
            return
        local_path = self.endpoint[7:] if self.endpoint.startswith("file://") else self.endpoint
        with open(local_path, "rb") as f:
            yield from self._iter_tdbdl1_stream(f, wid, nworkers)


class _PrefixedStream:
    """Zero-dependency helper chaining peeked header bytes with a live binary stream."""

    def __init__(self, prefix: bytes, inner: Any) -> None:
        self._buf = io.BytesIO(prefix)
        self._inner = inner

    def read(self, n: int = -1) -> bytes:
        if n == 0:
            return b""
        if n < 0:
            return self._buf.read() + self._inner.read()
        head = self._buf.read(n)
        if len(head) == n:
            return head
        tail = self._inner.read(n - len(head))
        return head + (tail or b"")


class TrajectDbGrainSource:
    """JAX `Grain`-compatible random-access & iterable data source (`__len__`, `__getitem__`,
    `get_state`, `set_state`) yielding zero-copy DLPack / NumPy / JAX arrays.

    Supports:
    - `stream_bytes` / `stream_path`: `O(1)` lazy random access over `TDBDL1` frames.
    - `ring_path`: indexes batches from a local zero-copy `TDBSHM01` POSIX `mmap` ring.
    - `batches`: wraps an in-memory sequence of `TdbdlFrameBatch` / `ShmTensorBatch` objects.
    """

    def __init__(
        self,
        *,
        ring_path: Optional[str] = None,
        stream_path: Optional[str] = None,
        stream_bytes: Optional[Union[bytes, bytearray, memoryview]] = None,
        batches: Optional[Sequence[Any]] = None,
        framework: Optional[str] = None,
        verify_crc: bool = True,
        timeout_s: float = 5.0,
        epoch: int = 0,
    ) -> None:
        if framework not in (None, "torch", "jax", "numpy"):
            raise ValueError(
                f"unsupported framework {framework!r}; expected None, 'torch', 'jax', or 'numpy'"
            )
        provided = sum(x is not None for x in (ring_path, stream_path, stream_bytes, batches))
        if provided != 1:
            raise ValueError(
                "specify exactly one of ring_path, stream_path, stream_bytes, or batches"
            )
        self.framework = framework
        self.verify_crc = bool(verify_crc)
        self.timeout_s = float(timeout_s)
        self._epoch = int(epoch)
        self._iter_index = 0
        self._last_cursor: Optional[str] = None
        self._source_desc = ""

        self._tdbdl_buf: Optional[bytes] = None
        self._tdbdl_index: List[Tuple[int, int]] = []
        self._preloaded: Optional[List[Any]] = None

        if stream_bytes is not None:
            self._tdbdl_buf = bytes(stream_bytes)
            self._tdbdl_index = _index_tdbdl1_frames(self._tdbdl_buf)
            self._source_desc = f"tdbdl1_bytes({len(self._tdbdl_index)} frames)"
        elif stream_path is not None:
            with open(stream_path, "rb") as f:
                self._tdbdl_buf = f.read()
            self._tdbdl_index = _index_tdbdl1_frames(self._tdbdl_buf)
            self._source_desc = f"tdbdl1_file({stream_path}, {len(self._tdbdl_index)} frames)"
        elif ring_path is not None:
            # Drain ring cleanly while preserving 64-byte aligned TDBDL1 frames for safe O(1) random access.
            chunks: List[bytes] = []
            with TrajectDataLoader(
                ring_path, timeout_s=self.timeout_s, verify_crc=self.verify_crc, framework=None
            ) as loader:
                for batch in loader:
                    with batch:
                        chunks.append(_snapshot_shm_batch_to_tdbdl1(batch))
            self._tdbdl_buf = b"".join(chunks)
            self._tdbdl_index = _index_tdbdl1_frames(self._tdbdl_buf)
            self._source_desc = f"shm_ring({ring_path}, {len(self._tdbdl_index)} frames)"
        else:
            assert batches is not None
            self._preloaded = list(batches)
            self._source_desc = f"batches({len(self._preloaded)})"

    def __len__(self) -> int:
        if self._preloaded is not None:
            return len(self._preloaded)
        return len(self._tdbdl_index)

    def __getitem__(self, index: int) -> Any:
        n = len(self)
        if index < 0:
            index += n
        if index < 0 or index >= n:
            raise IndexError(f"TrajectDbGrainSource index {index} out of range (len={n})")
        if self._preloaded is not None:
            item = self._preloaded[index]
            if isinstance(item, (ShmTensorBatch, TdbdlFrameBatch)):
                return _convert_batch_framework(item, self.framework, release_batch=False)
            return item
        assert self._tdbdl_buf is not None
        off, flen = self._tdbdl_index[index]
        batch, _ = decode_dlpack_stream_frame(
            memoryview(self._tdbdl_buf)[off : off + flen],
            verify_crc=self.verify_crc,
        )
        if batch.cursor_token is not None:
            self._last_cursor = batch.cursor_token
        return _convert_batch_framework(batch, self.framework)

    def __iter__(self) -> "TrajectDbGrainSource":
        return self

    def __next__(self) -> Any:
        if self._iter_index >= len(self):
            raise StopIteration
        item = self[self._iter_index]
        self._iter_index += 1
        return item

    def get_state(self) -> Dict[str, Any]:
        """Return JAX Grain-compatible checkpoint state."""
        return {
            "version": 1,
            "index": self._iter_index,
            "length": len(self),
            "epoch": self._epoch,
            "last_cursor": self._last_cursor,
        }

    def set_state(self, state: Dict[str, Any]) -> None:
        """Restore JAX Grain-compatible checkpoint state."""
        if not isinstance(state, dict) or int(state.get("version", 0)) != 1:
            raise ValueError("unsupported TrajectDbGrainSource state version")
        idx = int(state["index"])
        if idx < 0 or idx > len(self):
            raise ValueError(f"state index {idx} out of bounds for len={len(self)}")
        self._iter_index = idx
        self._epoch = int(state.get("epoch", self._epoch))
        self._last_cursor = state.get("last_cursor")

    def __repr__(self) -> str:
        return f"TrajectDbGrainSource({self._source_desc}, framework={self.framework!r})"


class RayReadTask:
    """Ray Data-compatible `ReadTask` representing one deterministic rank partition."""

    def __init__(
        self,
        read_fn: Callable[[], Iterator[Any]],
        metadata: Dict[str, Any],
    ) -> None:
        self.read_fn = read_fn
        self.metadata = dict(metadata)

    def __call__(self) -> Iterator[Any]:
        return self.read_fn()

    def __repr__(self) -> str:
        return f"RayReadTask(metadata={self.metadata!r})"


class TrajectDbRayDatasource:
    """Ray Data-compatible partitioned block datasource (`get_read_tasks(parallelism)`).

    Deterministically splits data across `rank = 0..parallelism`, `world_size = parallelism`
    with 0 duplicates and 0 omissions across all read tasks.
    """

    def __init__(
        self,
        *,
        ring_paths: Optional[Union[str, Sequence[str], Dict[int, str]]] = None,
        stream_path: Optional[str] = None,
        stream_bytes: Optional[Union[bytes, bytearray, memoryview]] = None,
        endpoint: Optional[str] = None,
        epoch: int = 0,
        tenant_id: Optional[str] = None,
        framework: Optional[str] = None,
        verify_crc: bool = True,
        timeout_s: float = 5.0,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        if framework not in (None, "torch", "jax", "numpy"):
            raise ValueError(
                f"unsupported framework {framework!r}; expected None, 'torch', 'jax', or 'numpy'"
            )
        provided = sum(x is not None for x in (ring_paths, stream_path, stream_bytes, endpoint))
        if provided != 1:
            raise ValueError(
                "specify exactly one of ring_paths, stream_path, stream_bytes, or endpoint"
            )
        self.ring_paths = ring_paths
        self.stream_path = stream_path
        self.stream_bytes = bytes(stream_bytes) if stream_bytes is not None else None
        self.endpoint = endpoint
        self.epoch = int(epoch)
        self.tenant_id = tenant_id
        self.framework = framework
        self.verify_crc = bool(verify_crc)
        self.timeout_s = float(timeout_s)
        self.headers = dict(headers) if headers else {}

    def get_read_tasks(self, parallelism: int) -> List[RayReadTask]:
        """Build `parallelism` disjoint `RayReadTask` partitions (`rank = 0..parallelism`)."""
        if parallelism < 1:
            raise ValueError(f"parallelism must be >= 1, got {parallelism}")

        if self.stream_bytes is not None or self.stream_path is not None:
            if self.stream_bytes is not None:
                buf = self.stream_bytes
            else:
                assert self.stream_path is not None
                with open(self.stream_path, "rb") as f:
                    buf = f.read()
            index = _index_tdbdl1_frames(buf)
            n = len(index)
            base = n // parallelism
            rem = n % parallelism
            tasks: List[RayReadTask] = []
            for r in range(parallelism):
                start = r * base + min(r, rem)
                length = base + (1 if r < rem else 0)
                slice_spans = index[start : start + length]
                size_bytes = sum(flen for (_, flen) in slice_spans)

                def _make_tdbdl_reader(
                    spans: List[Tuple[int, int]] = slice_spans,
                    raw: bytes = buf,
                ) -> Callable[[], Iterator[Any]]:
                    def _read() -> Iterator[Any]:
                        mv = memoryview(raw)
                        try:
                            for off, flen in spans:
                                batch, _ = decode_dlpack_stream_frame(
                                    mv[off : off + flen],
                                    verify_crc=self.verify_crc,
                                )
                                yield _convert_batch_framework(batch, self.framework)
                        finally:
                            mv.release()

                    return _read

                tasks.append(
                    RayReadTask(
                        read_fn=_make_tdbdl_reader(),
                        metadata={
                            "rank": r,
                            "world_size": parallelism,
                            "epoch": self.epoch,
                            "num_blocks": len(slice_spans),
                            "size_bytes": size_bytes,
                        },
                    )
                )
            return tasks

        if self.ring_paths is not None:
            rp = self.ring_paths
            # Single-ring fan-out across parallelism > 1: snapshot once into aligned TDBDL1 frames
            # so independent Ray tasks do not race on the SPSC shared-memory read_seq cursor.
            single_ring: Optional[str] = None
            if isinstance(rp, str) and "{rank}" not in rp and parallelism > 1:
                single_ring = rp
            elif isinstance(rp, (list, tuple)) and len(rp) == 1 and parallelism > 1:
                single_ring = rp[0]

            if single_ring is not None:
                chunks: List[bytes] = []
                with TrajectDataLoader(
                    single_ring,
                    timeout_s=self.timeout_s,
                    verify_crc=self.verify_crc,
                    framework=None,
                ) as loader:
                    for batch in loader:
                        with batch:
                            chunks.append(_snapshot_shm_batch_to_tdbdl1(batch))
                buf = b"".join(chunks)
                index = _index_tdbdl1_frames(buf)
                n = len(index)
                base = n // parallelism
                rem = n % parallelism
                tasks = []
                for r in range(parallelism):
                    start = r * base + min(r, rem)
                    length = base + (1 if r < rem else 0)
                    slice_spans = index[start : start + length]
                    size_bytes = sum(flen for (_, flen) in slice_spans)

                    def _make_single_ring_reader(
                        spans: List[Tuple[int, int]] = slice_spans,
                        raw: bytes = buf,
                    ) -> Callable[[], Iterator[Any]]:
                        def _read() -> Iterator[Any]:
                            mv = memoryview(raw)
                            try:
                                for off, flen in spans:
                                    batch, _ = decode_dlpack_stream_frame(
                                        mv[off : off + flen],
                                        verify_crc=self.verify_crc,
                                    )
                                    yield _convert_batch_framework(batch, self.framework)
                            finally:
                                mv.release()

                        return _read

                    tasks.append(
                        RayReadTask(
                            read_fn=_make_single_ring_reader(),
                            metadata={
                                "rank": r,
                                "world_size": parallelism,
                                "epoch": self.epoch,
                                "num_blocks": len(slice_spans),
                                "size_bytes": size_bytes,
                            },
                        )
                    )
                return tasks

            tasks = []
            for r in range(parallelism):
                assigned_paths: List[str] = []
                if isinstance(rp, str):
                    assigned_paths = [rp.format(rank=r)]
                elif isinstance(rp, dict):
                    if set(rp.keys()) == set(range(parallelism)):
                        assigned_paths = [rp[r]]
                    else:
                        ordered = [p for (_, p) in sorted(rp.items(), key=lambda kv: kv[0])]
                        base = len(ordered) // parallelism
                        rem = len(ordered) % parallelism
                        start = r * base + min(r, rem)
                        length = base + (1 if r < rem else 0)
                        assigned_paths = ordered[start : start + length]
                else:
                    seq = list(rp)
                    base = len(seq) // parallelism
                    rem = len(seq) % parallelism
                    start = r * base + min(r, rem)
                    length = base + (1 if r < rem else 0)
                    assigned_paths = seq[start : start + length]

                size_bytes = sum(
                    os.path.getsize(p) for p in assigned_paths if os.path.exists(p)
                )

                def _make_ring_reader(
                    paths: List[str] = assigned_paths,
                ) -> Callable[[], Iterator[Any]]:
                    def _read() -> Iterator[Any]:
                        for p in paths:
                            with TrajectDataLoader(
                                p,
                                timeout_s=self.timeout_s,
                                verify_crc=self.verify_crc,
                                framework=None,
                            ) as loader:
                                for batch in loader:
                                    yield _convert_batch_framework(batch, self.framework)

                    return _read

                tasks.append(
                    RayReadTask(
                        read_fn=_make_ring_reader(),
                        metadata={
                            "rank": r,
                            "world_size": parallelism,
                            "epoch": self.epoch,
                            "num_blocks": len(assigned_paths),
                            "size_bytes": size_bytes,
                        },
                    )
                )
            return tasks

        # Remote HTTP endpoint partitioned by (rank, world_size, epoch)
        assert self.endpoint is not None
        tasks = []
        for r in range(parallelism):
            def _make_http_reader(rank_id: int = r) -> Callable[[], Iterator[Any]]:
                def _read() -> Iterator[Any]:
                    ds = TrajectDbRlvrIterableDataset(
                        endpoint=self.endpoint,
                        rank=rank_id,
                        world_size=parallelism,
                        epoch=self.epoch,
                        tenant_id=self.tenant_id,
                        framework=self.framework,
                        timeout_s=self.timeout_s,
                        verify_crc=self.verify_crc,
                        headers=self.headers,
                    )
                    yield from ds

                return _read

            tasks.append(
                RayReadTask(
                    read_fn=_make_http_reader(),
                    metadata={
                        "rank": r,
                        "world_size": parallelism,
                        "epoch": self.epoch,
                        "num_blocks": None,
                        "size_bytes": None,
                    },
                )
            )
        return tasks
