use std::io::{Cursor, Read};
use trajectdb::codec::json::JsonValue;
use trajectdb::server::clickhouse_tcp::{
    decode_clickhouse_compressed_frame, read_ch_string, read_varint,
};

const REV_BLOCK_INFO: u64 = 51903;
const REV_CUSTOM_SERIALIZATION: u64 = 54454;
const MAX_FRAME_DECOMPRESSED_BYTES: usize = 2 * 1024 * 1024;
const MAX_STRING_BYTES: usize = 2 * 1024 * 1024;

/// Decode one nonempty Native LowCardinality(String) column, including its state prefix.
pub fn read_dictionary_strings(s: &mut impl Read, nrows: usize) -> Vec<String> {
    fn read_u64(s: &mut impl Read) -> u64 {
        let mut bytes = [0; 8];
        s.read_exact(&mut bytes).unwrap();
        u64::from_le_bytes(bytes)
    }

    assert_eq!(read_u64(s), 1, "unexpected LowCardinality version");
    let flags = read_u64(s);
    let key_type = flags & 0xf;
    assert!(key_type <= 3, "invalid dictionary key type {key_type}");
    let key_width = 1usize << key_type;
    assert_ne!(flags & (1 << 9), 0, "missing dictionary keys");
    let dict_len = read_u64(s);
    let mut dictionary = Vec::new();
    for _ in 0..dict_len {
        dictionary.push(read_ch_string(s, 1024 * 1024).unwrap());
    }
    assert_eq!(read_u64(s), nrows as u64, "wrong dictionary key count");
    let mut out = Vec::with_capacity(nrows);
    for _ in 0..nrows {
        let mut key = [0; 8];
        s.read_exact(&mut key[..key_width]).unwrap();
        let index = usize::try_from(u64::from_le_bytes(key)).unwrap();
        out.push(
            dictionary
                .get(index)
                .expect("invalid dictionary index")
                .clone(),
        );
    }
    out
}

/// Decoded ClickHouse compressed frame stream: concatenated uncompressed payload plus each
/// frame's compression method byte (`0x82` LZ4, `0x90` ZSTD, `0x02` NONE).
pub struct DecodedCompressedFrames {
    pub payload: Vec<u8>,
    pub methods: Vec<u8>,
}

/// Split concatenated ClickHouse compressed frames (`16B checksum + compressed_size`) and decode
/// every frame with a 2 MiB decompression cap.
pub fn split_and_decode_compressed_frames(body: &[u8]) -> Result<DecodedCompressedFrames, String> {
    let mut payload = Vec::new();
    let mut methods = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let rem = body.len() - pos;
        if rem < 25 {
            return Err(format!(
                "truncated ClickHouse compressed frame header at offset {pos}: {rem} bytes left"
            ));
        }
        let method = body[pos + 16];
        let comp_size =
            u32::from_le_bytes(body[pos + 17..pos + 21].try_into().unwrap()) as usize;
        if comp_size < 9 {
            return Err(format!(
                "invalid ClickHouse compressed frame size {comp_size} at offset {pos}"
            ));
        }
        let frame_len = 16usize
            .checked_add(comp_size)
            .ok_or_else(|| format!("compressed frame length overflow at offset {pos}"))?;
        if frame_len > rem {
            return Err(format!(
                "truncated ClickHouse compressed frame at offset {pos}: need {frame_len}, have {rem}"
            ));
        }
        let frame = &body[pos..pos + frame_len];
        let decoded = decode_clickhouse_compressed_frame(frame, MAX_FRAME_DECOMPRESSED_BYTES)
            .map_err(|e| format!("compressed frame {} decode failed: {e}", methods.len()))?;
        payload.extend_from_slice(&decoded);
        methods.push(method);
        pos += frame_len;
    }
    Ok(DecodedCompressedFrames { payload, methods })
}

/// Decoded ClickHouse HTTP `FORMAT Native` block sequence for a negotiated protocol revision.
pub struct DecodedNativeBlocks {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<JsonValue>>,
    pub block_count: usize,
}

/// Parse one or more ClickHouse `FORMAT Native` blocks encoded for protocol revision `rev`
/// (`BlockInfo` from `51903`, per-column custom-serialization flag byte from `54454`, supporting
/// `Int64` and `String` columns) until the exact end of `bytes`.
pub fn decode_native_blocks_for_rev(bytes: &[u8], rev: u64) -> Result<DecodedNativeBlocks, String> {
    let mut cur = Cursor::new(bytes);
    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<JsonValue>> = Vec::new();
    let mut block_count = 0usize;

    while (cur.position() as usize) < bytes.len() {
        if rev >= REV_BLOCK_INFO {
            let mut saw_end = false;
            for _ in 0..16 {
                let field_num = read_varint(&mut cur).map_err(|e| {
                    format!("BlockInfo field read failed at block {block_count}: {e}")
                })?;
                match field_num {
                    0 => {
                        saw_end = true;
                        break;
                    }
                    1 => {
                        let mut b = [0u8; 1];
                        cur.read_exact(&mut b).map_err(|e| {
                            format!("BlockInfo is_overflows read failed at block {block_count}: {e}")
                        })?;
                        if b[0] > 1 {
                            return Err(format!(
                                "invalid BlockInfo is_overflows={} at block {block_count}",
                                b[0]
                            ));
                        }
                    }
                    2 => {
                        let mut b = [0u8; 4];
                        cur.read_exact(&mut b).map_err(|e| {
                            format!("BlockInfo bucket_num read failed at block {block_count}: {e}")
                        })?;
                    }
                    other => {
                        return Err(format!(
                            "unknown BlockInfo field {other} at block {block_count}"
                        ));
                    }
                }
            }
            if !saw_end {
                return Err(format!("unterminated BlockInfo at block {block_count}"));
            }
        }

        let num_cols = read_varint(&mut cur)
            .map_err(|e| format!("num_cols read failed at block {block_count}: {e}"))?
            as usize;
        let num_rows = read_varint(&mut cur)
            .map_err(|e| format!("num_rows read failed at block {block_count}: {e}"))?
            as usize;

        let mut block_cols = Vec::with_capacity(num_cols);
        let mut col_data: Vec<Vec<JsonValue>> = Vec::with_capacity(num_cols);
        for c in 0..num_cols {
            let name = read_ch_string(&mut cur, 4096)
                .map_err(|e| format!("column {c} name read failed at block {block_count}: {e}"))?;
            let ty = read_ch_string(&mut cur, 4096)
                .map_err(|e| format!("column {c} type read failed at block {block_count}: {e}"))?;
            if rev >= REV_CUSTOM_SERIALIZATION {
                let mut custom = [0u8; 1];
                cur.read_exact(&mut custom).map_err(|e| {
                    format!(
                        "column {c} custom-serialization byte read failed at block {block_count}: {e}"
                    )
                })?;
                if custom[0] != 0 {
                    return Err(format!(
                        "unexpected custom-serialization byte {} for column {name} at block {block_count}",
                        custom[0]
                    ));
                }
            }
            let mut vals = Vec::with_capacity(num_rows);
            if num_rows > 0 {
                match ty.as_str() {
                    "Int64" => {
                        for _ in 0..num_rows {
                            let mut b = [0u8; 8];
                            cur.read_exact(&mut b).map_err(|e| {
                                format!(
                                    "Int64 cell read failed for column {name} at block {block_count}: {e}"
                                )
                            })?;
                            vals.push(JsonValue::Int(i64::from_le_bytes(b)));
                        }
                    }
                    "String" => {
                        for _ in 0..num_rows {
                            let s = read_ch_string(&mut cur, MAX_STRING_BYTES).map_err(|e| {
                                format!(
                                    "String cell read failed for column {name} at block {block_count}: {e}"
                                )
                            })?;
                            vals.push(JsonValue::String(s));
                        }
                    }
                    other => {
                        return Err(format!(
                            "unsupported Native column type {other:?} for column {name} at block {block_count}"
                        ));
                    }
                }
            }
            block_cols.push(name);
            col_data.push(vals);
        }

        if block_count == 0 {
            columns = block_cols;
        } else if block_cols != columns {
            return Err(format!(
                "column mismatch at block {block_count}: expected {columns:?}, got {block_cols:?}"
            ));
        }

        for r in 0..num_rows {
            let mut row = Vec::with_capacity(num_cols);
            for col in &col_data {
                row.push(col[r].clone());
            }
            rows.push(row);
        }
        block_count += 1;
    }

    if (cur.position() as usize) != bytes.len() {
        return Err(format!(
            "trailing Native bytes: consumed {} of {}",
            cur.position(),
            bytes.len()
        ));
    }

    Ok(DecodedNativeBlocks {
        columns,
        rows,
        block_count,
    })
}
