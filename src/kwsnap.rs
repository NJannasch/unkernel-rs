//! Bidirectional encoder/decoder for upstream `pithings/unkernel`'s `KWSNAP1` snapshot format.
//!
//! Wire layout (little-endian):
//! - 8-byte magic: `b"KWSNAP1\n"`
//! - `u32` header length + UTF-8 JSON header (`version`, `fingerprint`, `cpus`, `memory64`,
//!   `memoryBytes`, `freeBytes`, `monotonicMs`, `consoleSize`, `inputBytes`, `chunks`, `disks`,
//!   `devices`, optional `ttys`)
//! - `inputBytes` bytes of buffered console input
//! - `chunks` records of `(u32 chunk_index, [u8; 65536])` for each non-zero 64 KiB chunk
//!
//! `unkernel-rs` stores live RAM internally as compact 4 KiB page runs (`RamSnapshot.pages`)
//! for offline `ram-diff` and bounded timelines. This module converts losslessly between 4 KiB
//! runs and 64 KiB `KWSNAP1` chunks so snapshots can be exchanged directly with Node `unkernel`
//! and `wasmkernel` hosts.

use crate::host::RamSnapshot;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use wasmtime::{Result, bail, format_err};

pub(crate) const KWSNAP_MAGIC: &[u8; 8] = b"KWSNAP1\n";
pub(crate) const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

const CHUNK_BYTES: usize = 65_536;
const PAGE_BYTES: usize = 4_096;
const MAX_KWSNAP_HEADER_BYTES: usize = 8 << 20;
const MAX_KWSNAP_INPUT_BYTES: usize = 1 << 20;
const MIN_MEMORY_MIB: usize = 48;
const MAX_MEMORY_MIB: usize = 2048;
const MAX_VCPUS: u32 = 16;

#[derive(Debug)]
pub(crate) struct KwsnapDecoded {
    pub memory_bytes: usize,
    pub cpus: u32,
    pub monotonic_ns: u64,
    pub vsock_init: Option<(u32, u32)>,
    pub kernel_fingerprint: Option<String>,
    pub pages: Vec<(u64, Vec<u8>)>,
}

fn whole_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        let f = v.as_f64()?;
        (f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f < 9_007_199_254_740_992.0)
            .then_some(f as u64)
    })
}

fn is_zero_slice(buf: &[u8]) -> bool {
    let (prefix, aligned, suffix) = unsafe { buf.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && aligned.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

/// Encode a [`RamSnapshot`] into the upstream `KWSNAP1` binary format.
pub(crate) fn encode_kwsnap(snap: &RamSnapshot, mut writer: impl Write) -> Result<()> {
    if snap.memory_bytes == 0 || !snap.memory_bytes.is_multiple_of(CHUNK_BYTES) {
        bail!(
            "KWSNAP1 requires memory_bytes ({}) to be a non-zero multiple of 64 KiB",
            snap.memory_bytes
        );
    }
    let total_chunks = snap.memory_bytes / CHUNK_BYTES;
    let mut chunks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();

    for (offset, data) in &snap.pages {
        let start = usize::try_from(*offset)
            .map_err(|_| format_err!("RAM snapshot page offset exceeds host address space"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| format_err!("RAM snapshot page run overflow"))?;
        if end > snap.memory_bytes {
            bail!("RAM snapshot page run extends past memory_bytes");
        }
        let mut cursor = 0usize;
        while cursor < data.len() {
            let abs = start + cursor;
            let chunk_idx = abs / CHUNK_BYTES;
            if chunk_idx >= total_chunks {
                bail!("RAM snapshot chunk index out of bounds");
            }
            let in_chunk = abs % CHUNK_BYTES;
            let take = (CHUNK_BYTES - in_chunk).min(data.len() - cursor);
            let dst = chunks
                .entry(chunk_idx as u32)
                .or_insert_with(|| vec![0u8; CHUNK_BYTES]);
            dst[in_chunk..in_chunk + take].copy_from_slice(&data[cursor..cursor + take]);
            cursor += take;
        }
    }

    chunks.retain(|_, buf| !is_zero_slice(buf));

    let mut devices = Map::new();
    if let Some((guest_cid, rx_max)) = snap.vsock_init {
        devices.insert(
            "vsock".to_string(),
            json!({ "guestCid": guest_cid, "rxMax": rx_max }),
        );
    }

    let free_bytes = snap.memory_bytes.saturating_sub(snap.saved_bytes());
    let monotonic_ms = snap.monotonic_ns as f64 / 1_000_000.0;
    let header = json!({
        "version": 1,
        "fingerprint": snap.kernel_fingerprint().unwrap_or(""),
        "cpus": snap.cpus(),
        "memory64": false,
        "memoryBytes": snap.memory_bytes,
        "freeBytes": free_bytes,
        "monotonicMs": monotonic_ms,
        "consoleSize": 0,
        "inputBytes": 0,
        "chunks": chunks.len(),
        "disks": [],
        "devices": devices,
    });
    let header_bytes = serde_json::to_vec(&header)?;
    if header_bytes.len() > MAX_KWSNAP_HEADER_BYTES {
        bail!("KWSNAP1 header exceeds format limit");
    }

    writer.write_all(KWSNAP_MAGIC)?;
    writer.write_all(&(header_bytes.len() as u32).to_le_bytes())?;
    writer.write_all(&header_bytes)?;
    for (chunk_idx, buf) in chunks {
        writer.write_all(&chunk_idx.to_le_bytes())?;
        writer.write_all(&buf)?;
    }
    Ok(())
}

/// Decode a `KWSNAP1` stream starting with `b"KWSNAP1\n"`, enforcing local CPU and memory caps.
pub(crate) fn decode_kwsnap_reader(
    mut reader: impl Read,
    max_cpus: u32,
    max_memory_mib: u32,
) -> Result<KwsnapDecoded> {
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != KWSNAP_MAGIC {
        bail!("invalid KWSNAP1 magic header");
    }
    decode_kwsnap_body(reader, max_cpus, max_memory_mib)
}

/// Decode the remainder of a `KWSNAP1` stream after `KWSNAP_MAGIC` has already been consumed.
pub(crate) fn decode_kwsnap_body(
    mut reader: impl Read,
    max_cpus: u32,
    max_memory_mib: u32,
) -> Result<KwsnapDecoded> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let header_len = u32::from_le_bytes(len_buf) as usize;
    if header_len == 0 || header_len > MAX_KWSNAP_HEADER_BYTES {
        bail!("KWSNAP1 header length {header_len} out of bounds");
    }
    let mut header_bytes = vec![0u8; header_len];
    reader.read_exact(&mut header_bytes)?;
    let h: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| format_err!("KWSNAP1 header is not valid JSON: {e}"))?;

    match h.get("version").and_then(whole_u64) {
        Some(1) => {}
        Some(2) => bail!(
            "KWSNAP1 version 2 disk-overlay snapshots are not supported by RamSnapshot; export a version 1 snapshot"
        ),
        other => bail!("unsupported KWSNAP1 version {other:?}"),
    }

    if h.get("memory64").and_then(Value::as_bool) == Some(true) {
        bail!("64-bit KWSNAP1 snapshots are not supported on this 32-bit kernel host");
    }

    let need_u64 = |key: &str| -> Result<u64> {
        h.get(key)
            .and_then(whole_u64)
            .ok_or_else(|| format_err!("KWSNAP1 header missing valid {key}"))
    };

    let memory_bytes_u64 = need_u64("memoryBytes")?;
    if memory_bytes_u64 == 0
        || !memory_bytes_u64.is_multiple_of(CHUNK_BYTES as u64)
        || !memory_bytes_u64.is_multiple_of(1 << 20)
    {
        bail!("KWSNAP1 memoryBytes {memory_bytes_u64} must be a non-zero multiple of 1 MiB");
    }
    let memory_mib = (memory_bytes_u64 >> 20) as usize;
    if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&memory_mib) {
        bail!(
            "KWSNAP1 memory size {memory_mib} MiB outside supported range ({MIN_MEMORY_MIB}..={MAX_MEMORY_MIB})"
        );
    }
    if memory_mib > max_memory_mib as usize {
        bail!(
            "KWSNAP1 memory size {memory_mib} MiB exceeds configured limit ({max_memory_mib} MiB)"
        );
    }
    let memory_bytes = memory_bytes_u64 as usize;

    let cpus = match h.get("cpus").and_then(whole_u64) {
        Some(n) if n > 1 => u32::try_from(n).unwrap_or(u32::MAX),
        _ => 1,
    };
    if !(1..=MAX_VCPUS).contains(&cpus) {
        bail!("KWSNAP1 CPU count {cpus} outside supported range (1..={MAX_VCPUS})");
    }
    if cpus > max_cpus {
        bail!("KWSNAP1 CPU count {cpus} exceeds configured limit ({max_cpus})");
    }

    let input_bytes = need_u64("inputBytes")?;
    if input_bytes > MAX_KWSNAP_INPUT_BYTES as u64 {
        bail!("KWSNAP1 inputBytes {input_bytes} exceeds limit ({MAX_KWSNAP_INPUT_BYTES})");
    }
    if input_bytes > 0 {
        let mut discard = vec![0u8; input_bytes as usize];
        reader.read_exact(&mut discard)?;
    }

    let total_chunks = memory_bytes / CHUNK_BYTES;
    let chunk_count = need_u64("chunks")?;
    if chunk_count > total_chunks as u64 {
        bail!("KWSNAP1 chunk count {chunk_count} exceeds memory chunk capacity ({total_chunks})");
    }

    let mut chunk_map: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut idx_buf = [0u8; 4];
    for _ in 0..chunk_count {
        reader.read_exact(&mut idx_buf)?;
        let chunk_idx = u32::from_le_bytes(idx_buf);
        if (chunk_idx as usize) >= total_chunks {
            bail!("KWSNAP1 chunk index {chunk_idx} out of bounds ({total_chunks} chunks)");
        }
        let mut data = vec![0u8; CHUNK_BYTES];
        reader.read_exact(&mut data)?;
        if is_zero_slice(&data) {
            chunk_map.remove(&chunk_idx);
        } else {
            chunk_map.insert(chunk_idx, data);
        }
    }

    if reader.read(&mut [0u8; 1])? != 0 {
        bail!("unexpected trailing data after KWSNAP1 chunks");
    }

    // Compact non-zero 64 KiB chunks into contiguous 4 KiB page runs so loaded snapshots
    // match `wasm_snapshot_point` output and work directly with offline `ram_diff`.
    let mut pages: Vec<(u64, Vec<u8>)> = Vec::new();
    for (chunk_idx, chunk_data) in chunk_map {
        let chunk_base = u64::from(chunk_idx) * CHUNK_BYTES as u64;
        for sub in 0..(CHUNK_BYTES / PAGE_BYTES) {
            let sub_off = sub * PAGE_BYTES;
            let slice = &chunk_data[sub_off..sub_off + PAGE_BYTES];
            if is_zero_slice(slice) {
                continue;
            }
            let page_addr = chunk_base + sub_off as u64;
            if let Some((last_addr, last_buf)) = pages.last_mut()
                && *last_addr + last_buf.len() as u64 == page_addr
            {
                last_buf.extend_from_slice(slice);
            } else {
                pages.push((page_addr, slice.to_vec()));
            }
        }
    }

    let monotonic_ns = h
        .get("monotonicMs")
        .and_then(Value::as_f64)
        .filter(|ms| ms.is_finite() && *ms >= 0.0)
        .map(|ms| (ms * 1_000_000.0).round() as u64)
        .unwrap_or(0);

    let vsock_init = h
        .get("devices")
        .and_then(|d| d.get("vsock"))
        .and_then(Value::as_object)
        .and_then(|v| {
            let cid = v.get("guestCid").and_then(whole_u64)?;
            let rx_max = v.get("rxMax").and_then(whole_u64)?;
            if cid > 0 && rx_max > 0 {
                Some((u32::try_from(cid).ok()?, u32::try_from(rx_max).ok()?))
            } else {
                None
            }
        });

    let kernel_fingerprint = h
        .get("fingerprint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(KwsnapDecoded {
        memory_bytes,
        cpus,
        monotonic_ns,
        vsock_init,
        kernel_fingerprint,
        pages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::VmConfig;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn kwsnap_roundtrip_preserves_pages_metadata_and_cross_chunk_runs() -> Result<()> {
        let mem = 64 << 20; // 64 MiB
        // Place non-zero data straddling a 64 KiB boundary (page 15 of chunk 0 + page 0 of chunk 1)
        // plus an isolated page in chunk 5.
        let mut run1 = vec![0u8; 8192];
        run1[0..4].copy_from_slice(b"ABCD");
        run1[4096..4100].copy_from_slice(b"EFGH");
        let mut run2 = vec![0u8; 4096];
        run2[128..136].copy_from_slice(b"UNKERNEL");

        let mut snap = RamSnapshot::from_runs_for_test(
            mem,
            vec![(61_440, run1.clone()), (5 * 65_536 + 4096, run2.clone())],
        );
        snap.monotonic_ns = 1_234_500_000;
        snap.vsock_init = Some((3, 65_536));
        snap.set_kernel_fingerprint_for_test("Linux version 7.3.4-unkernel".into());

        let bytes = snap.to_kwsnap_bytes()?;
        assert!(bytes.starts_with(KWSNAP_MAGIC));

        let local = VmConfig {
            memory_mib: 128,
            cpus: 4,
            ..VmConfig::default()
        };
        let decoded = RamSnapshot::from_kwsnap_bytes(&bytes, &local)?;
        assert_eq!(decoded.memory_bytes, mem);
        assert_eq!(decoded.monotonic_ns, 1_234_500_000);
        assert_eq!(decoded.vsock_init, Some((3, 65_536)));
        assert_eq!(
            decoded.kernel_fingerprint(),
            Some("Linux version 7.3.4-unkernel")
        );
        assert_eq!(decoded.pages.len(), 2);
        assert_eq!(decoded.pages[0], (61_440, run1));
        assert_eq!(decoded.pages[1], (5 * 65_536 + 4096, run2));

        // Verify disk save_kwsnap + auto-detecting RamSnapshot::load
        let dir = tempfile::tempdir()?;
        let raw_path = dir.path().join("node.kwsnap");
        snap.save_kwsnap(&raw_path)?;
        let loaded = RamSnapshot::load(&raw_path)?;
        assert_eq!(loaded.pages, decoded.pages);
        assert_eq!(loaded.vsock_init, Some((3, 65_536)));

        // Verify gzip-wrapped KWSNAP1 auto-detection in RamSnapshot::load
        let gz_path = dir.path().join("node.kwsnap.gz");
        let mut gz = GzEncoder::new(std::fs::File::create(&gz_path)?, Compression::fast());
        gz.write_all(&bytes)?;
        gz.finish()?;
        let loaded_gz = RamSnapshot::load(&gz_path)?;
        assert_eq!(loaded_gz.pages, decoded.pages);
        assert_eq!(loaded_gz.monotonic_ns, 1_234_500_000);

        // Verify offline ram_diff works seamlessly across KWSNAP1 files!
        let report = crate::ram_diff::diff_ram_files(&raw_path, &gz_path)?;
        assert_eq!(report.pages.dirty_pages, 0);
        Ok(())
    }

    #[test]
    fn kwsnap_rejects_malformed_truncated_oversized_and_zstd_inputs() -> Result<()> {
        let local = VmConfig {
            memory_mib: 64,
            cpus: 2,
            ..VmConfig::default()
        };

        // Bad magic
        assert!(RamSnapshot::from_kwsnap_bytes(b"NOTSNAP\n\x02\x00\x00\x00{}", &local).is_err());

        // Memory exceeds local limit
        let hdr = serde_json::to_vec(&json!({
            "version": 1, "fingerprint": "", "cpus": 1, "memory64": false,
            "memoryBytes": 128 << 20, "freeBytes": 0, "monotonicMs": 0,
            "consoleSize": 0, "inputBytes": 0, "chunks": 0, "disks": [], "devices": {}
        }))?;
        let mut buf = Vec::new();
        buf.extend_from_slice(KWSNAP_MAGIC);
        buf.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        buf.extend_from_slice(&hdr);
        let err = RamSnapshot::from_kwsnap_bytes(&buf, &local).unwrap_err();
        assert!(err.to_string().contains("exceeds configured limit"));

        // Version 2 overlay rejected cleanly
        let hdr_v2 = serde_json::to_vec(&json!({
            "version": 2, "fingerprint": "", "cpus": 1, "memory64": false,
            "memoryBytes": 64 << 20, "freeBytes": 0, "monotonicMs": 0,
            "consoleSize": 0, "inputBytes": 0, "chunks": 0, "disks": [], "devices": {}
        }))?;
        let mut buf_v2 = Vec::new();
        buf_v2.extend_from_slice(KWSNAP_MAGIC);
        buf_v2.extend_from_slice(&(hdr_v2.len() as u32).to_le_bytes());
        buf_v2.extend_from_slice(&hdr_v2);
        assert!(RamSnapshot::from_kwsnap_bytes(&buf_v2, &local).is_err());

        // Trailing garbage rejected
        let hdr_ok = serde_json::to_vec(&json!({
            "version": 1, "fingerprint": "", "cpus": 1, "memory64": false,
            "memoryBytes": 64 << 20, "freeBytes": 0, "monotonicMs": 0,
            "consoleSize": 0, "inputBytes": 0, "chunks": 0, "disks": [], "devices": {}
        }))?;
        let mut buf_trail = Vec::new();
        buf_trail.extend_from_slice(KWSNAP_MAGIC);
        buf_trail.extend_from_slice(&(hdr_ok.len() as u32).to_le_bytes());
        buf_trail.extend_from_slice(&hdr_ok);
        buf_trail.push(0xAA);
        assert!(RamSnapshot::from_kwsnap_bytes(&buf_trail, &local).is_err());

        // Zstd magic returns clear actionable error via load()
        let dir = tempfile::tempdir()?;
        let zst_path = dir.path().join("compressed.kwsnap.zst");
        std::fs::write(&zst_path, [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00])?;
        let err = RamSnapshot::load(&zst_path).unwrap_err();
        assert!(err.to_string().contains("zstd"));
        Ok(())
    }
}
