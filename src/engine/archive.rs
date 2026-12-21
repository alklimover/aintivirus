//! Hardened in-memory ZIP archive inspection (anti-zip-bomb, zero disk extraction).
//!
//! Defenses:
//! - Safe O(N log N) checked-arithmetic overlap detection (avoids `zip-6.0.0`'s unchecked
//!   `has_overlapping_files()` overflow/O(N²) DoS on crafted ZIP64 headers).
//! - Hard entry count cap, per-entry compression-ratio bomb check, per-entry decompressed cap
//!   (4 MB), and total archive budget (16 MB) enforced via `Read::take()`.
//! - Streams one entry at a time so RAM stays flat.

use std::io::{Cursor, Read};
use zip::ZipArchive;

pub const MAX_ZIP_ENTRIES: usize = 128;
pub const MAX_ARCHIVE_DIR_ENTRIES: usize = 4096;
pub const MAX_ENTRY_BYTES: u64 = 4 * 1024 * 1024; // 4 MB per entry
pub const MAX_TOTAL_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024; // 16 MB total

/// Detect ZIP magic (`PK\x03\x04`) regardless of file extension.
pub fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == [0x50, 0x4B, 0x03, 0x04]
}

/// Safe O(N log N) checked-arithmetic check for overlapping compressed ranges or ZIP64 overflows.
pub fn check_zip_overlaps_safe(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    archive_len_bytes: u64,
    max_entries: usize,
) -> Result<(), String> {
    if archive.len() > MAX_ARCHIVE_DIR_ENTRIES {
        return Err(format!(
            "Archive declares {} entries (exceeds safety limit)",
            archive.len()
        ));
    }

    let count = archive.len().min(max_entries);
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(count);

    for i in 0..count {
        let Ok(file) = archive.by_index_raw(i) else {
            continue;
        };
        let comp = file.compressed_size();
        if comp == 0 {
            continue;
        }
        let Some(start) = file.data_start() else {
            return Err("ZIP entry missing valid data_start offset (crafted archive)".into());
        };
        let Some(end) = start.checked_add(comp) else {
            return Err("ZIP64 compressed_size arithmetic overflow (crafted archive)".into());
        };
        if end > archive_len_bytes {
            return Err("ZIP entry compressed data extends past EOF (crafted archive)".into());
        }
        intervals.push((start, end));
    }

    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err("Overlapping compressed streams detected (zip-bomb amplification)".into());
        }
    }

    Ok(())
}

/// Stream bounded entries from an in-memory ZIP buffer one at a time (keeps RAM flat
/// and short-circuits immediately when `visitor` returns `Some(T)`).
pub fn scan_zip_streaming<T, F>(bytes: &[u8], mut visitor: F) -> Result<Option<T>, String>
where
    F: FnMut(&str, &[u8]) -> Option<T>,
{
    if !is_zip_magic(bytes) {
        return Ok(None);
    }

    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return Ok(None);
    };

    check_zip_overlaps_safe(&mut archive, bytes.len() as u64, MAX_ZIP_ENTRIES)?;

    let count = archive.len().min(MAX_ZIP_ENTRIES);
    let mut total_read: u64 = 0;
    let mut buf = Vec::new();

    for i in 0..count {
        let Ok(file) = archive.by_index(i) else {
            continue;
        };
        if file.is_dir() {
            continue;
        }

        let inner_name = file
            .name()
            .map_or_else(|_| format!("entry_{i}"), std::borrow::Cow::into_owned);
        let declared = file.size();
        let compressed = file.compressed_size().max(1);
        // Flag extreme zip-bomb ratio (> 100x AND > 64 MB declared) without false-positiving normal JSON/logs
        if declared > 64 * 1024 * 1024 && (declared / compressed) > 100 {
            return Err(format!(
                "Extreme compression ratio on entry '{inner_name}' ({declared} B from {compressed} B)"
            ));
        }

        let remaining_budget = MAX_TOTAL_ARCHIVE_BYTES.saturating_sub(total_read);
        if remaining_budget == 0 {
            break;
        }

        let entry_cap = MAX_ENTRY_BYTES.min(remaining_budget);
        buf.clear();
        let mut limited = file.take(entry_cap.saturating_add(1));
        if limited.read_to_end(&mut buf).is_err() {
            continue;
        }
        if (buf.len() as u64) > entry_cap {
            buf.truncate(usize::try_from(entry_cap).unwrap_or(0));
        }

        total_read = total_read.saturating_add(buf.len() as u64);
        if let Some(hit) = visitor(&inner_name, &buf) {
            return Ok(Some(hit));
        }

        if buf.capacity() > 512 * 1024 {
            buf = Vec::new();
        }
        if total_read >= MAX_TOTAL_ARCHIVE_BYTES {
            break;
        }
    }

    Ok(None)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn streams_zip_entries_in_memory_safely() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            w.start_file("nested/payload.sh", opts).expect("start");
            w.write_all(b"#!/bin/sh\necho hi\n").expect("write");
            w.finish().expect("finish");
        }

        let mut found = Vec::new();
        let res = scan_zip_streaming(buf.get_ref(), |name, data| {
            found.push((name.to_string(), data.to_vec()));
            None::<()>
        });
        assert!(res.is_ok());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "nested/payload.sh");
        assert_eq!(found[0].1, b"#!/bin/sh\necho hi\n");
    }
}
