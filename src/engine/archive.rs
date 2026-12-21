//! Hardened in-memory ZIP archive inspection (anti-zip-bomb, zero disk extraction).
//!
//! Defenses:
//! - Rejects overlapping-entry zip bombs via `ZipArchive::has_overlapping_files()`.
//! - Strict hard limits on entry count (128), per-entry decompressed bytes (10 MB),
//!   and total archive decompressed bytes (32 MB) enforced via `Read::take()`.
//! - Never writes extracted files to disk.

use std::io::{Cursor, Read};
use zip::ZipArchive;

pub const MAX_ZIP_ENTRIES: usize = 128;
pub const MAX_ENTRY_BYTES: u64 = 4 * 1024 * 1024; // 4 MB per entry
pub const MAX_TOTAL_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024; // 16 MB total

#[derive(Debug)]
pub struct ArchiveEntry {
    pub inner_name: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub enum ArchiveInspectResult {
    NotZip,
    ZipBombSuspected(String),
    Entries(Vec<ArchiveEntry>),
}

/// Detect ZIP magic (`PK\x03\x04`) regardless of file extension.
pub fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == [0x50, 0x4B, 0x03, 0x04]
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

    if let Ok(true) = archive.has_overlapping_files() {
        return Err("Overlapping compressed streams detected (zip-bomb amplification)".into());
    }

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

        let inner_name = file.name().to_string();
        let declared = file.size();
        if declared > MAX_ENTRY_BYTES * 8 && bytes.len() < 1024 * 1024 {
            return Err(format!(
                "Extreme compression ratio on entry '{inner_name}' (declared {declared} bytes)"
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

        // Release large transient scratch capacity back to allocator
        if buf.capacity() > 512 * 1024 {
            buf = Vec::new();
        }
        if total_read >= MAX_TOTAL_ARCHIVE_BYTES {
            break;
        }
    }

    Ok(None)
}

/// Safely decompress bounded entries from an in-memory ZIP buffer.
pub fn inspect_zip_in_memory(bytes: &[u8]) -> ArchiveInspectResult {
    if !is_zip_magic(bytes) {
        return ArchiveInspectResult::NotZip;
    }

    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return ArchiveInspectResult::NotZip;
    };

    // Detect overlapping compressed streams (classic zip-bomb amplification trick)
    if let Ok(true) = archive.has_overlapping_files() {
        return ArchiveInspectResult::ZipBombSuspected(
            "Overlapping compressed streams detected (zip-bomb amplification)".into(),
        );
    }

    let count = archive.len().min(MAX_ZIP_ENTRIES);
    let mut entries = Vec::new();
    let mut total_read: u64 = 0;

    for i in 0..count {
        let Ok(file) = archive.by_index(i) else {
            continue;
        };
        if file.is_dir() {
            continue;
        }

        let inner_name = file.name().to_string();
        // Reject pathological declared size ratios before reading
        let declared = file.size();
        if declared > MAX_ENTRY_BYTES * 4 && bytes.len() < 1024 * 1024 {
            return ArchiveInspectResult::ZipBombSuspected(format!(
                "Extreme compression ratio on entry '{inner_name}' (declared {declared} bytes)"
            ));
        }

        let remaining_budget = MAX_TOTAL_ARCHIVE_BYTES.saturating_sub(total_read);
        if remaining_budget == 0 {
            break;
        }

        let entry_cap = MAX_ENTRY_BYTES.min(remaining_budget);
        let mut buf = Vec::new();
        let mut limited = file.take(entry_cap.saturating_add(1));
        if limited.read_to_end(&mut buf).is_err() {
            continue;
        }

        if (buf.len() as u64) > entry_cap {
            // Entry exceeded cap; truncate safely and stop reading more if archive budget exhausted
            buf.truncate(usize::try_from(entry_cap).unwrap_or(0));
            total_read = total_read.saturating_add(buf.len() as u64);
            entries.push(ArchiveEntry {
                inner_name,
                bytes: buf,
            });
            if total_read >= MAX_TOTAL_ARCHIVE_BYTES {
                break;
            }
            continue;
        }

        total_read = total_read.saturating_add(buf.len() as u64);
        entries.push(ArchiveEntry {
            inner_name,
            bytes: buf,
        });
    }

    ArchiveInspectResult::Entries(entries)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn extracts_zip_entries_in_memory_safely() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            w.start_file("nested/payload.sh", opts).expect("start");
            w.write_all(b"#!/bin/sh\necho hi\n").expect("write");
            w.finish().expect("finish");
        }

        let res = inspect_zip_in_memory(buf.get_ref());
        assert!(matches!(res, ArchiveInspectResult::Entries(_)));
        if let ArchiveInspectResult::Entries(entries) = res {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].inner_name, "nested/payload.sh");
            assert_eq!(entries[0].bytes, b"#!/bin/sh\necho hi\n");
        }
    }
}
