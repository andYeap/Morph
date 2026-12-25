use crc32fast::Hasher as Crc32Hasher;
use flate2::read::DeflateDecoder;
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_ALIGNMENT: u64 = 4;
pub const SO_ALIGNMENT: u64 = 16_384; // 16 KiB Android page-size requirement

const LFH_SIGNATURE: u32 = 0x0403_4b50;
const CDH_SIGNATURE: u32 = 0x0201_4b50;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;
const STREAM_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug)]
pub enum RepackError {
    Io(io::Error),
    InvalidZip(String),
    UnsafeEntryPath(String),
    UnsupportedCompression(String, u16),
}

impl fmt::Display for RepackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RepackError::Io(e) => write!(f, "I/O error: {e}"),
            RepackError::InvalidZip(msg) => write!(f, "Invalid ZIP/APK archive: {msg}"),
            RepackError::UnsafeEntryPath(p) => write!(f, "Unsafe ZIP entry path rejected: {p}"),
            RepackError::UnsupportedCompression(name, m) => {
                write!(f, "Unsupported ZIP compression method {m} for entry '{name}'")
            }
        }
    }
}

impl std::error::Error for RepackError {}

impl From<io::Error> for RepackError {
    fn from(value: io::Error) -> Self {
        RepackError::Io(value)
    }
}

#[derive(Debug, Clone)]
pub struct RepackSummary {
    pub entry_count: usize,
    pub so_aligned_count: usize,
    pub stripped_signature_entries: usize,
    pub output_size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SoEntryAlignment {
    pub name: String,
    pub data_offset: u64,
    pub size_bytes: u64,
    pub stored: bool,
    pub aligned_16k: bool,
}

#[derive(Debug, Clone)]
pub struct AlignmentReport {
    pub aligned: bool,
    pub total_entries: usize,
    pub uncompressed_entries: usize,
    pub so_entries: Vec<SoEntryAlignment>,
    pub violations: Vec<String>,
}

#[derive(Debug, Clone)]
struct CdEntry {
    name: String,
    method: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    lfh_offset: u64,
    external_attrs: u32,
}

struct WrittenEntry {
    name: Vec<u8>,
    method: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    lfh_offset: u32,
    external_attrs: u32,
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn validate_entry_path(name: &str) -> Result<(), RepackError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\0')
        || name.contains('\\')
    {
        return Err(RepackError::UnsafeEntryPath(name.to_string()));
    }
    for segment in name.split('/') {
        if segment == ".." {
            return Err(RepackError::UnsafeEntryPath(name.to_string()));
        }
    }
    Ok(())
}

fn is_signature_entry(name: &str) -> bool {
    if !name.starts_with("META-INF/") {
        return false;
    }
    let rest = &name["META-INF/".len()..];
    if rest.contains('/') {
        return false;
    }
    rest == "MANIFEST.MF"
        || rest.ends_with(".SF")
        || rest.ends_with(".RSA")
        || rest.ends_with(".DSA")
        || rest.ends_with(".EC")
        || rest.starts_with("SIG-")
}

fn is_shared_object(name: &str) -> bool {
    name.ends_with(".so")
}

fn find_eocd(file: &mut File, file_len: u64) -> Result<(u64, u64, u16), RepackError> {
    if file_len < 22 {
        return Err(RepackError::InvalidZip("File shorter than minimum EOCD size".into()));
    }
    let search_len = file_len.min(65_535 + 22) as usize;
    let search_start = file_len - search_len as u64;
    file.seek(SeekFrom::Start(search_start))?;
    let mut tail = vec![0u8; search_len];
    file.read_exact(&mut tail)?;

    for i in (0..=search_len - 22).rev() {
        if read_u32_le(&tail, i) == EOCD_SIGNATURE {
            let comment_len = read_u16_le(&tail, i + 20) as usize;
            if i + 22 + comment_len == search_len {
                let entry_count = read_u16_le(&tail, i + 10);
                let cd_size = read_u32_le(&tail, i + 12) as u64;
                let cd_offset = read_u32_le(&tail, i + 16) as u64;
                if cd_offset
                    .checked_add(cd_size)
                    .is_none_or(|end| end > search_start + i as u64)
                {
                    return Err(RepackError::InvalidZip(
                        "Central Directory exceeds file bounds".into(),
                    ));
                }
                return Ok((cd_offset, cd_size, entry_count));
            }
        }
    }
    Err(RepackError::InvalidZip("EOCD signature not found".into()))
}

fn read_central_directory(file: &mut File) -> Result<Vec<CdEntry>, RepackError> {
    let file_len = file.metadata()?.len();
    let (cd_offset, cd_size, expected_count) = find_eocd(file, file_len)?;

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd_buf)?;

    let mut entries = Vec::with_capacity(expected_count as usize);
    let mut pos = 0usize;
    while pos < cd_buf.len() {
        if pos + 46 > cd_buf.len() {
            return Err(RepackError::InvalidZip("Truncated Central Directory header".into()));
        }
        if read_u32_le(&cd_buf, pos) != CDH_SIGNATURE {
            return Err(RepackError::InvalidZip("Invalid Central Directory signature".into()));
        }
        let method = read_u16_le(&cd_buf, pos + 10);
        let mod_time = read_u16_le(&cd_buf, pos + 12);
        let mod_date = read_u16_le(&cd_buf, pos + 14);
        let crc32 = read_u32_le(&cd_buf, pos + 16);
        let comp_size = read_u32_le(&cd_buf, pos + 20) as u64;
        let uncomp_size = read_u32_le(&cd_buf, pos + 24) as u64;
        let name_len = read_u16_le(&cd_buf, pos + 28) as usize;
        let extra_len = read_u16_le(&cd_buf, pos + 30) as usize;
        let comment_len = read_u16_le(&cd_buf, pos + 32) as usize;
        let external_attrs = read_u32_le(&cd_buf, pos + 38);
        let lfh_offset = read_u32_le(&cd_buf, pos + 42) as u64;

        let header_end = pos + 46 + name_len + extra_len + comment_len;
        if header_end > cd_buf.len() {
            return Err(RepackError::InvalidZip("Truncated Central Directory variable fields".into()));
        }
        let name = String::from_utf8(cd_buf[pos + 46..pos + 46 + name_len].to_vec())
            .map_err(|_| RepackError::InvalidZip("Non-UTF8 ZIP entry name".into()))?;

        entries.push(CdEntry {
            name,
            method,
            mod_time,
            mod_date,
            crc32,
            comp_size,
            uncomp_size,
            lfh_offset,
            external_attrs,
        });
        pos = header_end;
    }

    Ok(entries)
}

fn locate_entry_data_offset(file: &mut File, lfh_offset: u64) -> Result<u64, RepackError> {
    file.seek(SeekFrom::Start(lfh_offset))?;
    let mut lfh = [0u8; 30];
    file.read_exact(&mut lfh)?;
    if read_u32_le(&lfh, 0) != LFH_SIGNATURE {
        return Err(RepackError::InvalidZip(format!(
            "Invalid Local File Header signature at offset {lfh_offset}"
        )));
    }
    let name_len = read_u16_le(&lfh, 26) as u64;
    let extra_len = read_u16_le(&lfh, 28) as u64;
    Ok(lfh_offset + 30 + name_len + extra_len)
}

fn copy_exact_streaming<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Unexpected EOF while streaming ZIP entry",
            ));
        }
        writer.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

/// Repack an APK/ZIP stream-wise with 4-byte alignment for general STORED entries
/// and 16 KiB (16384-byte) STORED alignment for `.so` native libraries.
pub fn repack_apk(
    input_path: &Path,
    output_path: &Path,
    strip_signatures: bool,
) -> Result<RepackSummary, RepackError> {
    let mut input = File::open(input_path)?;
    let cd_entries = read_central_directory(&mut input)?;

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_path = temp_output_path(output_path);
    let result = write_repacked_apk(&mut input, &cd_entries, &tmp_path, strip_signatures);
    match result {
        Ok(summary) => {
            fs::rename(&tmp_path, output_path)?;
            Ok(summary)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

fn temp_output_path(output_path: &Path) -> PathBuf {
    let mut os = output_path.as_os_str().to_os_string();
    let pid = std::process::id();
    os.push(format!(".morph-repack-{pid}.tmp"));
    PathBuf::from(os)
}

fn write_repacked_apk(
    input: &mut File,
    cd_entries: &[CdEntry],
    tmp_output: &Path,
    strip_signatures: bool,
) -> Result<RepackSummary, RepackError> {
    let mut out = File::create(tmp_output)?;
    let mut written_entries: Vec<WrittenEntry> = Vec::with_capacity(cd_entries.len());
    let mut seen_names: HashSet<String> = HashSet::with_capacity(cd_entries.len());
    let mut buf = vec![0u8; STREAM_BUF_SIZE];

    let mut so_aligned_count = 0usize;
    let mut stripped_signature_entries = 0usize;
    let mut cursor: u64 = 0;

    for entry in cd_entries {
        validate_entry_path(&entry.name)?;

        if strip_signatures && is_signature_entry(&entry.name) {
            stripped_signature_entries += 1;
            continue;
        }
        if !seen_names.insert(entry.name.clone()) {
            return Err(RepackError::InvalidZip(format!(
                "Duplicate ZIP entry name: {}",
                entry.name
            )));
        }

        if entry.method != METHOD_STORED && entry.method != METHOD_DEFLATED {
            return Err(RepackError::UnsupportedCompression(
                entry.name.clone(),
                entry.method,
            ));
        }

        let is_dir = entry.name.ends_with('/');
        let is_so = !is_dir && is_shared_object(&entry.name);
        let out_method = if is_so { METHOD_STORED } else { entry.method };

        let alignment = if is_so {
            SO_ALIGNMENT
        } else if out_method == METHOD_STORED && !is_dir {
            DEFAULT_ALIGNMENT
        } else {
            1
        };

        let name_bytes = entry.name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(RepackError::InvalidZip("Entry filename exceeds 65535 bytes".into()));
        }

        let lfh_offset = cursor;
        let base_data_offset = lfh_offset + 30 + name_bytes.len() as u64;
        let pad_len = if alignment > 1 {
            ((alignment - (base_data_offset % alignment)) % alignment) as usize
        } else {
            0
        };
        if pad_len > u16::MAX as usize {
            return Err(RepackError::InvalidZip("Alignment padding exceeds u16 extra length".into()));
        }

        let in_data_offset = locate_entry_data_offset(input, entry.lfh_offset)?;
        input.seek(SeekFrom::Start(in_data_offset))?;

        // Write Local File Header (placeholder crc/sizes when inflating .so streamingly)
        let needs_inflate = is_so && entry.method == METHOD_DEFLATED;
        let initial_crc = if needs_inflate { 0 } else { entry.crc32 };
        let initial_comp = if needs_inflate { 0 } else { entry.comp_size as u32 };
        let initial_uncomp = if needs_inflate { 0 } else { entry.uncomp_size as u32 };

        write_lfh(
            &mut out,
            out_method,
            entry.mod_time,
            entry.mod_date,
            initial_crc,
            initial_comp,
            initial_uncomp,
            name_bytes,
            pad_len as u16,
        )?;
        cursor += 30 + name_bytes.len() as u64 + pad_len as u64;

        let (final_crc, final_comp_size, final_uncomp_size) = if needs_inflate {
            let mut limited = input.take(entry.comp_size);
            let mut decoder = DeflateDecoder::new(&mut limited);
            let mut hasher = Crc32Hasher::new();
            let mut total_written: u64 = 0;

            loop {
                let n = decoder.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                total_written += n as u64;
            }
            let crc = hasher.finalize();
            let end_pos = cursor + total_written;

            // Patch LFH crc32, comp_size, uncomp_size in place
            let size_u32 = u32::try_from(total_written)
                .map_err(|_| RepackError::InvalidZip("Entry exceeds 4 GiB ZIP32 limit".into()))?;
            out.seek(SeekFrom::Start(lfh_offset + 14))?;
            out.write_all(&crc.to_le_bytes())?;
            out.write_all(&size_u32.to_le_bytes())?;
            out.write_all(&size_u32.to_le_bytes())?;
            out.seek(SeekFrom::Start(end_pos))?;

            cursor = end_pos;
            (crc, size_u32, size_u32)
        } else {
            copy_exact_streaming(input, &mut out, entry.comp_size, &mut buf)?;
            cursor += entry.comp_size;
            let comp_u32 = u32::try_from(entry.comp_size)
                .map_err(|_| RepackError::InvalidZip("Entry exceeds 4 GiB ZIP32 limit".into()))?;
            let uncomp_u32 = u32::try_from(entry.uncomp_size)
                .map_err(|_| RepackError::InvalidZip("Entry exceeds 4 GiB ZIP32 limit".into()))?;
            (entry.crc32, comp_u32, uncomp_u32)
        };

        if is_so {
            so_aligned_count += 1;
        }

        let lfh_offset_u32 = u32::try_from(lfh_offset)
            .map_err(|_| RepackError::InvalidZip("Archive exceeds 4 GiB ZIP32 limit".into()))?;

        written_entries.push(WrittenEntry {
            name: name_bytes.to_vec(),
            method: out_method,
            mod_time: entry.mod_time,
            mod_date: entry.mod_date,
            crc32: final_crc,
            comp_size: final_comp_size,
            uncomp_size: final_uncomp_size,
            lfh_offset: lfh_offset_u32,
            external_attrs: entry.external_attrs,
        });
    }

    let cd_start = cursor;
    for item in &written_entries {
        write_cdh(&mut out, item)?;
        cursor += 46 + item.name.len() as u64;
    }
    let cd_size = cursor - cd_start;

    let count_u16 = u16::try_from(written_entries.len())
        .map_err(|_| RepackError::InvalidZip("Too many ZIP entries (>65535)".into()))?;
    let cd_size_u32 = u32::try_from(cd_size)
        .map_err(|_| RepackError::InvalidZip("Central Directory exceeds 4 GiB".into()))?;
    let cd_start_u32 = u32::try_from(cd_start)
        .map_err(|_| RepackError::InvalidZip("Central Directory offset exceeds 4 GiB".into()))?;

    write_eocd(&mut out, count_u16, cd_size_u32, cd_start_u32)?;
    cursor += 22;
    out.flush()?;
    out.sync_all()?;

    Ok(RepackSummary {
        entry_count: written_entries.len(),
        so_aligned_count,
        stripped_signature_entries,
        output_size_bytes: cursor,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_lfh<W: Write>(
    w: &mut W,
    method: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    name: &[u8],
    pad_len: u16,
) -> io::Result<()> {
    let mut header = [0u8; 30];
    header[0..4].copy_from_slice(&LFH_SIGNATURE.to_le_bytes());
    header[4..6].copy_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
    header[6..8].copy_from_slice(&0u16.to_le_bytes()); // flags
    header[8..10].copy_from_slice(&method.to_le_bytes());
    header[10..12].copy_from_slice(&mod_time.to_le_bytes());
    header[12..14].copy_from_slice(&mod_date.to_le_bytes());
    header[14..18].copy_from_slice(&crc32.to_le_bytes());
    header[18..22].copy_from_slice(&comp_size.to_le_bytes());
    header[22..26].copy_from_slice(&uncomp_size.to_le_bytes());
    header[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
    header[28..30].copy_from_slice(&pad_len.to_le_bytes());

    w.write_all(&header)?;
    w.write_all(name)?;
    if pad_len > 0 {
        const ZEROS: [u8; 4096] = [0u8; 4096];
        let mut remaining = pad_len as usize;
        while remaining > 0 {
            let chunk = remaining.min(ZEROS.len());
            w.write_all(&ZEROS[..chunk])?;
            remaining -= chunk;
        }
    }
    Ok(())
}

fn write_cdh<W: Write>(w: &mut W, entry: &WrittenEntry) -> io::Result<()> {
    let mut header = [0u8; 46];
    header[0..4].copy_from_slice(&CDH_SIGNATURE.to_le_bytes());
    header[4..6].copy_from_slice(&20u16.to_le_bytes()); // version made by
    header[6..8].copy_from_slice(&20u16.to_le_bytes()); // version needed
    header[8..10].copy_from_slice(&0u16.to_le_bytes()); // flags
    header[10..12].copy_from_slice(&entry.method.to_le_bytes());
    header[12..14].copy_from_slice(&entry.mod_time.to_le_bytes());
    header[14..16].copy_from_slice(&entry.mod_date.to_le_bytes());
    header[16..20].copy_from_slice(&entry.crc32.to_le_bytes());
    header[20..24].copy_from_slice(&entry.comp_size.to_le_bytes());
    header[24..28].copy_from_slice(&entry.uncomp_size.to_le_bytes());
    header[28..30].copy_from_slice(&(entry.name.len() as u16).to_le_bytes());
    header[30..32].copy_from_slice(&0u16.to_le_bytes()); // extra len
    header[32..34].copy_from_slice(&0u16.to_le_bytes()); // comment len
    header[34..36].copy_from_slice(&0u16.to_le_bytes()); // disk number
    header[36..38].copy_from_slice(&0u16.to_le_bytes()); // internal attrs
    header[38..42].copy_from_slice(&entry.external_attrs.to_le_bytes());
    header[42..46].copy_from_slice(&entry.lfh_offset.to_le_bytes());

    w.write_all(&header)?;
    w.write_all(&entry.name)?;
    Ok(())
}

fn write_eocd<W: Write>(
    w: &mut W,
    entry_count: u16,
    cd_size: u32,
    cd_offset: u32,
) -> io::Result<()> {
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&EOCD_SIGNATURE.to_le_bytes());
    eocd[4..6].copy_from_slice(&0u16.to_le_bytes());
    eocd[6..8].copy_from_slice(&0u16.to_le_bytes());
    eocd[8..10].copy_from_slice(&entry_count.to_le_bytes());
    eocd[10..12].copy_from_slice(&entry_count.to_le_bytes());
    eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
    eocd[20..22].copy_from_slice(&0u16.to_le_bytes());
    w.write_all(&eocd)
}

/// Verify that an APK (signed or unsigned) satisfies 4-byte default alignment for STORED entries
/// and 16 KiB (16384-byte) STORED alignment for all `.so` entries.
pub fn verify_apk_alignment(apk_path: &Path) -> Result<AlignmentReport, RepackError> {
    let mut file = File::open(apk_path)?;
    let cd_entries = read_central_directory(&mut file)?;

    let mut uncompressed_entries = 0usize;
    let mut so_entries = Vec::new();
    let mut violations = Vec::new();

    for entry in &cd_entries {
        if entry.name.ends_with('/') {
            continue;
        }
        let data_offset = locate_entry_data_offset(&mut file, entry.lfh_offset)?;
        let is_stored = entry.method == METHOD_STORED;
        if is_stored {
            uncompressed_entries += 1;
        }

        if is_shared_object(&entry.name) {
            let aligned_16k = is_stored && (data_offset % SO_ALIGNMENT == 0);
            if !is_stored {
                violations.push(format!(
                    "{}: .so entry must be STORED (uncompressed), found method {}",
                    entry.name, entry.method
                ));
            } else if data_offset % SO_ALIGNMENT != 0 {
                violations.push(format!(
                    "{}: .so data offset {} is not 16 KiB aligned (mod 16384 = {})",
                    entry.name,
                    data_offset,
                    data_offset % SO_ALIGNMENT
                ));
            }
            so_entries.push(SoEntryAlignment {
                name: entry.name.clone(),
                data_offset,
                size_bytes: entry.uncomp_size,
                stored: is_stored,
                aligned_16k,
            });
        } else if is_stored && data_offset % DEFAULT_ALIGNMENT != 0 {
            violations.push(format!(
                "{}: STORED entry data offset {} is not 4-byte aligned (mod 4 = {})",
                entry.name,
                data_offset,
                data_offset % DEFAULT_ALIGNMENT
            ));
        }
    }

    Ok(AlignmentReport {
        aligned: violations.is_empty(),
        total_entries: cd_entries.len(),
        uncompressed_entries,
        so_entries,
        violations,
    })
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn format_repack_summary_json(summary: &RepackSummary) -> String {
    format!(
        "{{\"entryCount\":{},\"soAlignedCount\":{},\"strippedSignatureEntries\":{},\"outputSizeBytes\":{}}}",
        summary.entry_count,
        summary.so_aligned_count,
        summary.stripped_signature_entries,
        summary.output_size_bytes
    )
}

pub fn format_alignment_report_json(report: &AlignmentReport) -> String {
    let so_json: Vec<String> = report
        .so_entries
        .iter()
        .map(|s| {
            format!(
                "{{\"name\":\"{}\",\"dataOffset\":{},\"sizeBytes\":{},\"stored\":{},\"aligned16k\":{}}}",
                escape_json(&s.name),
                s.data_offset,
                s.size_bytes,
                s.stored,
                s.aligned_16k
            )
        })
        .collect();
    let viol_json: Vec<String> = report
        .violations
        .iter()
        .map(|v| format!("\"{}\"", escape_json(v)))
        .collect();

    format!(
        "{{\"aligned\":{},\"totalEntries\":{},\"uncompressedEntries\":{},\"soEntries\":[{}],\"violations\":[{}]}}",
        report.aligned,
        report.total_entries,
        report.uncompressed_entries,
        so_json.join(","),
        viol_json.join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "morph-repack-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_test_zip(path: &Path, entries: &[(&str, &[u8], bool)]) {
        let mut f = File::create(path).unwrap();
        let mut written = Vec::new();
        let mut cursor: u64 = 0;

        for (name, data, deflate) in entries {
            let mut hasher = Crc32Hasher::new();
            hasher.update(data);
            let crc = hasher.finalize();

            let (method, payload) = if *deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                (METHOD_DEFLATED, enc.finish().unwrap())
            } else {
                (METHOD_STORED, data.to_vec())
            };

            let lfh_offset = cursor as u32;
            write_lfh(
                &mut f,
                method,
                0,
                0,
                crc,
                payload.len() as u32,
                data.len() as u32,
                name.as_bytes(),
                0,
            )
            .unwrap();
            f.write_all(&payload).unwrap();
            cursor += 30 + name.len() as u64 + payload.len() as u64;

            written.push(WrittenEntry {
                name: name.as_bytes().to_vec(),
                method,
                mod_time: 0,
                mod_date: 0,
                crc32: crc,
                comp_size: payload.len() as u32,
                uncomp_size: data.len() as u32,
                lfh_offset,
                external_attrs: 0,
            });
        }

        let cd_start = cursor as u32;
        for item in &written {
            write_cdh(&mut f, item).unwrap();
            cursor += 46 + item.name.len() as u64;
        }
        let cd_size = (cursor as u32) - cd_start;
        write_eocd(&mut f, written.len() as u16, cd_size, cd_start).unwrap();
    }

    fn read_stored_entry_bytes(zip_path: &Path, entry_name: &str) -> Vec<u8> {
        let mut f = File::open(zip_path).unwrap();
        let entries = read_central_directory(&mut f).unwrap();
        let target = entries.into_iter().find(|e| e.name == entry_name).unwrap();
        assert_eq!(target.method, METHOD_STORED);
        let offset = locate_entry_data_offset(&mut f, target.lfh_offset).unwrap();
        f.seek(SeekFrom::Start(offset)).unwrap();
        let mut out = vec![0u8; target.uncomp_size as usize];
        f.read_exact(&mut out).unwrap();
        out
    }

    #[test]
    fn repacks_apk_with_16kib_so_alignment_and_4byte_stored_alignment() {
        let dir = temp_dir("align");
        let input = dir.join("unaligned.apk");
        let output = dir.join("aligned.apk");

        let dummy_so_arm64 = b"\x7fELF\x02\x01\x01\x00dummy-arm64-native-payload-for-16k-test";
        let dummy_so_x86_64 = b"\x7fELF\x02\x01\x01\x00dummy-x86_64-native-payload";
        let arsc_bytes = b"ARSC-UNALIGNED-PAYLOAD";

        write_test_zip(
            &input,
            &[
                ("a.txt", b"1", false), // forces unaligned offset for following entries
                ("resources.arsc", arsc_bytes, false),
                ("AndroidManifest.xml", b"<manifest/>", true),
                ("lib/arm64-v8a/libdummy.so", dummy_so_arm64, true), // deflated .so -> must become STORED + 16 KiB
                ("lib/x86_64/libsecond.so", dummy_so_x86_64, false), // stored unaligned .so -> must become 16 KiB
                ("META-INF/CERT.SF", b"old-sf", true),
                ("META-INF/CERT.RSA", b"old-rsa", true),
            ],
        );

        let before = verify_apk_alignment(&input).unwrap();
        assert!(!before.aligned, "Input APK should fail alignment check");
        assert!(before.violations.len() >= 2, "Expected .so violations: {:?}", before.violations);

        let summary = repack_apk(&input, &output, true).unwrap();
        assert_eq!(summary.entry_count, 5);
        assert_eq!(summary.so_aligned_count, 2);
        assert_eq!(summary.stripped_signature_entries, 2);

        let after = verify_apk_alignment(&output).unwrap();
        assert!(
            after.aligned,
            "Repacked APK must pass alignment check, violations: {:?}",
            after.violations
        );
        assert_eq!(after.so_entries.len(), 2);
        for so in &after.so_entries {
            assert!(so.stored, "{} must be STORED", so.name);
            assert!(so.aligned_16k, "{} must be 16 KiB aligned", so.name);
            assert_eq!(so.data_offset % SO_ALIGNMENT, 0);
        }

        // Verify byte-exact content preservation after inflating .so
        assert_eq!(
            read_stored_entry_bytes(&output, "lib/arm64-v8a/libdummy.so"),
            dummy_so_arm64
        );
        assert_eq!(
            read_stored_entry_bytes(&output, "lib/x86_64/libsecond.so"),
            dummy_so_x86_64
        );
        assert_eq!(read_stored_entry_bytes(&output, "resources.arsc"), arsc_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zip_slip_paths_during_repack() {
        let dir = temp_dir("zipslip");
        let input = dir.join("evil.apk");
        let output = dir.join("out.apk");

        write_test_zip(&input, &[("../evil.so", b"bad", false)]);

        let err = repack_apk(&input, &output, false).unwrap_err();
        assert!(matches!(err, RepackError::UnsafeEntryPath(_)));
        assert!(!output.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
