use base64ct::{Base64, Encoding};
use crate::json::escape_json;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use flate2::read::DeflateDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub const SIGNATURE_PREFIX: &str = "MorphSig1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_entry_uncompressed_bytes: u64,
    pub max_total_uncompressed_bytes: u64,
    pub max_compression_ratio: u64,
    pub ratio_check_min_uncompressed_bytes: u64,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: 2_048,
            max_entry_uncompressed_bytes: 32 * 1024 * 1024,
            max_total_uncompressed_bytes: 64 * 1024 * 1024,
            max_compression_ratio: 100,
            ratio_check_min_uncompressed_bytes: 4_096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    Verified,
    UnsignedDevOverride,
}

impl SignatureStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureStatus::Verified => "VERIFIED",
            SignatureStatus::UnsignedDevOverride => "UNSIGNED_DEV_OVERRIDE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundleReport {
    pub signature_status: SignatureStatus,
    pub signer_public_key_hex: Option<String>,
    pub signer_fingerprint_sha256: Option<String>,
    pub archive_digest_sha256: String,
    pub entry_count: usize,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub entries: Vec<String>,
}

impl VerifiedBundleReport {
    pub fn to_json(&self) -> String {
        let pub_json = match &self.signer_public_key_hex {
            Some(v) => format!("\"{}\"", escape_json(v)),
            None => "null".to_string(),
        };
        let fp_json = match &self.signer_fingerprint_sha256 {
            Some(v) => format!("\"{}\"", escape_json(v)),
            None => "null".to_string(),
        };
        let entries_json: Vec<String> = self
            .entries
            .iter()
            .map(|e| format!("\"{}\"", escape_json(e)))
            .collect();
        format!(
            "{{\"signatureStatus\":\"{}\",\"signerPublicKeyHex\":{},\"signerFingerprintSha256\":{},\"archiveDigestSha256\":\"{}\",\"entryCount\":{},\"totalCompressedBytes\":{},\"totalUncompressedBytes\":{},\"entries\":[{}]}}",
            self.signature_status.as_str(),
            pub_json,
            fp_json,
            escape_json(&self.archive_digest_sha256),
            self.entry_count,
            self.total_compressed_bytes,
            self.total_uncompressed_bytes,
            entries_json.join(",")
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BundleGuardError {
    IoFailure(String),
    InvalidArchive(String),
    UnsignedBundle,
    InvalidSignature(String),
    UntrustedSigner(String),
    PathTraversal(String),
    NullByteInEntryName(String),
    SymlinkRejected(String),
    DuplicateEntry(String),
    TooManyEntries { count: usize, limit: usize },
    ZipBombDetected(String),
}

impl std::fmt::Display for BundleGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BundleGuardError::IoFailure(msg) => write!(f, "Bundle I/O failure: {msg}"),
            BundleGuardError::InvalidArchive(msg) => write!(f, "Invalid Patch Bundle ZIP archive: {msg}"),
            BundleGuardError::UnsignedBundle => {
                write!(f, "Patch Bundle is unsigned; refusing to load without explicit Developer override")
            }
            BundleGuardError::InvalidSignature(msg) => {
                write!(f, "Patch Bundle Ed25519 signature verification failed: {msg}")
            }
            BundleGuardError::UntrustedSigner(fp) => {
                write!(f, "Patch Bundle signer is not in Trusted Keyring (sha256={fp})")
            }
            BundleGuardError::PathTraversal(name) => {
                write!(f, "Rejected unsafe ZIP entry path traversal: {name}")
            }
            BundleGuardError::NullByteInEntryName(name) => {
                write!(f, "Rejected ZIP entry containing null byte: {name}")
            }
            BundleGuardError::SymlinkRejected(name) => {
                write!(f, "Rejected forbidden symlink or special Unix file in ZIP: {name}")
            }
            BundleGuardError::DuplicateEntry(name) => {
                write!(f, "Rejected duplicate ZIP entry name: {name}")
            }
            BundleGuardError::TooManyEntries { count, limit } => {
                write!(f, "ZIP entry count {count} exceeds maximum allowed limit {limit}")
            }
            BundleGuardError::ZipBombDetected(msg) => {
                write!(f, "Potential zip-bomb rejected before extraction: {msg}")
            }
        }
    }
}

impl std::error::Error for BundleGuardError {}

const EOCD_SIG: u32 = 0x0605_4b50;
const CD_HEADER_SIG: u32 = 0x0201_4b50;
const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const EOCD_MIN_LEN: usize = 22;
const MAX_ZIP_COMMENT_LEN: usize = 65_535;

struct EocdInfo<'a> {
    eocd_offset: usize,
    total_entries: usize,
    cd_size: usize,
    cd_offset: usize,
    comment: &'a [u8],
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, BundleGuardError> {
    let slice = data
        .get(offset..offset + 2)
        .ok_or_else(|| BundleGuardError::InvalidArchive("truncated u16 field".into()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, BundleGuardError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| BundleGuardError::InvalidArchive("truncated u32 field".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn find_eocd(data: &[u8]) -> Result<EocdInfo<'_>, BundleGuardError> {
    if data.len() < EOCD_MIN_LEN {
        return Err(BundleGuardError::InvalidArchive(
            "archive smaller than ZIP EOCD minimum (22 bytes)".into(),
        ));
    }

    let min_pos = data.len().saturating_sub(EOCD_MIN_LEN + MAX_ZIP_COMMENT_LEN);
    let mut found_pos = None;
    for pos in (min_pos..=data.len() - EOCD_MIN_LEN).rev() {
        if read_u32_le(data, pos)? == EOCD_SIG {
            let comment_len = read_u16_le(data, pos + 20)? as usize;
            if pos + EOCD_MIN_LEN + comment_len == data.len() {
                found_pos = Some((pos, comment_len));
                break;
            }
        }
    }

    let (pos, comment_len) = found_pos.ok_or_else(|| {
        BundleGuardError::InvalidArchive("missing valid ZIP End of Central Directory record".into())
    })?;

    let disk_number = read_u16_le(data, pos + 4)?;
    let cd_start_disk = read_u16_le(data, pos + 6)?;
    let entries_on_disk = read_u16_le(data, pos + 8)?;
    let total_entries = read_u16_le(data, pos + 10)?;
    let cd_size = read_u32_le(data, pos + 12)?;
    let cd_offset = read_u32_le(data, pos + 16)?;

    if disk_number != 0 || cd_start_disk != 0 || entries_on_disk != total_entries {
        return Err(BundleGuardError::InvalidArchive(
            "multi-disk ZIP archives are not permitted for Patch Bundles".into(),
        ));
    }
    if total_entries == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
        return Err(BundleGuardError::InvalidArchive(
            "ZIP64 archives are not permitted for Patch Bundles".into(),
        ));
    }

    let cd_offset_usize = cd_offset as usize;
    let cd_size_usize = cd_size as usize;
    let cd_end = cd_offset_usize
        .checked_add(cd_size_usize)
        .ok_or_else(|| BundleGuardError::InvalidArchive("central directory offset overflow".into()))?;
    if cd_end != pos {
        return Err(BundleGuardError::InvalidArchive(
            "central directory does not end cleanly at EOCD offset".into(),
        ));
    }

    let comment = &data[pos + EOCD_MIN_LEN..pos + EOCD_MIN_LEN + comment_len];
    Ok(EocdInfo {
        eocd_offset: pos,
        total_entries: total_entries as usize,
        cd_size: cd_size_usize,
        cd_offset: cd_offset_usize,
        comment,
    })
}

fn archive_digest_without_comment(data: &[u8], eocd_offset: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(&data[..eocd_offset + 20]);
    hasher.update([0u8, 0u8]);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    to_hex(&digest)
}

pub fn sign_patch_bundle_bytes(
    archive_bytes: &[u8],
    secret_seed: &[u8; 32],
) -> Result<Vec<u8>, BundleGuardError> {
    let eocd = find_eocd(archive_bytes)?;
    // Validate ZIP structure before signing so we never sign a malformed/unsafe archive
    validate_zip_entries(archive_bytes, &eocd, &ZipLimits::default())?;

    let digest = archive_digest_without_comment(archive_bytes, eocd.eocd_offset);
    let signing_key = SigningKey::from_bytes(secret_seed);
    let verifying_key = signing_key.verifying_key();
    let signature = signing_key.sign(&digest);

    let pub_b64 = Base64::encode_string(verifying_key.as_bytes());
    let sig_b64 = Base64::encode_string(&signature.to_bytes());
    let comment = format!("{SIGNATURE_PREFIX} {pub_b64} {sig_b64}");
    let comment_bytes = comment.as_bytes();
    if comment_bytes.len() > MAX_ZIP_COMMENT_LEN {
        return Err(BundleGuardError::InvalidArchive(
            "signature comment exceeds ZIP maximum length".into(),
        ));
    }

    let mut out = Vec::with_capacity(eocd.eocd_offset + EOCD_MIN_LEN + comment_bytes.len());
    out.extend_from_slice(&archive_bytes[..eocd.eocd_offset + 20]);
    out.extend_from_slice(&(comment_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(comment_bytes);
    Ok(out)
}

pub fn sign_patch_bundle_file(
    path: &Path,
    secret_seed: &[u8; 32],
) -> Result<String, BundleGuardError> {
    let raw = fs::read(path).map_err(|e| BundleGuardError::IoFailure(e.to_string()))?;
    let signed = sign_patch_bundle_bytes(&raw, secret_seed)?;
    let eocd = find_eocd(&signed)?;
    let digest = archive_digest_without_comment(&signed, eocd.eocd_offset);

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bundle.mrp");
    let mut nonce = [0u8; 8];
    let _ = getrandom::getrandom(&mut nonce);
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", to_hex(&nonce)));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(&signed)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(BundleGuardError::IoFailure(e.to_string()));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BundleGuardError::IoFailure(e.to_string()));
    }

    Ok(to_hex(&digest))
}

fn verify_comment_signature(
    comment: &[u8],
    archive_digest: &[u8; 32],
    trusted_public_keys: &[[u8; 32]],
    allow_unsigned_dev: bool,
) -> Result<(SignatureStatus, Option<String>, Option<String>), BundleGuardError> {
    if comment.is_empty() {
        return if allow_unsigned_dev {
            Ok((SignatureStatus::UnsignedDevOverride, None, None))
        } else {
            Err(BundleGuardError::UnsignedBundle)
        };
    }

    let comment_str = match std::str::from_utf8(comment) {
        Ok(s) => s.trim(),
        Err(_) => {
            return if allow_unsigned_dev {
                Ok((SignatureStatus::UnsignedDevOverride, None, None))
            } else {
                Err(BundleGuardError::UnsignedBundle)
            };
        }
    };

    if !comment_str.starts_with(SIGNATURE_PREFIX) {
        return if allow_unsigned_dev {
            Ok((SignatureStatus::UnsignedDevOverride, None, None))
        } else {
            Err(BundleGuardError::UnsignedBundle)
        };
    }

    let parts: Vec<&str> = comment_str.split_whitespace().collect();
    if parts.len() != 3 || parts[0] != SIGNATURE_PREFIX {
        return Err(BundleGuardError::InvalidSignature(
            "malformed MorphSig1 header in ZIP comment".into(),
        ));
    }

    let pub_vec = Base64::decode_vec(parts[1]).map_err(|_| {
        BundleGuardError::InvalidSignature("invalid base64 public key in MorphSig1 comment".into())
    })?;
    if pub_vec.len() != 32 {
        return Err(BundleGuardError::InvalidSignature(format!(
            "expected 32-byte Ed25519 public key, got {} bytes",
            pub_vec.len()
        )));
    }
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(&pub_vec);

    let sig_vec = Base64::decode_vec(parts[2]).map_err(|_| {
        BundleGuardError::InvalidSignature("invalid base64 signature in MorphSig1 comment".into())
    })?;
    if sig_vec.len() != 64 {
        return Err(BundleGuardError::InvalidSignature(format!(
            "expected 64-byte Ed25519 signature, got {} bytes",
            sig_vec.len()
        )));
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&sig_vec);

    let verifying_key = VerifyingKey::from_bytes(&pub_bytes).map_err(|_| {
        BundleGuardError::InvalidSignature("invalid Ed25519 public key point".into())
    })?;
    let signature = Signature::from_bytes(&sig_bytes);

    verifying_key
        .verify_strict(archive_digest, &signature)
        .map_err(|_| {
            BundleGuardError::InvalidSignature(
                "Ed25519 signature does not match Patch Bundle archive digest".into(),
            )
        })?;

    let pub_hex = to_hex(&pub_bytes);
    let pub_fp = sha256_hex(&pub_bytes);

    if !trusted_public_keys.iter().any(|k| k == &pub_bytes) {
        return Err(BundleGuardError::UntrustedSigner(pub_fp));
    }

    Ok((SignatureStatus::Verified, Some(pub_hex), Some(pub_fp)))
}

struct ZipValidationSummary {
    entries: Vec<String>,
    total_compressed_bytes: u64,
    total_uncompressed_bytes: u64,
}

fn validate_entry_name(raw_name: &[u8]) -> Result<String, BundleGuardError> {
    if raw_name.contains(&0) {
        let lossy = String::from_utf8_lossy(raw_name).replace('\0', "\\0");
        return Err(BundleGuardError::NullByteInEntryName(lossy));
    }

    let name = std::str::from_utf8(raw_name).map_err(|_| {
        BundleGuardError::InvalidArchive("ZIP entry name is not valid UTF-8".into())
    })?;

    if name.is_empty() {
        return Err(BundleGuardError::PathTraversal("<empty>".into()));
    }
    if name.starts_with('/') || name.starts_with('\\') || name.contains('\\') {
        return Err(BundleGuardError::PathTraversal(name.to_string()));
    }
    if name.len() >= 2 && name.as_bytes()[1] == b':' {
        return Err(BundleGuardError::PathTraversal(name.to_string()));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(BundleGuardError::PathTraversal(name.to_string()));
    }

    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() {
        return Err(BundleGuardError::PathTraversal(name.to_string()));
    }

    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(BundleGuardError::PathTraversal(name.to_string()));
        }
    }

    Ok(name.to_string())
}

fn validate_zip_entries(
    data: &[u8],
    eocd: &EocdInfo<'_>,
    limits: &ZipLimits,
) -> Result<ZipValidationSummary, BundleGuardError> {
    if eocd.total_entries > limits.max_entries {
        return Err(BundleGuardError::TooManyEntries {
            count: eocd.total_entries,
            limit: limits.max_entries,
        });
    }

    let mut cursor = eocd.cd_offset;
    let cd_end = eocd.cd_offset + eocd.cd_size;
    let mut entries = Vec::with_capacity(eocd.total_entries);
    let mut seen_normalized: HashSet<String> = HashSet::with_capacity(eocd.total_entries);
    let mut local_spans: Vec<(usize, usize)> = Vec::with_capacity(eocd.total_entries);
    let mut total_compressed: u64 = 0;
    let mut total_uncompressed: u64 = 0;

    for _ in 0..eocd.total_entries {
        if cursor + 46 > cd_end {
            return Err(BundleGuardError::InvalidArchive(
                "truncated central directory entry".into(),
            ));
        }
        if read_u32_le(data, cursor)? != CD_HEADER_SIG {
            return Err(BundleGuardError::InvalidArchive(
                "invalid central directory header signature".into(),
            ));
        }

        let version_made_by = read_u16_le(data, cursor + 4)?;
        let flags = read_u16_le(data, cursor + 8)?;
        let compression_method = read_u16_le(data, cursor + 10)?;
        let compressed_size = read_u32_le(data, cursor + 20)?;
        let uncompressed_size = read_u32_le(data, cursor + 24)?;
        let name_len = read_u16_le(data, cursor + 28)? as usize;
        let extra_len = read_u16_le(data, cursor + 30)? as usize;
        let comment_len = read_u16_le(data, cursor + 32)? as usize;
        let external_attr = read_u32_le(data, cursor + 38)?;
        let local_header_offset = read_u32_le(data, cursor + 42)?;

        if (flags & 0x0001) != 0 {
            return Err(BundleGuardError::InvalidArchive(
                "encrypted ZIP entries are not permitted in Patch Bundles".into(),
            ));
        }
        if compressed_size == u32::MAX
            || uncompressed_size == u32::MAX
            || local_header_offset == u32::MAX
        {
            return Err(BundleGuardError::InvalidArchive(
                "ZIP64 entry fields are not permitted in Patch Bundles".into(),
            ));
        }

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        let next_cursor = name_end + extra_len + comment_len;
        if next_cursor > cd_end {
            return Err(BundleGuardError::InvalidArchive(
                "central directory entry overflows central directory bounds".into(),
            ));
        }

        let raw_name = &data[name_start..name_end];
        let name = validate_entry_name(raw_name)?;

        // Reject Unix symlinks and special device/fifo/socket entries
        let host_os = version_made_by >> 8;
        if host_os == 3 {
            let unix_mode = (external_attr >> 16) & 0o170000;
            if unix_mode == 0o120000
                || matches!(unix_mode, 0o010000 | 0o020000 | 0o060000 | 0o140000)
            {
                return Err(BundleGuardError::SymlinkRejected(name));
            }
        }

        // Reject exact and case-colliding duplicates
        let normalized_key = name.trim_end_matches('/').to_ascii_lowercase();
        if !seen_normalized.insert(normalized_key) {
            return Err(BundleGuardError::DuplicateEntry(name));
        }

        // Cross-check Local File Header to prevent parser-differential / overlapping zip-bomb attacks
        let lfh_offset = local_header_offset as usize;
        if lfh_offset + 30 > eocd.cd_offset {
            return Err(BundleGuardError::InvalidArchive(format!(
                "local file header out of bounds for entry '{name}'"
            )));
        }
        if read_u32_le(data, lfh_offset)? != LOCAL_HEADER_SIG {
            return Err(BundleGuardError::InvalidArchive(format!(
                "invalid local file header signature for entry '{name}'"
            )));
        }
        let lfh_flags = read_u16_le(data, lfh_offset + 6)?;
        let lfh_comp_size = read_u32_le(data, lfh_offset + 18)?;
        let lfh_uncomp_size = read_u32_le(data, lfh_offset + 22)?;
        let lfh_name_len = read_u16_le(data, lfh_offset + 26)? as usize;
        let lfh_extra_len = read_u16_le(data, lfh_offset + 28)? as usize;

        let lfh_name_start = lfh_offset + 30;
        let lfh_name_end = lfh_name_start + lfh_name_len;
        let data_start = lfh_name_end + lfh_extra_len;
        let data_end = data_start
            .checked_add(compressed_size as usize)
            .ok_or_else(|| BundleGuardError::ZipBombDetected("local entry span overflow".into()))?;
        if data_end > eocd.cd_offset {
            return Err(BundleGuardError::InvalidArchive(format!(
                "local file data overflows central directory for entry '{name}'"
            )));
        }
        if &data[lfh_name_start..lfh_name_end] != raw_name {
            return Err(BundleGuardError::InvalidArchive(format!(
                "local file header name mismatch for entry '{name}'"
            )));
        }
        if (lfh_flags & 0x0008) == 0
            && (lfh_comp_size != compressed_size || lfh_uncomp_size != uncompressed_size)
        {
            return Err(BundleGuardError::InvalidArchive(format!(
                "local file header size mismatch for entry '{name}'"
            )));
        }
        local_spans.push((lfh_offset, data_end));

        // Anti zip-bomb size & compression ratio checks
        let comp_u64 = u64::from(compressed_size);
        let uncomp_u64 = u64::from(uncompressed_size);

        if uncomp_u64 > limits.max_entry_uncompressed_bytes {
            return Err(BundleGuardError::ZipBombDetected(format!(
                "entry '{name}' uncompressed size {uncomp_u64} exceeds limit {}",
                limits.max_entry_uncompressed_bytes
            )));
        }

        total_compressed = total_compressed
            .checked_add(comp_u64)
            .ok_or_else(|| BundleGuardError::ZipBombDetected("compressed size overflow".into()))?;
        total_uncompressed = total_uncompressed.checked_add(uncomp_u64).ok_or_else(|| {
            BundleGuardError::ZipBombDetected("uncompressed size overflow".into())
        })?;

        if total_uncompressed > limits.max_total_uncompressed_bytes {
            return Err(BundleGuardError::ZipBombDetected(format!(
                "total uncompressed size {total_uncompressed} exceeds limit {}",
                limits.max_total_uncompressed_bytes
            )));
        }

        if compression_method != 0 && uncomp_u64 >= limits.ratio_check_min_uncompressed_bytes {
            if comp_u64 == 0
                || uncomp_u64 > comp_u64.saturating_mul(limits.max_compression_ratio)
            {
                return Err(BundleGuardError::ZipBombDetected(format!(
                    "entry '{name}' compression ratio exceeds {}x (compressed={comp_u64}, uncompressed={uncomp_u64})",
                    limits.max_compression_ratio
                )));
            }
        }

        // Ukuran di header hanya klaim: buktikan dengan mengembangkan datanya.
        verify_real_size(
            &name,
            compression_method,
            &data[data_start..data_end],
            uncomp_u64,
        )?;

        entries.push(name);
        cursor = next_cursor;
    }

    if cursor != cd_end {
        return Err(BundleGuardError::InvalidArchive(
            "central directory trailing bytes after declared entries".into(),
        ));
    }

    // Reject overlapping local file entries (overlapping zip-bomb defense)
    local_spans.sort_unstable_by_key(|&(start, _)| start);
    for pair in local_spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(BundleGuardError::ZipBombDetected(
                "overlapping ZIP local file entries detected".into(),
            ));
        }
    }

    // Aggregate compression ratio guard
    if total_uncompressed >= 65_536
        && (total_compressed == 0
            || total_uncompressed > total_compressed.saturating_mul(limits.max_compression_ratio))
    {
        return Err(BundleGuardError::ZipBombDetected(format!(
            "aggregate compression ratio exceeds {}x (compressed={total_compressed}, uncompressed={total_uncompressed})",
            limits.max_compression_ratio
        )));
    }

    Ok(ZipValidationSummary {
        entries,
        total_compressed_bytes: total_compressed,
        total_uncompressed_bytes: total_uncompressed,
    })
}

/// Mengembangkan satu entri paling banyak sampai `declared + 1` byte. JVM/ART
/// membaca sampai akhir aliran deflate tanpa melihat header, jadi ukuran nyata
/// harus sama persis dengan yang sudah lolos batas.
fn verify_real_size(
    name: &str,
    compression_method: u16,
    compressed: &[u8],
    declared: u64,
) -> Result<(), BundleGuardError> {
    let actual = match compression_method {
        0 => compressed.len() as u64,
        8 => std::io::copy(
            &mut DeflateDecoder::new(compressed).take(declared + 1),
            &mut std::io::sink(),
        )
        .map_err(|e| {
            BundleGuardError::InvalidArchive(format!("corrupt deflate data for '{name}': {e}"))
        })?,
        other => {
            return Err(BundleGuardError::InvalidArchive(format!(
                "unsupported compression method {other} for entry '{name}'"
            )))
        }
    };
    if actual != declared {
        return Err(BundleGuardError::ZipBombDetected(format!(
            "entry '{name}' real size does not match its declared size {declared}"
        )));
    }
    Ok(())
}

pub fn verify_patch_bundle_bytes(
    archive_bytes: &[u8],
    trusted_public_keys: &[[u8; 32]],
    allow_unsigned_dev: bool,
    limits: &ZipLimits,
) -> Result<VerifiedBundleReport, BundleGuardError> {
    let eocd = find_eocd(archive_bytes)?;
    let digest = archive_digest_without_comment(archive_bytes, eocd.eocd_offset);

    let (signature_status, signer_public_key_hex, signer_fingerprint_sha256) =
        verify_comment_signature(
            eocd.comment,
            &digest,
            trusted_public_keys,
            allow_unsigned_dev,
        )?;

    let summary = validate_zip_entries(archive_bytes, &eocd, limits)?;

    Ok(VerifiedBundleReport {
        signature_status,
        signer_public_key_hex,
        signer_fingerprint_sha256,
        archive_digest_sha256: to_hex(&digest),
        entry_count: summary.entries.len(),
        total_compressed_bytes: summary.total_compressed_bytes,
        total_uncompressed_bytes: summary.total_uncompressed_bytes,
        entries: summary.entries,
    })
}

pub fn verify_patch_bundle_file(
    path: &Path,
    trusted_public_keys: &[[u8; 32]],
    allow_unsigned_dev: bool,
    limits: &ZipLimits,
) -> Result<VerifiedBundleReport, BundleGuardError> {
    let bytes = fs::read(path).map_err(|e| BundleGuardError::IoFailure(e.to_string()))?;
    verify_patch_bundle_bytes(&bytes, trusted_public_keys, allow_unsigned_dev, limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_ed25519_keypair;

    struct RawZipEntry<'a> {
        name: &'a [u8],
        local_name: Option<&'a [u8]>,
        data: &'a [u8],
        compression_method: u16,
        declared_uncompressed_size: Option<u32>,
        version_made_by: u16,
        external_attr: u32,
    }

    impl<'a> RawZipEntry<'a> {
        fn stored(name: &'a str, data: &'a [u8]) -> Self {
            Self {
                name: name.as_bytes(),
                local_name: None,
                data,
                compression_method: 0,
                declared_uncompressed_size: None,
                version_made_by: (3 << 8) | 20,
                external_attr: 0o100644 << 16,
            }
        }
    }

    fn build_raw_zip(entries: &[RawZipEntry<'_>], comment: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut cd = Vec::new();

        for entry in entries {
            let local_offset = buf.len() as u32;
            let local_name = entry.local_name.unwrap_or(entry.name);
            let comp_size = entry.data.len() as u32;
            let uncomp_size = entry.declared_uncompressed_size.unwrap_or(comp_size);

            // Local file header
            buf.extend_from_slice(&0x04034b50u32.to_le_bytes());
            buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
            buf.extend_from_slice(&0u16.to_le_bytes()); // flags
            buf.extend_from_slice(&entry.compression_method.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod time
            buf.extend_from_slice(&0u16.to_le_bytes()); // mod date
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc32
            buf.extend_from_slice(&comp_size.to_le_bytes());
            buf.extend_from_slice(&uncomp_size.to_le_bytes());
            buf.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            buf.extend_from_slice(local_name);
            buf.extend_from_slice(entry.data);

            // Central directory header
            cd.extend_from_slice(&0x02014b50u32.to_le_bytes());
            cd.extend_from_slice(&entry.version_made_by.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&entry.compression_method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
            cd.extend_from_slice(&comp_size.to_le_bytes());
            cd.extend_from_slice(&uncomp_size.to_le_bytes());
            cd.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            cd.extend_from_slice(&entry.external_attr.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(entry.name);
        }

        let cd_offset = buf.len() as u32;
        let cd_size = cd.len() as u32;
        buf.extend_from_slice(&cd);

        // EOCD
        let count = entries.len() as u16;
        buf.extend_from_slice(&0x06054b50u32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes()); // disk number
        buf.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        buf.extend_from_slice(comment);
        buf
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn rejects_entry_whose_real_inflated_size_differs_from_its_headers() {
        let payload = deflate(&vec![0u8; 4 * 1024 * 1024]);
        // Kedua header menyatakan ukuran kecil yang lolos semua batas statis.
        for declared in [1_000u32, 8 * 1024 * 1024] {
            let entry = RawZipEntry {
                compression_method: 8,
                declared_uncompressed_size: Some(declared),
                ..RawZipEntry::stored("classes.dex", &payload)
            };
            let zip = build_raw_zip(&[entry], b"");
            let limits = ZipLimits {
                max_compression_ratio: 100_000,
                ..ZipLimits::default()
            };
            let err = verify_patch_bundle_bytes(&zip, &[], true, &limits)
                .expect_err("lying size header must be rejected");
            assert!(matches!(err, BundleGuardError::ZipBombDetected(_)), "{err:?}");
        }
    }

    #[test]
    fn rejects_unsupported_compression_methods_and_stored_size_mismatch() {
        let unsupported = RawZipEntry {
            compression_method: 12,
            ..RawZipEntry::stored("a.bin", b"abc")
        };
        let stored_lie = RawZipEntry {
            declared_uncompressed_size: Some(1),
            ..RawZipEntry::stored("a.bin", b"abc")
        };
        for entry in [unsupported, stored_lie] {
            let zip = build_raw_zip(&[entry], b"");
            verify_patch_bundle_bytes(&zip, &[], true, &ZipLimits::default())
                .expect_err("must reject");
        }
    }

    #[test]
    fn signs_and_verifies_valid_patch_bundle_against_trusted_keyring() {
        let kp = generate_ed25519_keypair().unwrap();
        let seed: [u8; 32] = kp[..32].try_into().unwrap();
        let pubkey: [u8; 32] = kp[32..64].try_into().unwrap();

        let zip = build_raw_zip(
            &[RawZipEntry::stored("manifest.json", b"{\"schemaVersion\":1}")],
            b"",
        );
        let signed = sign_patch_bundle_bytes(&zip, &seed).expect("signing should succeed");

        let report = verify_patch_bundle_bytes(&signed, &[pubkey], false, &ZipLimits::default())
            .expect("valid signed bundle should verify");

        assert_eq!(report.signature_status, SignatureStatus::Verified);
        assert_eq!(report.entry_count, 1);
        assert_eq!(report.entries, vec!["manifest.json".to_string()]);
        assert!(report.signer_public_key_hex.is_some());
        assert!(report.signer_fingerprint_sha256.is_some());
    }

    #[test]
    fn rejects_one_byte_tamper_even_when_developer_unsigned_override_is_enabled() {
        let kp = generate_ed25519_keypair().unwrap();
        let seed: [u8; 32] = kp[..32].try_into().unwrap();
        let pubkey: [u8; 32] = kp[32..64].try_into().unwrap();

        let zip = build_raw_zip(
            &[RawZipEntry::stored("manifest.json", b"{\"schemaVersion\":1}")],
            b"",
        );
        let mut tampered = sign_patch_bundle_bytes(&zip, &seed).unwrap();
        // Flip 1 byte in the payload area
        tampered[35] ^= 0x01;

        let err = verify_patch_bundle_bytes(&tampered, &[pubkey], false, &ZipLimits::default())
            .expect_err("1-byte tamper must be rejected");
        assert!(matches!(err, BundleGuardError::InvalidSignature(_)));

        let err_dev = verify_patch_bundle_bytes(&tampered, &[pubkey], true, &ZipLimits::default())
            .expect_err("tampered signed bundle must still be rejected with allow_unsigned_dev=true");
        assert!(matches!(err_dev, BundleGuardError::InvalidSignature(_)));
    }

    #[test]
    fn rejects_untrusted_signer_even_with_valid_ed25519_signature() {
        let kp_signer = generate_ed25519_keypair().unwrap();
        let seed: [u8; 32] = kp_signer[..32].try_into().unwrap();

        let kp_trusted = generate_ed25519_keypair().unwrap();
        let trusted_pub: [u8; 32] = kp_trusted[32..64].try_into().unwrap();

        let zip = build_raw_zip(&[RawZipEntry::stored("manifest.json", b"{}")], b"");
        let signed = sign_patch_bundle_bytes(&zip, &seed).unwrap();

        let err = verify_patch_bundle_bytes(&signed, &[trusted_pub], false, &ZipLimits::default())
            .expect_err("untrusted signer must be rejected");
        assert!(matches!(err, BundleGuardError::UntrustedSigner(_)));
    }

    #[test]
    fn rejects_unsigned_bundle_by_default_and_allows_only_with_dev_override() {
        let zip = build_raw_zip(&[RawZipEntry::stored("manifest.json", b"{}")], b"");

        let err = verify_patch_bundle_bytes(&zip, &[], false, &ZipLimits::default())
            .expect_err("unsigned bundle must be rejected by default");
        assert_eq!(err, BundleGuardError::UnsignedBundle);

        let report = verify_patch_bundle_bytes(&zip, &[], true, &ZipLimits::default())
            .expect("unsigned bundle should pass with explicit dev override");
        assert_eq!(report.signature_status, SignatureStatus::UnsignedDevOverride);
        assert_eq!(report.signer_public_key_hex, None);
    }

    #[test]
    fn rejects_path_traversal_absolute_backslash_and_null_bytes() {
        for bad_name in [
            "../evil.dex",
            "patches/../../evil.dex",
            "/etc/passwd",
            "patches\\..\\evil.dex",
            "C:evil.dex",
        ] {
            let zip = build_raw_zip(&[RawZipEntry::stored(bad_name, b"x")], b"");
            let err = verify_patch_bundle_bytes(&zip, &[], true, &ZipLimits::default())
                .expect_err(&format!("must reject {bad_name}"));
            assert!(
                matches!(err, BundleGuardError::PathTraversal(_)),
                "expected PathTraversal for {bad_name}, got {err:?}"
            );
        }

        let null_entry = RawZipEntry {
            name: b"manifest.json\0.txt",
            local_name: None,
            data: b"x",
            compression_method: 0,
            declared_uncompressed_size: None,
            version_made_by: (3 << 8) | 20,
            external_attr: 0o100644 << 16,
        };
        let zip_null = build_raw_zip(&[null_entry], b"");
        let err_null = verify_patch_bundle_bytes(&zip_null, &[], true, &ZipLimits::default())
            .expect_err("must reject null byte");
        assert!(matches!(err_null, BundleGuardError::NullByteInEntryName(_)));
    }

    #[test]
    fn rejects_unix_symlink_entries() {
        let symlink_entry = RawZipEntry {
            name: b"link-to-root",
            local_name: None,
            data: b"/etc/passwd",
            compression_method: 0,
            declared_uncompressed_size: None,
            version_made_by: (3 << 8) | 20,
            external_attr: (0o120777 << 16),
        };
        let zip = build_raw_zip(&[symlink_entry], b"");
        let err = verify_patch_bundle_bytes(&zip, &[], true, &ZipLimits::default())
            .expect_err("must reject symlink");
        assert!(matches!(err, BundleGuardError::SymlinkRejected(_)));
    }

    #[test]
    fn rejects_duplicate_and_case_colliding_entry_names() {
        let zip_dup = build_raw_zip(
            &[
                RawZipEntry::stored("manifest.json", b"{}"),
                RawZipEntry::stored("MANIFEST.JSON", b"{\"evil\":true}"),
            ],
            b"",
        );
        let err = verify_patch_bundle_bytes(&zip_dup, &[], true, &ZipLimits::default())
            .expect_err("must reject duplicate entry");
        assert!(matches!(err, BundleGuardError::DuplicateEntry(_)));
    }

    #[test]
    fn rejects_zip_bomb_by_compression_ratio_and_entry_count_limit() {
        // High compression ratio: 100 bytes compressed -> 500_000 bytes uncompressed (5000x)
        let bomb_entry = RawZipEntry {
            name: b"bomb.bin",
            local_name: None,
            data: &[0u8; 100],
            compression_method: 8, // DEFLATE
            declared_uncompressed_size: Some(500_000),
            version_made_by: (3 << 8) | 20,
            external_attr: 0o100644 << 16,
        };
        let zip_bomb = build_raw_zip(&[bomb_entry], b"");
        let err = verify_patch_bundle_bytes(&zip_bomb, &[], true, &ZipLimits::default())
            .expect_err("must reject zip bomb");
        assert!(matches!(err, BundleGuardError::ZipBombDetected(_)));

        // Entry count limit
        let limits = ZipLimits {
            max_entries: 2,
            ..ZipLimits::default()
        };
        let zip_many = build_raw_zip(
            &[
                RawZipEntry::stored("a.txt", b"1"),
                RawZipEntry::stored("b.txt", b"2"),
                RawZipEntry::stored("c.txt", b"3"),
            ],
            b"",
        );
        let err_count = verify_patch_bundle_bytes(&zip_many, &[], true, &limits)
            .expect_err("must reject excess entries");
        assert!(matches!(
            err_count,
            BundleGuardError::TooManyEntries { count: 3, limit: 2 }
        ));
    }
}
