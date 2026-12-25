use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const VAULT_MAGIC: [u8; 8] = *b"MRPHVLT1";
pub const VAULT_VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 8 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN; // 49 bytes

// OWASP Argon2id baseline: 19 MiB memory, 2 iterations, 1 lane.
const DEFAULT_M_COST_KIB: u32 = 19_456;
const DEFAULT_T_COST: u32 = 2;
const DEFAULT_P_COST: u32 = 1;

// Bounds to prevent DoS from corrupted/malicious vault headers.
const MIN_M_COST_KIB: u32 = 4_096;
const MAX_M_COST_KIB: u32 = 262_144; // 256 MiB
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 16;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    EmptyPassphrase,
    InvalidFormat(String),
    AuthenticationFailed,
    CryptoFailure(String),
    IoFailure(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::EmptyPassphrase => write!(f, "Vault passphrase must not be empty"),
            VaultError::InvalidFormat(msg) => write!(f, "Invalid vault format: {msg}"),
            VaultError::AuthenticationFailed => {
                write!(f, "Vault authentication failed (wrong passphrase or tampered data)")
            }
            VaultError::CryptoFailure(msg) => write!(f, "Vault cryptographic error: {msg}"),
            VaultError::IoFailure(msg) => write!(f, "Vault I/O error: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::EmptyPassphrase);
    }
    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost)
        || !(MIN_T_COST..=MAX_T_COST).contains(&t_cost)
        || !(MIN_P_COST..=MAX_P_COST).contains(&p_cost)
    {
        return Err(VaultError::InvalidFormat(
            "Argon2id parameters out of permitted bounds".to_string(),
        ));
    }

    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    Ok(key)
}

pub fn encrypt_vault(plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::EmptyPassphrase);
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;

    let key = derive_key(
        passphrase,
        &salt,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
    )?;

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&VAULT_MAGIC);
    header.push(VAULT_VERSION);
    header.extend_from_slice(&DEFAULT_M_COST_KIB.to_be_bytes());
    header.extend_from_slice(&DEFAULT_T_COST.to_be_bytes());
    header.extend_from_slice(&DEFAULT_P_COST.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);
    debug_assert_eq!(header.len(), HEADER_LEN);

    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;

    let mut sealed = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    sealed.extend_from_slice(&header);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

pub fn decrypt_vault(sealed: &[u8], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if passphrase.is_empty() {
        return Err(VaultError::EmptyPassphrase);
    }
    if sealed.len() < HEADER_LEN + GCM_TAG_LEN {
        return Err(VaultError::InvalidFormat(
            "sealed vault is truncated".to_string(),
        ));
    }

    let header = &sealed[..HEADER_LEN];
    if header[0..8] != VAULT_MAGIC {
        return Err(VaultError::InvalidFormat(
            "unexpected vault magic header".to_string(),
        ));
    }
    if header[8] != VAULT_VERSION {
        return Err(VaultError::InvalidFormat(format!(
            "unsupported vault version: {}",
            header[8]
        )));
    }

    let m_cost = u32::from_be_bytes(header[9..13].try_into().unwrap());
    let t_cost = u32::from_be_bytes(header[13..17].try_into().unwrap());
    let p_cost = u32::from_be_bytes(header[17..21].try_into().unwrap());
    let salt: [u8; SALT_LEN] = header[21..37].try_into().unwrap();
    let nonce_bytes: [u8; NONCE_LEN] = header[37..49].try_into().unwrap();

    let key = derive_key(passphrase, &salt, m_cost, t_cost, p_cost)?;

    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &sealed[HEADER_LEN..],
                aad: header,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;

    Ok(Zeroizing::new(plaintext))
}

fn generate_temp_path(target: &Path) -> Result<PathBuf, VaultError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rand_bytes = [0u8; 8];
    getrandom::getrandom(&mut rand_bytes).map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let suffix = u64::from_be_bytes(rand_bytes);
    Ok(parent.join(format!(".morph-vault-{suffix:016x}.tmp")))
}

/// Encrypts `plaintext` and writes it atomically to `path` with strict `0600` permissions on Unix.
pub fn write_vault_file(
    path: &Path,
    plaintext: &[u8],
    passphrase: &[u8],
) -> Result<(), VaultError> {
    let sealed = encrypt_vault(plaintext, passphrase)?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| VaultError::IoFailure(e.to_string()))?;
    }

    let tmp_path = generate_temp_path(path)?;

    let write_result = (|| -> Result<(), VaultError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| VaultError::IoFailure(e.to_string()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| VaultError::IoFailure(e.to_string()))?;
        }

        file.write_all(&sealed)
            .map_err(|e| VaultError::IoFailure(e.to_string()))?;
        file.sync_all()
            .map_err(|e| VaultError::IoFailure(e.to_string()))?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::IoFailure(err.to_string()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

pub fn read_vault_file(path: &Path, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let sealed = fs::read(path).map_err(|e| VaultError::IoFailure(e.to_string()))?;
    decrypt_vault(&sealed, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_vault_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("morph-vault-test-{label}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir.join("device-keystore.vault")
    }

    #[test]
    fn encrypts_and_decrypts_roundtrip_with_unique_salt_and_nonce() {
        let plaintext = b"super-secret-device-signing-key-material";
        let passphrase = b"correct-horse-battery-staple";

        let sealed1 = encrypt_vault(plaintext, passphrase).expect("first encrypt should succeed");
        let sealed2 = encrypt_vault(plaintext, passphrase).expect("second encrypt should succeed");

        assert_ne!(
            sealed1, sealed2,
            "each write must use a fresh random salt and nonce"
        );
        assert_eq!(&sealed1[0..8], &VAULT_MAGIC);
        assert_eq!(sealed1[8], VAULT_VERSION);

        let decrypted = decrypt_vault(&sealed1, passphrase).expect("decrypt should succeed");
        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn rejects_wrong_passphrase() {
        let sealed = encrypt_vault(b"secret-payload", b"right-passphrase").unwrap();
        let err = decrypt_vault(&sealed, b"wrong-passphrase").unwrap_err();
        assert_eq!(err, VaultError::AuthenticationFailed);
    }

    #[test]
    fn rejects_empty_passphrase() {
        assert_eq!(
            encrypt_vault(b"secret", b"").unwrap_err(),
            VaultError::EmptyPassphrase
        );
        let sealed = encrypt_vault(b"secret", b"valid-pass").unwrap();
        assert_eq!(
            decrypt_vault(&sealed, b"").unwrap_err(),
            VaultError::EmptyPassphrase
        );
    }

    #[test]
    fn rejects_one_byte_tamper_anywhere_in_sealed_vault() {
        let sealed = encrypt_vault(b"payload-integrity-check", b"vault-pass").unwrap();
        // Test tampering in header (magic, version, params, salt, nonce), ciphertext, and GCM tag.
        let positions = [0, 8, 10, 21, 37, HEADER_LEN, sealed.len() - 1];
        for pos in positions {
            let mut tampered = sealed.clone();
            tampered[pos] ^= 0x01;
            let result = decrypt_vault(&tampered, b"vault-pass");
            assert!(
                result.is_err(),
                "tampering byte at index {pos} must be rejected"
            );
        }
    }

    #[test]
    fn writes_vault_atomically_with_0600_permissions_on_unix() {
        let vault_path = temp_vault_path("atomic-0600");
        let payload = b"unique-device-keystore-payload";
        let pass = b"strong-passphrase-123";

        write_vault_file(&vault_path, payload, pass).expect("write_vault_file should succeed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "vault file must have strict 0600 permissions");
        }

        let read_back = read_vault_file(&vault_path, pass).expect("read_vault_file should succeed");
        assert_eq!(&read_back[..], payload);

        // Overwrite atomically and ensure no leftover temp files remain.
        write_vault_file(&vault_path, b"rotated-payload", pass).expect("overwrite should succeed");
        let entries: Vec<_> = fs::read_dir(vault_path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "no temporary files should remain after atomic rename"
        );

        let _ = fs::remove_dir_all(vault_path.parent().unwrap());
    }
}
