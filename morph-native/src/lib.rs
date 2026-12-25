#[cfg(not(target_pointer_width = "64"))]
compile_error!("Morph Native Core requires a 64-bit target architecture.");

pub mod bundle_guard;
pub mod crypto;
pub mod dex_stripper;
mod json;
pub mod repack;
pub mod vault;

use bundle_guard::{BundleGuardError, ZipLimits};
use dex_stripper::DexStripError;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jbyteArray, jstring};
use jni::JNIEnv;
use repack::RepackError;
use std::collections::HashSet;
use std::path::PathBuf;
use vault::VaultError;
use zeroize::Zeroizing;

pub fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn active_abi() -> &'static str {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        "arm64-v8a"
    }
    #[cfg(all(not(target_os = "android"), target_arch = "aarch64"))]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        std::env::consts::ARCH
    }
}

pub fn is_64bit() -> bool {
    cfg!(target_pointer_width = "64")
}

fn new_jstring(env: &mut JNIEnv<'_>, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn throw_java_exception(env: &mut JNIEnv<'_>, class: &str, message: &str) {
    let _ = env.throw_new(class, message);
}

fn throw_vault_error(env: &mut JNIEnv<'_>, err: VaultError) {
    let class = match err {
        VaultError::EmptyPassphrase => "java/lang/IllegalArgumentException",
        VaultError::InvalidFormat(_) | VaultError::AuthenticationFailed => {
            "java/lang/SecurityException"
        }
        VaultError::IoFailure(_) => "java/io/IOException",
        VaultError::CryptoFailure(_) => "java/lang/IllegalStateException",
    };
    throw_java_exception(env, class, &err.to_string());
}

fn throw_repack_error(env: &mut JNIEnv<'_>, err: RepackError) {
    let class = match err {
        RepackError::Io(_) => "java/io/IOException",
        RepackError::UnsafeEntryPath(_) => "java/lang/SecurityException",
        RepackError::InvalidZip(_) | RepackError::UnsupportedCompression(_, _) => {
            "java/lang/IllegalArgumentException"
        }
    };
    throw_java_exception(env, class, &err.to_string());
}

fn read_secret_bytes(env: &mut JNIEnv<'_>, arr: &JByteArray<'_>) -> Option<Zeroizing<Vec<u8>>> {
    match env.convert_byte_array(arr) {
        Ok(bytes) => Some(Zeroizing::new(bytes)),
        Err(e) => {
            throw_java_exception(env, "java/lang/IllegalArgumentException", &e.to_string());
            None
        }
    }
}

fn read_jstring(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Option<String> {
    match env.get_string(value) {
        Ok(s) => Some(s.into()),
        Err(e) => {
            throw_java_exception(env, "java/lang/IllegalArgumentException", &e.to_string());
            None
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeVersion<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    new_jstring(&mut env, core_version())
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeAbi<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    new_jstring(&mut env, active_abi())
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeGenerateEd25519Keypair<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jbyteArray {
    match crypto::generate_ed25519_keypair() {
        Ok(keypair) => match env.byte_array_from_slice(keypair.as_ref()) {
            Ok(arr) => arr.into_raw(),
            Err(e) => {
                throw_java_exception(&mut env, "java/lang/IllegalStateException", &e.to_string());
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            throw_java_exception(&mut env, "java/lang/IllegalStateException", &e.to_string());
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeEncryptVault<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    plaintext: JByteArray<'local>,
    passphrase: JByteArray<'local>,
) -> jbyteArray {
    let Some(pt) = read_secret_bytes(&mut env, &plaintext) else {
        return std::ptr::null_mut();
    };
    let Some(pw) = read_secret_bytes(&mut env, &passphrase) else {
        return std::ptr::null_mut();
    };

    match vault::encrypt_vault(pt.as_slice(), pw.as_slice()) {
        Ok(sealed) => match env.byte_array_from_slice(&sealed) {
            Ok(arr) => arr.into_raw(),
            Err(e) => {
                throw_java_exception(&mut env, "java/lang/IllegalStateException", &e.to_string());
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            throw_vault_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeDecryptVault<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    sealed: JByteArray<'local>,
    passphrase: JByteArray<'local>,
) -> jbyteArray {
    let sealed_bytes = match env.convert_byte_array(&sealed) {
        Ok(b) => b,
        Err(e) => {
            throw_java_exception(
                &mut env,
                "java/lang/IllegalArgumentException",
                &e.to_string(),
            );
            return std::ptr::null_mut();
        }
    };
    let Some(pw) = read_secret_bytes(&mut env, &passphrase) else {
        return std::ptr::null_mut();
    };

    match vault::decrypt_vault(&sealed_bytes, pw.as_slice()) {
        Ok(plaintext) => match env.byte_array_from_slice(plaintext.as_slice()) {
            Ok(arr) => arr.into_raw(),
            Err(e) => {
                throw_java_exception(&mut env, "java/lang/IllegalStateException", &e.to_string());
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            throw_vault_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeWriteVaultFile<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
    plaintext: JByteArray<'local>,
    passphrase: JByteArray<'local>,
) {
    let Some(path_str) = read_jstring(&mut env, &path) else {
        return;
    };
    let Some(pt) = read_secret_bytes(&mut env, &plaintext) else {
        return;
    };
    let Some(pw) = read_secret_bytes(&mut env, &passphrase) else {
        return;
    };

    let target = PathBuf::from(path_str);
    if let Err(e) = vault::write_vault_file(&target, pt.as_slice(), pw.as_slice()) {
        throw_vault_error(&mut env, e);
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeReadVaultFile<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
    passphrase: JByteArray<'local>,
) -> jbyteArray {
    let Some(path_str) = read_jstring(&mut env, &path) else {
        return std::ptr::null_mut();
    };
    let Some(pw) = read_secret_bytes(&mut env, &passphrase) else {
        return std::ptr::null_mut();
    };

    let target = PathBuf::from(path_str);
    match vault::read_vault_file(&target, pw.as_slice()) {
        Ok(plaintext) => match env.byte_array_from_slice(plaintext.as_slice()) {
            Ok(arr) => arr.into_raw(),
            Err(e) => {
                throw_java_exception(&mut env, "java/lang/IllegalStateException", &e.to_string());
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            throw_vault_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeRepackApk<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input_path: JString<'local>,
    output_path: JString<'local>,
    strip_signatures: jboolean,
) -> jstring {
    let Some(in_str) = read_jstring(&mut env, &input_path) else {
        return std::ptr::null_mut();
    };
    let Some(out_str) = read_jstring(&mut env, &output_path) else {
        return std::ptr::null_mut();
    };

    match repack::repack_apk(
        &PathBuf::from(in_str),
        &PathBuf::from(out_str),
        strip_signatures != 0,
    ) {
        Ok(summary) => new_jstring(&mut env, &repack::format_repack_summary_json(&summary)),
        Err(e) => {
            throw_repack_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeVerifyApkAlignment<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    apk_path: JString<'local>,
) -> jstring {
    let Some(path_str) = read_jstring(&mut env, &apk_path) else {
        return std::ptr::null_mut();
    };

    match repack::verify_apk_alignment(&PathBuf::from(path_str)) {
        Ok(report) => new_jstring(&mut env, &repack::format_alignment_report_json(&report)),
        Err(e) => {
            throw_repack_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

fn throw_bundle_guard_error(env: &mut JNIEnv<'_>, err: BundleGuardError) {
    let class = match err {
        BundleGuardError::IoFailure(_) => "java/io/IOException",
        _ => "java/lang/SecurityException",
    };
    throw_java_exception(env, class, &err.to_string());
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeSignPatchBundle<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
    secret_seed: JByteArray<'local>,
) -> jstring {
    let Some(path_str) = read_jstring(&mut env, &path) else {
        return std::ptr::null_mut();
    };
    let Some(seed_bytes) = read_secret_bytes(&mut env, &secret_seed) else {
        return std::ptr::null_mut();
    };
    let Ok(seed_arr): Result<[u8; 32], _> = seed_bytes.as_slice().try_into() else {
        throw_java_exception(
            &mut env,
            "java/lang/IllegalArgumentException",
            "Ed25519 secret seed must be exactly 32 bytes",
        );
        return std::ptr::null_mut();
    };

    let target = PathBuf::from(path_str);
    match bundle_guard::sign_patch_bundle_file(&target, &seed_arr) {
        Ok(digest_hex) => new_jstring(&mut env, &digest_hex),
        Err(e) => {
            throw_bundle_guard_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeVerifyPatchBundle<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
    trusted_public_keys_concat: JByteArray<'local>,
    allow_unsigned_dev: jboolean,
) -> jstring {
    let Some(path_str) = read_jstring(&mut env, &path) else {
        return std::ptr::null_mut();
    };
    let raw_keys = match env.convert_byte_array(&trusted_public_keys_concat) {
        Ok(b) => b,
        Err(e) => {
            throw_java_exception(
                &mut env,
                "java/lang/IllegalArgumentException",
                &e.to_string(),
            );
            return std::ptr::null_mut();
        }
    };
    if raw_keys.len() % 32 != 0 {
        throw_java_exception(
            &mut env,
            "java/lang/IllegalArgumentException",
            "Trusted Ed25519 public key buffer must be a multiple of 32 bytes",
        );
        return std::ptr::null_mut();
    }

    let mut trusted_keys = Vec::with_capacity(raw_keys.len() / 32);
    for chunk in raw_keys.chunks_exact(32) {
        let mut key = [0u8; 32];
        key.copy_from_slice(chunk);
        trusted_keys.push(key);
    }

    let target = PathBuf::from(path_str);
    match bundle_guard::verify_patch_bundle_file(
        &target,
        &trusted_keys,
        allow_unsigned_dev != 0,
        &ZipLimits::default(),
    ) {
        Ok(report) => new_jstring(&mut env, &report.to_json()),
        Err(e) => {
            throw_bundle_guard_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

fn throw_dex_strip_error(env: &mut JNIEnv<'_>, err: DexStripError) {
    throw_java_exception(env, "java/lang/IllegalArgumentException", &err.to_string());
}

#[no_mangle]
pub extern "system" fn Java_app_morph_nativecore_NativeCoreBridge_nativeStripDexClasses<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    dex_bytes: JByteArray<'local>,
    descriptors_newline: JString<'local>,
) -> jbyteArray {
    let mut buf = match env.convert_byte_array(&dex_bytes) {
        Ok(b) => b,
        Err(e) => {
            throw_java_exception(
                &mut env,
                "java/lang/IllegalArgumentException",
                &e.to_string(),
            );
            return std::ptr::null_mut();
        }
    };
    // GetStringUTFChars mengembalikan MUTF-8, encoding yang sama dengan string_data_item DEX.
    let descriptors: Vec<u8> = match env.get_string(&descriptors_newline) {
        Ok(s) => s.to_bytes().to_vec(),
        Err(e) => {
            throw_java_exception(
                &mut env,
                "java/lang/IllegalArgumentException",
                &e.to_string(),
            );
            return std::ptr::null_mut();
        }
    };
    let targets: HashSet<&[u8]> = descriptors
        .split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .collect();

    match dex_stripper::strip_dex_classes_in_place(&mut buf, &targets) {
        Ok(_stats) => match env.byte_array_from_slice(&buf) {
            Ok(arr) => arr.into_raw(),
            Err(e) => {
                throw_java_exception(&mut env, "java/lang/IllegalStateException", &e.to_string());
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            throw_dex_strip_error(&mut env, e);
            std::ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_semantic_version_matching_package() {
        assert_eq!(core_version(), "0.1.0");
    }

    #[test]
    fn reports_supported_64bit_abi() {
        assert!(is_64bit());
        let abi = active_abi();
        assert!(
            matches!(abi, "x86_64" | "arm64-v8a" | "aarch64"),
            "unexpected ABI: {abi}"
        );
    }
}
