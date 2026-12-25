#[cfg(not(target_pointer_width = "64"))]
compile_error!("Morph Native Core requires a 64-bit target architecture.");

use jni::objects::JClass;
use jni::sys::jstring;
use jni::JNIEnv;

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
