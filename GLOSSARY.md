# Morph

Ekosistem modifikasi paket aplikasi Android berfokus keamanan pribadi yang memverifikasi keaslian input, mengeksekusi transformasi terisolasi, dan mengaudit setiap perubahan sebelum **Patched APK** dipasang ke perangkat.

## Artefak & Paket

**Target APK**:
Paket aplikasi Android mentah (baik file `.apk` tunggal maupun **Split APK Bundle**) sebelum dimodifikasi oleh **Patcher Engine**.
_Hindari_: stock app, base binary, original file

**Split APK Bundle**:
Arsip multi-modul (`.apks`, `.apkm`, `.xapk`) yang digabungkan lebih dulu menjadi satu **Target APK** utuh sebelum diproses **Patcher Engine**.
_Hindari_: app bundle, multi-APK

**Patched APK**:
File `.apk` tunggal hasil transformasi **Target APK** yang sudah lolos **Security Audit**, disejajarkan 4 byte serta 16 KiB untuk `.so`, dan ditandatangani memakai kunci dari **Device Keystore Vault**.
_Hindari_: modded APK, cracked APK, output binary

**Patch Bundle**:
Arsip ZIP hibrida berekstensi `.mrp` bertanda tangan Ed25519 yang mengemas bytecode **Patch** (`.class` JVM sekaligus `classes.dex` API 26), nol atau lebih **Runtime Extension**, serta **Capability Manifest**.
_Hindari_: patch pack, .mpp, plugin jar

**Runtime Extension**:
File bytecode DEX terkompilasi berekstensi `.mre` di dalam **Patch Bundle** yang kelas-kelasnya disatukan ke dalam **Patched APK** untuk berjalan bersama aplikasi di perangkat.
_Hindari_: integration, payload, injected jar

**Capability Manifest**:
Dokumen deklaratif `manifest.json` di dalam **Patch Bundle** yang membatasi daftar paket sasaran, **Source Certificate Pin**, serta batas maksimum izin, komponen Manifest, dan kelas yang boleh ditambahkan oleh **Patch**.
_Hindari_: bundle config, patch metadata

## Mesin Patching

**Patch**:
Unit transformasi atas bytecode Dalvik atau resource Android pada **Target APK** yang berjalan di dalam **Restricted Patch ClassLoader** sesuai batas **Capability Manifest**.
_Hindari_: mod, hack, script

**Fingerprint**:
Pola pencocokan deklaratif atas struktur kelas, tanda tangan metode, konstanta string, literal ID resource, dan urutan instruksi Dalvik untuk menemukan metode sasaran pada **Target APK** yang terobfuskasi.
_Hindari_: method regex, hook locator

**Patcher Engine**:
Mesin inti Kotlin yang mengoordinasikan **Native Core**, memvalidasi **Target APK** serta **Patch Bundle**, menjalankan **Patch**, menegakkan **Security Audit**, dan menandatangani **Patched APK**.
_Hindari_: core compiler, patch runner

**Native Core**:
Modul Rust 64-bit (`morph-native`) yang dipanggil **Patcher Engine** lewat JNI untuk menangani verifikasi Ed25519, enkripsi **Device Keystore Vault**, streaming ZIP beserta alignment 16 KiB, dan pemangkasan kelas DEX secara *in-place*.
_Hindari_: C helper, native plugin

## Keamanan & Kepercayaan

**Trusted Keyring**:
Daftar kunci publik Ed25519 yang dipercaya secara eksplisit oleh pemilik perangkat sebagai syarat mutlak sebelum sebuah **Patch Bundle** boleh diekstrak atau dimuat.
_Hindari_: cert store, key list

**Source Certificate Pin**:
Daftar hash SHA-256 sertifikat penandatangan pengembang asli yang dipakai untuk memastikan **Target APK** bukan file trojan atau modifikasi pihak ketiga.
_Hindari_: APK hash, publisher checksum

**Restricted Patch ClassLoader**:
Pembatas pemuatan kelas pada **Patcher Engine** yang memblokir kode **Patch** dari akses jaringan, eksekusi proses eksternal, pemuatan native library, dan akses file di luar direktori kerja sementara.
_Hindari_: plugin loader, sandbox VM

**Security Audit**:
Pemindaian statis otomatis sebelum penandatanganan yang membandingkan **Target APK** dan calon **Patched APK** untuk mendeteksi izin berbahaya baru, komponen `exported` baru, perubahan file `.so`, pemuatan DEX dinamis, serta seluruh URL/endpoint di dalam **Runtime Extension**, lalu menggagalkan proses jika melampaui **Capability Manifest**.
_Hindari_: virus scan, lint check

**Device Keystore Vault**:
Penyimpanan kunci penandatangan APK yang dibuat unik untuk setiap instalasi `Morph` (terenkripsi Argon2id + AES-256-GCM di Desktop dan dilindungi Android Keystore di HP) agar terhindar dari penyalahgunaan kunci publik bersama.
_Hindari_: default keystore, testkey

## Klien & Sumber

**Pinned Remote Source**:
Endpoint repositori **Patch Bundle** eksternal bersifat *opt-in* yang dikunci ke satu kunci publik Ed25519 di **Trusted Keyring** dan hanya diambil saat pengguna menekan sinkronisasi manual.
_Hindari_: auto-updater, patch store
