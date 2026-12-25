# Arsitektur Hibrida Kotlin dan Rust untuk Patcher Engine

**Patcher Engine** dibangun dengan arsitektur hibrida: lapisan Kotlin menangani DSL **Patch**, manipulasi resource biner inkremental dan penggabungan **Split APK Bundle** di atas `ARSCLib`, pencocokan **Fingerprint** di atas `smali`/`dexlib2`, serta perakitan blok APK Signature Scheme v2/v3 memakai library resmi Android `apksig`, sementara **Native Core** (Rust via JNI, khusus ABI 64-bit `arm64-v8a`, `x86_64`, dan Desktop 64-bit tanpa dukungan ARM 32-bit) menangani streaming ZIP dengan alignment 4 byte dan 16 KiB untuk `.so`, pemangkasan kelas DEX secara *in-place*, verifikasi tanda tangan Ed25519, serta enkripsi **Device Keystore Vault** (Argon2id + AES-256-GCM). Keputusan ini menggabungkan kematangan ekosistem Android/DEX di JVM dengan efisiensi memori dan keamanan primitif kriptografi di Rust.

## Considered Options

- **Rust murni untuk seluruh engine**: ditolak karena ekosistem parser/writer `resources.arsc`, XML biner, dan assembler Dalvik di Rust belum matang setara `ARSCLib` dan `dexlib2`, sehingga biaya *clean-room* dan risiko bug format Android terlalu besar.
- **Kotlin murni tanpa native Rust**: ditolak karena overhead memori dan GC lebih tinggi saat memproses arsip APK berukuran besar serta kurang ideal untuk menjaga keamanan memori pada operasi brankas kriptografi dan *in-place* DEX stripping.

## Consequences

- Build proyek mengoordinasikan Gradle dan Cargo JNI (termasuk cross-compile Android NDK untuk `arm64-v8a` dan `x86_64`).
- Tidak ada beban kompilasi maupun pengujian untuk arsitektur legacy 32-bit (`armeabi-v7a`).
