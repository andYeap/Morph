# Format Bundel Mandiri `.mrp` dan Gerbang Keamanan Zero-Trust

`Morph` sengaja memutus kompatibilitas biner dengan format `.mpp` milik Morphe untuk merancang format mandiri **Patch Bundle** (`.mrp`) dan **Runtime Extension** (`.mre`) dengan postur *zero-trust* anti-backdoor. Seluruh siklus hidup patching tunduk pada tujuh gerbang keamanan wajib: (1) nol biner tertutup serta penguncian checksum SHA-256 pada dependensi Gradle dan Cargo disertai penyematan metadata `cargo-auditable` pada binary **Native Core**, (2) verifikasi tanda tangan Ed25519 terhadap **Trusted Keyring** serta proteksi zip-slip dan zip-bomb di **Native Core** sebelum arsip disentuh JVM/ART, (3) validasi **Source Certificate Pin** atas **Target APK**, (4) eksekusi **Patch** di dalam **Restricted Patch ClassLoader** tanpa akses jaringan, eksekusi proses eksternal, atau pemuatan native library, (5) pelarangan injeksi file `.so` baru tanpa deklarasi eksplisit, (6) pemindaian statis **Security Audit** sebelum signing yang memeriksa izin berbahaya baru, komponen `exported` baru, perubahan file `.so` termasuk inspeksi header ELF statis (konstruktor awal `.init_array`, `DT_NEEDED` asing, serta `DT_RPATH`/`DT_RUNPATH` berbahaya), pemuatan DEX dinamis (`DexClassLoader`), dan seluruh URL/host jaringan di dalam **Runtime Extension** agar tidak melampaui **Capability Manifest**, serta (7) **Device Keystore Vault** unik per perangkat tanpa `testkey` publik dan nol telemetri maupun koneksi jaringan otomatis.

## Considered Options

- **Kompatibel langsung dengan `.mpp` Morphe**: ditolak karena mewarisi API `app.morphe.patcher.*` dan tidak mendukung **Capability Manifest** deklaratif, validasi sertifikat wajib, serta kebijakan isolasi **Restricted Patch ClassLoader** sejak awal.
- **Mode bundel deklaratif murni tanpa bytecode patch**: ditolak karena membatasi fleksibilitas penulisan transformasi bytecode kompleks saat pengguna merawat resep patch pribadinya sendiri.

## Consequences

- Bundel **Patch Bundle** *unsigned* ditolak secara default; pengecualian hanya diizinkan melalui flag/toggle Developer eksplisit disertai peringatan keras untuk kebutuhan uji lokal.
- Ekosistem patch Morphe yang sudah ada tidak dapat dimuat langsung ke `Morph`, sehingga semua resep patch harus ditulis memakai SDK `Morph` atau dibundel ulang secara sah sesuai lisensi.
- Pada tahap pengujian dan audit artefak rilis, skill `reverse-engineer-anything` (REA) dipakai sebagai saksi verifikasi biner independen atas binary **Native Core** dan **Patched APK**, tanpa pernah disertakan ke dalam runtime aplikasi klien.
