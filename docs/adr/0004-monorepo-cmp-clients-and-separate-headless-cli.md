# Monorepo GPL-3.0, Klien Compose Multiplatform, dan Pemisahan Headless CLI

Seluruh fondasi `Morph` (engine, **Native Core**, SDK pembuat bundel, empat *Universal Privacy & Security Patches* bawaan, `morph-cli`, `morph-desktop`, dan `morph-manager`) disatukan dalam satu monorepo GPL-3.0 *clean-room* di `andYeap/Morph` tanpa kode atau merek dari Morphe. Antarmuka Desktop GUI dan Android Manager berbagi komponen UI dan state lewat Compose Multiplatform (dikunci lebih dulu melalui skill `design-brief` dan `figcraft-mockup` mode *live* sebelum implementasi UI), sedangkan `morph-cli` dibangun sebagai target headless terpisah tanpa dependensi GUI Skiko dengan direktori konfigurasi XDG yang sama; instalasi Android dibatasi pada mode Non-Root (`PackageInstaller` Session API) dan Shizuku tanpa mode Root/Magisk, sementara Desktop memanggil binary `adb` langsung tanpa memelihara fork `jadb`.

## Considered Options

- **Multi-repo sejak awal seperti MorpheApp**: ditolak karena memperlambat perubahan kontrak lintas modul pada tahap awal pengembangan.
- **Satu binary Desktop gabungan CLI dan GUI**: ditolak karena menyeret beban Skiko/runtime grafis ke penggunaan terminal dan skrip otomatisasi.
- **Dukungan Root/Magisk mount dan fork `jadb`**: ditolak untuk menjaga permukaan keamanan tetap kecil dan mengurangi beban pemeliharaan kode.

## Consequences

- Semua kode di repositori ini tunduk pada GPL-3.0 tanpa aset atau biner proprietary.
- Koleksi patch khusus aplikasi pihak ketiga tetap disimpan di repositori terpisah milik pengguna agar monorepo `Morph` bersih dan fokus pada platform serta patch privasi universal.
