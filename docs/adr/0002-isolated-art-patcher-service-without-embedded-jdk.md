# Proses Layanan ART Terpisah Tanpa Embedded OpenJDK di Android

Pada aplikasi Android `morph-manager`, eksekusi patching dijalankan di dalam proses layanan ART terpisah (`android:process=":patcher"`) yang memanggil **Native Core** via JNI dan memuat bytecode `classes.dex` API 26 dari **Patch Bundle** hibrida, tanpa memaketkan runtime OpenJDK 25 eksternal seperti pendekatan `morphe-jvm` pada Morphe. Pendekatan ini menjaga ukuran APK tetap kecil, menyingkirkan permukaan serangan serta kerumitan pemeliharaan build OpenJDK Android (patch Clang, wrapper launcher, dan perakitan trust store JKS manual), sekaligus tetap mengisolasi crash atau OOM patching dari proses UI utama.

## Considered Options

- **Out-of-process OpenJDK 25 (`morphe-jvm`)**: ditolak karena menambah beban ukuran puluhan MB, memperluas permukaan serangan biner native pihak ketiga, dan membutuhkan pemeliharaan fork/patch Termux OpenJDK.
- **Eksekusi in-process di proses UI**: ditolak karena risiko OutOfMemoryError saat mem-patch APK besar akan langsung mematikan aplikasi Manager dan merusak alur diagnosa.

## Consequences

- Setiap **Patch Bundle** (`.mrp`) wajib menyertakan `classes.dex` (API 26+) selain `.class` JVM, dan validasi kompatibilitas API Android wajib dijalankan saat kompilasi bundel.
- Batas heap ART perangkat perlu diperhatikan lewat streaming ZIP dan *in-place* DEX stripping di **Native Core** agar konsumsi memori Java/Kotlin tetap rendah.
