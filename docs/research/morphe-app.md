# Riset Primer Ekosistem MorpheApp sebagai Acuan Remake Morph

Dokumen ini merangkum hasil riset primer langsung terhadap 26 repositori di organisasi GitHub [MorpheApp](https://github.com/MorpheApp) sebagai landasan teknis, arsitektural, dan kepatuhan lisensi untuk membangun ulang ekosistem serupa di repo `Morph`. Seluruh temuan bersumber dari kode, konfigurasi build, file `LICENSE`/`NOTICE`, dan dokumentasi resmi pada commit `HEAD` yang tercatat di tabel inventaris di bawah.

---

## 1. Ringkasan Eksekutif & Peta Ekosistem (26 Repo)

**Morphe** adalah alat modifikasi aplikasi Android independen yang bertumpu pada karya pendahulu [ReVanced](https://github.com/ReVanced), seperti dinyatakan pada [profil `.github/profile/README.md`](https://github.com/MorpheApp/.github/blob/245e6ad66b51407879ae5a7922808f69cf41a443/profile/README.md). Meski fondasi awalnya berasal dari hard fork komponen ReVanced (`revanced-patcher`, `revanced-patches-gradle-plugin`, `revanced-library`, `revanced-cli`, `revanced-documentation`), Morphe melakukan perombakan arsitektur besar di hampir seluruh lapisan:

- **Pergantian pipeline resource dari Apktool ke ARSCLib**: `morphe-patcher` tidak lagi bergantung pada Apktool/AAPT2, melainkan memakai [ARSCLib](https://github.com/MorpheApp/ARSCLib/tree/07bc67108bf417ee768a0cb0ecc5eae3217d5dab) dengan *on-request decoding* dan *incremental resource encoding* (`IncrementalResourceEncoder`) sehingga hanya resource yang diubah patch yang dikodekan ulang ke `TableBlock` asli APK ([ArsclibResourceCoder.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/resource/coder/ArsclibResourceCoder.kt), [IncrementalResourceEncoder.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/resource/coder/IncrementalResourceEncoder.kt)).
- **Eksekusi patcher out-of-process di native OpenJDK 25 pada Android**: Alih-alih menjalankan patcher secara in-process di ART, `morphe-manager` memaketkan runtime OpenJDK 25 berbasis Termux dari [`morphe-jvm`](https://github.com/MorpheApp/morphe-jvm/blob/eea3d096264aa21048329248e1ba45b771da3ec4/README.md) dan meluncurkannya di proses terpisah lewat `PatcherService` (AIDL) dan spawner native C `process_spawner.c` dengan IPC JSON-Lines melalui pipe file descriptor. Fallback ke ART tetap dipertahankan.
- **Format artefak bundel baru `.mpp` dan ekstensi `.mpe`**: Menggantikan `.rvp`/`.jar` dengan ekstensi `.mpp` untuk bundel patch (berisi bytecode JVM `.class` sekaligus `classes.dex` hasil D8 untuk Android) dan `.mpe` untuk ekstensi DEX terkompilasi ([PatchesPlugin.kt](https://github.com/MorpheApp/morphe-patches-gradle-plugin/blob/bd6d385debf7d0f5870987483a9467dfdb5e176d/src/main/kotlin/app/morphe/patches/gradle/PatchesPlugin.kt), [ExtensionPlugin.kt](https://github.com/MorpheApp/morphe-patches-gradle-plugin/blob/bd6d385debf7d0f5870987483a9467dfdb5e176d/src/main/kotlin/app/morphe/patches/gradle/ExtensionPlugin.kt)).
- **Indeks kelas patch dan signing Ed25519**: Bundel `.mpp` memuat indeks `META-INF/morphe/patch-classes` untuk menghindari pemindaian seluruh kelas saat loading, serta tanda tangan **Ed25519** berawalan `MorpheSig1` yang disematkan di komentar arsip ZIP ([PatchClassIndex.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/patch/PatchClassIndex.kt), [PatchBundleSignature.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/patch/PatchBundleSignature.kt)).
- **Migrasi koordinat publikasi ke Maven Central dan konsolidasi library**: Artefak utama telah dipindahkan dari GitHub Packages (`app.morphe:*`) ke Maven Central (`io.github.morpheapp:*`, plugin Gradle `software.morphe.patches`). Sementara itu, `morphe-library`, `multidexlib2`, `Apktool`, dan `PotHelper` telah diarsipkan.
- **Pembatasan merek (GPLv3 Section 7c) dan biner proprietary terbatas**: Hampir seluruh kode inti Morphe berada di bawah GPL-3.0 dengan tambahan klausul `NOTICE` Section 7b/7c yang melarang penggunaan nama "Morphe" untuk karya turunan. Selain itu, aset di `morphe-branding`, kode situs `morphe-website`, serta biner native `libpot.so` di `MicroG-RE` bersifat proprietary (bukan open source).

### Tabel Inventaris Lengkap 26 Repositori

Seluruh data status, bahasa utama, dan commit SHA diverifikasi langsung melalui GitHub API dan `git rev-parse HEAD`. Kolom lisensi mencerminkan isi aktual file `LICENSE`/`NOTICE` pada masing-masing repo.

| No | Repo | Peran Utama | Bahasa | Status | Lisensi Aktual (`LICENSE` / `NOTICE`) | Commit SHA yang Diteliti |
|---:|---|---|---|---|---|---|
| 1 | [`morphe-patcher`](https://github.com/MorpheApp/morphe-patcher) | Engine patching Dalvik DEX, resource ARSCLib, merge split APK, alignment, signing | Kotlin | Aktif | GPL-3.0 + `NOTICE` (7c: larangan nama Morphe) | [`745b7364f1`](https://github.com/MorpheApp/morphe-patcher/tree/745b7364f1f848a7dbfb97e6d4079f2115ca7c59) |
| 2 | [`ARSCLib`](https://github.com/MorpheApp/ARSCLib) | Fork `REAndroid/ARSCLib` untuk baca/tulis `resources.arsc` dan XML biner tanpa AAPT2 | Java | Aktif | Apache-2.0 | [`07bc67108b`](https://github.com/MorpheApp/ARSCLib/tree/07bc67108bf417ee768a0cb0ecc5eae3217d5dab) |
| 3 | [`smali`](https://github.com/MorpheApp/smali) | Fork `google/smali` (v3.0.10): assembler/disassembler DEX (`dexlib2`, `smali`, `baksmali`) | Java | Aktif | Dual: kode asal BSD-3-Clause (`build.gradle`), perubahan MorpheApp GPL-3.0 (`LICENSE`) | [`a68ae1212f`](https://github.com/MorpheApp/smali/tree/a68ae1212f05b36b47c7dd6c2deac2afe55a0958) |
| 4 | [`find-smali-usages-plugin`](https://github.com/MorpheApp/find-smali-usages-plugin) | Plugin Android Studio (Kotlin K2) untuk melacak, navigasi, dan refactor descriptor Smali | Java | Aktif | GPL-3.0-only | [`cf30b49591`](https://github.com/MorpheApp/find-smali-usages-plugin/tree/cf30b49591289fd2f99202532eed7f84014c1354) |
| 5 | [`morphe-patches`](https://github.com/MorpheApp/morphe-patches) | Bundel patch resmi (332 patch pada v2.8.0) beserta `extensions` runtime | Java / Kotlin | Aktif | GPL-3.0 + `NOTICE` (7b/7c) | [`99002f12e6`](https://github.com/MorpheApp/morphe-patches/tree/99002f12e624a9003d5379faf25a22adb9d04aa1) |
| 6 | [`morphe-patches-library`](https://github.com/MorpheApp/morphe-patches-library) | Library bersama `morphe-patches-library` dan `morphe-extensions-library` | Java / Kotlin | Aktif | GPL-3.0 + `NOTICE` (7c) | [`2f57b25a39`](https://github.com/MorpheApp/morphe-patches-library/tree/2f57b25a39e9587fbc92000b92a6492304c06586) |
| 7 | [`morphe-patches-gradle-plugin`](https://github.com/MorpheApp/morphe-patches-gradle-plugin) | Plugin Gradle (`software.morphe.patches`) untuk build `.mpp`, `.mpe`, D8, indeks, dan signing | Kotlin | Aktif | GPL-3.0 + tambahan Section 7c (`LICENSE`) | [`bd6d385deb`](https://github.com/MorpheApp/morphe-patches-gradle-plugin/tree/bd6d385debf7d0f5870987483a9467dfdb5e176d) |
| 8 | [`morphe-patches-template`](https://github.com/MorpheApp/morphe-patches-template) | Template repo patch pihak ketiga lengkap dengan D8 + AnimalSniffer dan CI `semantic-release` | Kotlin | Aktif | GPL-3.0 + `NOTICE` (7c) | [`14c57f5ed8`](https://github.com/MorpheApp/morphe-patches-template/tree/14c57f5ed8013ca20bc8e39b0b5fd558a859331e) |
| 9 | [`morphe-manager`](https://github.com/MorpheApp/morphe-manager) | Aplikasi Android (Compose) untuk patching, instalasi (non-root/root/Shizuku), dan update | Kotlin | Aktif | GPL-3.0 + `NOTICE` (7c) | [`ad23db9820`](https://github.com/MorpheApp/morphe-manager/tree/ad23db98208b8bd650a051ed70295890b5d660eb) |
| 10 | [`morphe-jvm`](https://github.com/MorpheApp/morphe-jvm) | Build dan mirror OpenJDK 25 Termux Android (`aarch64`, `arm`, `x86_64`) untuk `morphe-manager` | Shell | Aktif | MIT (`LICENSE.md`) untuk skrip/workflow; patch OpenJDK GPL-2.0 + Classpath Exception | [`eea3d09626`](https://github.com/MorpheApp/morphe-jvm/tree/eea3d096264aa21048329248e1ba45b771da3ec4) |
| 11 | [`morphe-desktop`](https://github.com/MorpheApp/morphe-desktop) | Aplikasi CLI (Picocli) dan GUI (Compose Desktop) untuk patching dan install via ADB | Kotlin | Aktif | GPL-3.0 + `NOTICE` (7b/7c) | [`663ed3efe3`](https://github.com/MorpheApp/morphe-desktop/tree/663ed3efe3245b786e5a6104d390693daa580b03) |
| 12 | [`jadb`](https://github.com/MorpheApp/jadb) | Fork `vidstige/jadb` dengan dukungan Shell v2 (sebelumnya dipakai `morphe-library`) | Java | Aktif | Apache-2.0 (`LICENSE.md`) | [`6fdaa5bec8`](https://github.com/MorpheApp/jadb/tree/6fdaa5bec8369487e6c9d0460f02ac9970709d34) |
| 13 | [`MicroG-RE`](https://github.com/MorpheApp/MicroG-RE) | Fork GmsCore (`app.morphe.android.gms`) untuk autentikasi akun Google non-root | Java | Aktif | Apache-2.0, **kecuali `libpot.so` (proprietary)** | [`3670704dcf`](https://github.com/MorpheApp/MicroG-RE/tree/3670704dcf8eb8e61af5c689b5cbb76d9fd8ca04) |
| 14 | [`quackjs-java`](https://github.com/MorpheApp/quackjs-java) | Deobfuscation signature player YouTube & transform `n` murni Java (tanpa WebView/QuickJS) | Java | Aktif | GPL-3.0-only | [`d2c86fc114`](https://github.com/MorpheApp/quackjs-java/tree/d2c86fc1142e7a8e144c3959d869492e91497f0b) |
| 15 | [`ejs`](https://github.com/MorpheApp/ejs) | Fork `yt-dlp/ejs` (solver JS eksternal untuk transform YouTube player via WebView) | TypeScript | Aktif | Unlicense | [`280f0b361b`](https://github.com/MorpheApp/ejs/tree/280f0b361b40115709f453ced76621f07b303e83) |
| 16 | [`libass-jni`](https://github.com/MorpheApp/libass-jni) | Binding JNI Android untuk `libass 0.17.5` (render subtitle ASS/SSA ke Bitmap) | C | Aktif | GPL-3.0 (plus lisensi dependensi native di `LICENSES_THIRD_PARTY.md`) | [`a1dcfe9d2b`](https://github.com/MorpheApp/libass-jni/tree/a1dcfe9d2b23b32d6705726eac935c3e91bbe024) |
| 17 | [`PotHelper`](https://github.com/MorpheApp/PotHelper) | Aplikasi offline pembuat PoToken (kini digantikan `MicroG-RE` v8.0+) | Java | **Arsip** | Apache-2.0 + `NOTICE`, dengan catatan biner native tidak kompatibel GPLv3 | [`21f3dad512`](https://github.com/MorpheApp/PotHelper/tree/21f3dad51235bfeea98624bb32bf70a8c8b090c9) |
| 18 | [`Apktool`](https://github.com/MorpheApp/Apktool) | Fork `iBotPeaches/Apktool` (legacy decoder/encoder resource sebelum migrasi ke ARSCLib) | Java | **Arsip** | Apache-2.0 | [`a3f22c3ab5`](https://github.com/MorpheApp/Apktool/tree/a3f22c3ab59860ee30312da8869e818648c24d38) |
| 19 | [`multidexlib2`](https://github.com/MorpheApp/multidexlib2) | Ekstensi multi-DEX untuk `dexlib2` (digantikan `DexReadWrite` internal di `morphe-patcher`) | Java | **Arsip** | GPL-3.0 (`LICENSE.txt`) | [`41cccc644c`](https://github.com/MorpheApp/multidexlib2/tree/41cccc644cf1804362f7aa2fae96a6ffe67ffd22) |
| 20 | [`morphe-library`](https://github.com/MorpheApp/morphe-library) | Library utilitas bersama untuk signing, repackaging, dan instalasi ADB (`jadb`) | Kotlin | **Arsip** | GPL-3.0 + `NOTICE` (7c) | [`da0d299736`](https://github.com/MorpheApp/morphe-library/tree/da0d2997365f17350a964b0ce04e41a7122eec46) |
| 21 | [`morphe-documentation`](https://github.com/MorpheApp/morphe-documentation) | Dokumentasi umum pengembangan dan troubleshooting (hard fork `revanced-documentation`) | Markdown | Aktif | Tidak ada file `LICENSE` | [`b3bc424103`](https://github.com/MorpheApp/morphe-documentation/tree/b3bc4241033027a605f2b7582f188b41aa7f6778) |
| 22 | [`morphe-website`](https://github.com/MorpheApp/morphe-website) | Situs statis Cloudflare Pages `morphe.software`, i18n, redirect, dan `assetlinks.json` | JavaScript | Aktif | **Copyrighted, bukan open source** (`README.md`) | [`a3a16de8f4`](https://github.com/MorpheApp/morphe-website/tree/a3a16de8f46f87b7bd0b46177cfc1b0edad91caf) |
| 23 | [`morphe-branding`](https://github.com/MorpheApp/morphe-branding) | Aset logo, wordmark, dan pedoman merek Morphe | Aset | Aktif | **Copyrighted, bukan open source** (`README.md`) | [`92e858695f`](https://github.com/MorpheApp/morphe-branding/tree/92e858695fa19fa04e9fcf4e0bddf0dbb2a7db50) |
| 24 | [`.github`](https://github.com/MorpheApp/.github) | Profil organisasi GitHub (`profile/README.md`) dan aset badge | Markdown | Aktif | Tidak ada file `LICENSE` | [`245e6ad66b`](https://github.com/MorpheApp/.github/tree/245e6ad66b51407879ae5a7922808f69cf41a443) |
| 25 | [`changelog`](https://github.com/MorpheApp/changelog) | Fork plugin `semantic-release` (`@MorpheApp/changelog`) untuk merakit `CHANGELOG.md` | JavaScript | Aktif | MIT | [`bd1d5aab2a`](https://github.com/MorpheApp/changelog/tree/bd1d5aab2a103879ddda6df6158deb6a9e7122ac) |
| 26 | [`nowinandroid`](https://github.com/MorpheApp/nowinandroid) | Fork `android/nowinandroid` yang disinkronkan otomatis untuk build *example app* | Kotlin | Aktif | Apache-2.0 (metadata repo) | [`ef6d320c01`](https://github.com/MorpheApp/nowinandroid/tree/ef6d320c013b0155a8a945a574e1a57ee92f1276) |

---

## 2. Arsitektur End-to-End & Alur Data

Ekosistem Morphe memisahkan **waktu build patch** (pengembangan & rilis `.mpp`), **waktu patching** (eksekusi `morphe-patcher` di Android maupun desktop), dan **waktu runtime aplikasi target** (eksekusi kode `extensions` yang disuntikkan ke APK serta komunikasi dengan `MicroG-RE`).

```mermaid
flowchart TD
    subgraph DEV["1. Waktu Build Bundel Patch"]
        PL["morphe-patches-library (patch-library + extension-library)"]
        P["morphe-patches (Kotlin patches + Java extensions)"]
        GP["morphe-patches-gradle-plugin (PatchesPlugin + ExtensionPlugin)"]
        PL --> P
        GP --> P
        P --> MPE["extensions/*.mpe (DEX terkompilasi R8/D8)"]
        MPE --> MPP["patches-x.y.z.mpp (ZIP/JAR: .class + classes.dex + .mpe + patch-classes + MorpheSig1)"]
        P --> MPP
        MPP --> META["patches-bundle.json (version, download_url, public_key)"]
    end

    subgraph CORE["2. Engine Patching"]
        MP["morphe-patcher"]
        SM["smali / dexlib2"]
        AR["ARSCLib"]
        MP --> SM
        MP --> AR
    end

    subgraph CLIENTS["3. Aplikasi Client"]
        MGR["morphe-manager (Compose Android)"]
        SVC["PatcherService (proses terpisah, AIDL)"]
        JVM["morphe-jvm (OpenJDK 25 libjava_exec.so)"]
        ART["ART Fallback"]
        DSK["morphe-desktop (Compose Desktop + Picocli CLI)"]
        ADB["ADB binary (AdbManager.kt)"]
        MGR --> SVC
        SVC --> JVM
        SVC -. fallback .-> ART
        JVM --> MP
        ART --> MP
        DSK --> MP
        DSK --> ADB
    end

    subgraph TARGET["4. Runtime di Perangkat Android"]
        APK["APK Target Hasil Patch (zipalign 4B / 16KB .so + apksig v2/v3)"]
        EXT["Kelas extensions/*.mpe (hook, settings, quackjs-java, libass-jni)"]
        GMS["MicroG-RE (app.morphe.android.gms + libpot.so)"]
        APK --> EXT
        EXT --> GMS
    end

    META --> MGR
    META --> DSK
    MPP --> MGR
    MPP --> DSK
    JVM --> APK
    ART --> APK
    DSK --> APK
```

### Urutan Siklus Hidup Eksekusi Patching

Diagram berikut menunjukkan bagaimana `morphe-manager` dan `morphe-patcher` berkoordinasi mulai dari pemilihan bundel sampai APK terpasang.

```mermaid
sequenceDiagram
    participant User as Pengguna / UI
    participant Mgr as morphe-manager (Main Process)
    participant Svc as PatcherService (AIDL Process)
    participant Host as HostMain (OpenJDK 25 Child)
    participant Engine as morphe-patcher
    participant Target as Installer (Session/Root/Shizuku)

    User->>Mgr: Pilih APK / APKM dan opsi patch
    Mgr->>Svc: bindService() -> IPatcherService.startJvm(launch, cmdFd, evtFd)
    Svc->>Host: libprocess_spawner fork() + execve(libjava_exec.so)
    Host-->>Mgr: HostEvent.Started (JSON-Line via events pipe)
    Mgr->>Host: HostCommand.Preload(bundles)
    Host->>Engine: Verifikasi Ed25519 + baca META-INF/morphe/patch-classes
    User->>Mgr: Mulai Patching
    Mgr->>Host: HostCommand.Run(requestFile)
    Host->>Engine: Patcher(config) + mergeExtension(.mpe)
    Engine->>Engine: Decode DEX/resource on-demand + bangun indeks PatchClasses
    Engine->>Engine: Eksekusi patch (sorted by name) -> finalize (urutan terbalik)
    Engine->>Engine: DexStripper (strip kelas termodifikasi) + IncrementalResourceEncoder
    Engine->>Engine: Repackage zipalign (16 KiB .so) + ApkSigner (v2/v3)
    Engine-->>Host: Flow<PatchResult> + PatcherProgress
    Host-->>Mgr: HostEvent.PatchSucceeded / TaskProgress / Finished
    Mgr->>Target: Install APK (SessionInstaller / RootInstaller / ShizukuInstaller)
```

---

## 3. Bedah Mendalam `morphe-patcher`, `ARSCLib`, & `smali`

### Arsitektur API Inti `morphe-patcher`

Versi yang dirujuk pada [`morphe-manager/gradle/libs.versions.toml`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/gradle/libs.versions.toml) dan [`morphe-desktop/gradle/libs.versions.toml`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/gradle/libs.versions.toml) adalah **`2.9.1`**. Repo `morphe-patcher` menargetkan JVM 11 (`JvmTarget.JVM_11` di [`build.gradle.kts`](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/build.gradle.kts)) dan mengunci dependensi `ARSCLib` (`07bc67108b`) serta `smali` (`a68ae1212f`) langsung ke commit hash via JitPack ([`gradle/libs.versions.toml`](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/gradle/libs.versions.toml)).

Evolusi penting yang terdokumentasi di [`docs/5_patcher_changes.md`](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/docs/5_patcher_changes.md) dan [`Patch.kt`](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/patch/Patch.kt):

- **Unifikasi kelas `Patch`**: Kelas `BytecodePatch`, `ResourcePatch`, dan `RawResourcePatch` masih dipertahankan sebagai *deprecated* demi kompatibilitas biner bundel lama, namun patch baru menggunakan kelas `Patch` tunggal yang dibuat lewat DSL `patch(...)`. Satu patch kini dapat mengakses fungsi global (seperti `classDefBy`, `mutableClassDefBy`, `document()`, `decode()`) terhadap `PatcherContext.current` karena patcher hanya memproses satu APK pada satu waktu ([PatcherContext.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/PatcherContext.kt), [BytecodePatchContext.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/patch/BytecodePatchContext.kt)).
- **Kompatibilitas perilaku lintas versi (`PatcherBehavior`)**: `PatcherConfig` membaca atribut `Patcher-Version` dari manifest bundel `.mpp` agar bundel yang dikompilasi untuk versi lama tetap mendapatkan perilaku historisnya (seperti pencocokan substring vs exact string di `Fingerprint`), kecuali dipaksa lewat `targetPatcherVersion` ([PatcherConfig.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/PatcherConfig.kt), [Patcher.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/Patcher.kt)).
- **Eksekusi dan `finalize`**: `Patcher.invoke()` mengurutkan `executablePatches` berdasarkan nama, mengeksekusi dependensi secara rekursif dengan memoization hasil (`executedPatches`), lalu menjalankan blok `finalize` dalam **urutan terbalik** (`asReversed()`) untuk patch yang berhasil ([Patcher.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/Patcher.kt)). Saat flag `validate = true`, patcher juga memeriksa `minSdk` pada `AppTarget`, memvalidasi bahwa semua metode dari interface yang ditambahkan via `addPatchInterface()` terimplementasi, dan melaporkan fingerprint atau patch yang lambat.
- **Kemudahan manipulasi Smali (v1.16 sampai v2.9)**: Penambahan `returnEarly()`/`returnLate()`, `findFreeRegister()`/`getFreeRegisterProvider()`, `addMethod()`, `ExternalLabel` di `addInstructions()`, register sementara otomatis (`t0`, `t1`, ...), dan penyesuaian otomatis format instruksi untuk register di atas `v15` ([docs/5_patcher_changes.md](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/docs/5_patcher_changes.md)).
- **Model `Compatibility` dan `Option`**: `Compatibility` menggantikan pasangan `Pair<String, Set<String>?>` lama dengan metadata lengkap: `packageName`, `name`, `description`, `apkFileType` (`APK_REQUIRED`, `APKM`, dll.), `appIconColor`, `signatures` (SHA-256 sertifikat APK asli), `formFactor`, dan daftar `AppTarget(version, minSdk, isExperimental, versionCodes)` ([Compatibility.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/patch/Compatibility.kt)).

### Mekanisme Bytecode Fingerprinting & Pengindeksan

Kelas [`Fingerprint`](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/Fingerprint.kt) mendefinisikan pencocokan metode Dalvik berdasarkan deklarasi kelas (`definingClass`, `superclass`, `interfaces`, atau `classFingerprint` berantai), tanda tangan metode (`name`, `accessFlags`, `isStatic`, `returnType`, `parameters`), `stringFilters`, `filters` (instruksi relatif), dan predikat `custom`.

Poin rekayasa paling menonjol:

1. **Pengindeksan di background (`PatchClasses`)**: Sesaat setelah DEX dibaca, `PatchClasses.startBuildingIndexes()` membangun indeks referensi instruksi dan `DeclaredMethodIndex` (berbasis bit/hash deklarasi metode) langsung dari byte DEX melalui `DexReferenceDecoder` ([PatchClasses.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/util/PatchClasses.kt)). Saat fingerprint di-resolve, `indexedCandidates()` menyaring kelas kandidat sebelum memindai instruksi satu per satu. Perubahan pada `MutableClass` dilacak melalui `ChangeStamps` dan `changedMethodsIndexValues()` agar kelas yang sudah dimodifikasi tetap sinkron.
2. **Pencocokan filter dengan *backtracking* penuh (mulai v2.0.0)**: Saat filter ke-N gagal cocok, patcher mencoba ulang filter sebelumnya ke instruksi kandidat berikutnya hingga kembali ke filter pertama (`retryAllFilters`), berbeda dari perilaku lama yang hanya mengulang filter pertama. Lokasi instruksi mendukung arah maju maupun mundur: `MatchAfterImmediately()`, `MatchAfterWithin(int)`, `MatchAfterLast()`, `MatchBeforeAnywhere()`, `MatchBeforeImmediately()`, `MatchBeforeWithin(int)`, dan `MatchBeforeFirst()`.
3. **Pencocokan literal resource**: Filter `resourceLiteral(ResourceType, name)` mencari instruksi yang memuat ID resource dari `resources.arsc` APK yang sedang di-patch, tanpa perlu hardcode ID integer.
4. **String exact match secara default**: Untuk bundel v2.0.0+, string mentah di `strings = listOf(...)` dicocokkan dengan `StringComparisonType.EQUALS` (bukan `CONTAINS`).
5. **Transisi dari DSL ke deklarasi kelas**: Fungsi `fingerprint { ... }` sudah *deprecated* karena mengaburkan nama fingerprint pada stack trace; konvensi modern mendorong deklarasi subclass/object `Fingerprint`.

### Multi-DEX, `smali`, dan `find-smali-usages-plugin`

- **Baca/tulis multi-DEX (`DexReadWrite`)**: Menggantikan `multidexlib2` dengan pembaca paralel (hingga 4 thread, minimal 250 kelas per segmen) yang memegang DEX asli di heap (`MemoryDexFile`) bila muat atau mengekstraknya sebagai `MappedFile` ke disk, dengan pelepasan mapping eksplisit agar tidak mengunci file di Windows ([DexReadWrite.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/dex/DexReadWrite.kt)). DEX versi 35 sampai 40 dapat disalin langsung, sedangkan versi 41 diperhatikan sebagai kemungkinan container multi-DEX.
- **Pemangkasan kelas in-place (`DexStripper`)**: Alih-alih membongkar dan merakit ulang ratusan ribu kelas yang tidak tersentuh, [`DexStripper`](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/dex/DexStripper.kt) mengedit buffer biner DEX asli secara langsung dengan memadatkan array `class_defs` dan `class_data_items` milik kelas yang dimodifikasi/dihapus, memperbarui pointer `class_data_off` dan `map_list`, lalu menulis ulang checksum Adler-32 serta SHA-1. Kelas hasil modifikasi ditulis terpisah sehingga ART tidak melihat definisi ganda.
- **Fork `smali`**: Repositori [`MorpheApp/smali`](https://github.com/MorpheApp/smali/tree/a68ae1212f05b36b47c7dd6c2deac2afe55a0958) adalah fork dari `google/smali` v3.0.10 (namespace `com.android.tools.smali`) dengan modul `util`, `dexlib2`, `baksmali`, dan `smali`.
- **Tooling IDE (`find-smali-usages-plugin`)**: Plugin Android Studio (IntelliJ Platform `262.0+`, wajib Kotlin K2) ini mengenali string descriptor kelas/metode DEX di kode Kotlin (misalnya `"Lexample/Hooks;->bind(I)V"`) sebagai referensi sah untuk *Find Usages*, *Go to Declaration*, *Code Vision*, *Rename*, *Move/Change Package*, dan *Change Signature* ([README.md](https://github.com/MorpheApp/find-smali-usages-plugin/blob/cf30b49591289fd2f99202532eed7f84014c1354/README.md)). Alat ini sangat berguna mengurangi bug string descriptor yang patah saat refactor extension.

### Manipulasi Binary Resources dengan `ARSCLib`

[`ARSCLib`](https://github.com/MorpheApp/ARSCLib/blob/07bc67108bf417ee768a0cb0ecc5eae3217d5dab/README.md) memanipulasi struktur AOSP `androidfw/ResourceTypes.h` (`TableBlock`, `PackageBlock`, `AndroidManifestBlock`, XML biner) sepenuhnya di Java/Kotlin tanpa proses eksternal `aapt`/`aapt2`. Di atasnya, `morphe-patcher` membangun:

- **Lazy / On-request decoding (`OnRequestDecoder`)**: Hanya `AndroidManifest.xml` yang di-decode di awal; file XML/resource lain di-decode hanya ketika patch memanggil `get()`, `document()`, atau `decode("res/values*/strings.xml")`. Bila tidak ada patch yang menyentuh resource, `resources.arsc` dan manifest disalin apa adanya ([docs/5_patcher_changes.md](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/docs/5_patcher_changes.md), [ArsclibResourceCoder.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/resource/coder/ArsclibResourceCoder.kt)).
- **Encoding inkremental (`IncrementalResourceEncoder`)**: Tabel resource APK input dijadikan sumber kebenaran; hanya file `values/*.xml` dan resource `res/` yang diubah atau ditambah oleh patch yang dikodekan ulang ke dalam `ApkModule` input ([IncrementalResourceEncoder.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/resource/coder/IncrementalResourceEncoder.kt)). Mode rebuild penuh tetap tersedia lewat properti sistem `morphe.patcher.fullResourceEncode`.
- **Merge split APK (`ApkMerger`)**: Diadaptasi dari `REAndroid/APKEditor`, memakai `ApkBundle` dari ARSCLib untuk menggabungkan paket split (`.apks`, `.xapk`, `.apkm`) menjadi satu APK mandiri, lengkap dengan ekstraksi file OBB ([ApkMerger.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/apk/ApkMerger.kt)).

### Injeksi Extension, Repackaging, Zipalign, & Signing

1. **Merge extension (`.mpe`)**: Ketika patch dijalankan, `BytecodePatchContext.mergeExtension()` membaca stream DEX dari `extensionStreamProviders`, melintasi seluruh `ClassDef`, lalu menggabungkannya dengan kelas aplikasi target lewat `ClassMerger` (yang juga menaikkan visibilitas kelas/superclass menjadi `public` bila diperlukan) ([BytecodePatchContext.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/patch/BytecodePatchContext.kt), [ClassMerger.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/util/ClassMerger.kt)).
2. **Repackaging & alignment (`ApkUtils`)**: Menggunakan `apkzlib` (`ZFile`) dengan `DeflateExecutionCompressor` paralel pada `COMPRESSION_LEVEL = 1` demi kecepatan (catatan di kode menyebut ukuran DEX hanya ~3% lebih besar daripada level 3, namun ~40% lebih cepat). Alignment default adalah **4 byte**, sedangkan file native library `.so` disejajarkan ke **16 KiB** (`1024 * 16`) agar kompatibel dengan perangkat Android berhalaman memori 16 KiB ([ApkUtils.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/apk/ApkUtils.kt)).
3. **Signing (`ApkSigner`)**: Di-hard-fork dari `revanced-library` dan menggunakan `com.android.tools.build:apksig` + BouncyCastle. Format keystore default adalah **PKCS12** (enkripsi kunci 3DES dengan 10.000 iterasi, sertifikat tidak dienkripsi agar terbaca baik di Android maupun OpenSSL 3), sambil tetap mendukung pembacaan **BKS** legacy dan **JKS** (di desktop) ([ApkSigner.kt](https://github.com/MorpheApp/morphe-patcher/blob/745b7364f1f848a7dbfb97e6d4079f2115ca7c59/src/main/kotlin/app/morphe/patcher/apk/ApkSigner.kt)). Skema tanda tangan yang didukung mencakup APK Signature Scheme v2 (minSdk 26) dan v3 (minSdk 28), plus opsi mempertahankan signature asli v1/v2 bila patch memintanya (`retainOriginalV1Signature()` / `retainOriginalV2Signature()`).

---

## 4. Bedah Mendalam Sistem Patch (`morphe-patches`, `morphe-patches-library`, `morphe-patches-gradle-plugin`, `morphe-patches-template`)

### Struktur `morphe-patches` & Aplikasi yang Didukung

Pada snapshot [`morphe-patches` v2.8.0](https://github.com/MorpheApp/morphe-patches/blob/99002f12e624a9003d5379faf25a22adb9d04aa1/patches-list.json) (`patches-list.json`), terdapat **332 patch** aktif yang terbagi ke dalam tiga aplikasi target utama dan satu kategori universal:

| Aplikasi / Kategori | Package Name | Format Input | Jumlah Patch | Versi Target di `Constants.kt` |
|---|---|---|---:|---|
| **YouTube** | `com.google.android.youtube` | `APK_REQUIRED` | **147** | `21.50.524` (exp), `21.49.128` (exp), `21.35.448`, `21.28.208`, `21.23.492`, `20.26.46` |
| **Reddit** | `com.reddit.frontpage` | `APKM` | **103** | `2026.51.0` (exp), `2026.50.0` (exp), `2026.49.0` (exp), `2026.40.0`, `2026.24.0`, `2026.10.0` (plus legacy `2024.02.0`) |
| **YouTube Music** | `com.google.android.apps.youtube.music` | `APK_REQUIRED` | **77** | `9.51.51` (exp), `9.50.51` (exp), `9.44.56` (exp), `9.35.54`, `9.15.51` |
| **Universal** | (semua aplikasi) | Semua | **5** | Tidak terikat versi tertentu |

Modul *extension* Android berada di bawah direktori `extensions/`: `all`, `assistant`, `music`, `reddit`, `shared`, `shared-youtube`, dan `youtube`, dengan satu konfigurasi ProGuard terpusat di `extensions/proguard-rules.pro` ([settings.gradle.kts](https://github.com/MorpheApp/morphe-patches/blob/99002f12e624a9003d5379faf25a22adb9d04aa1/settings.gradle.kts)). Direktori `patches/src/main/kotlin/app/morphe/patches/all/` menyimpan 7 file patch/helper umum (`CloneAppPatch`, `EnableAndroidDebuggingPatch`, `ChangeInstallerSource`, `OverrideCertificatePinningPatch`, `AddResourcesPatch`, `SpoofSignaturePatch`, `DisablePlayStoreUpdatesPatch`). Selain itu, folder `archive/` menyimpan arsip riwayat patch lama (`revanced.zip`, `rvx.zip`).

### Peran `morphe-patches-library`

Repo [`morphe-patches-library`](https://github.com/MorpheApp/morphe-patches-library/blob/2f57b25a39e9587fbc92000b92a6492304c06586/README.md) menerbitkan dua artefak berversi seragam ke Maven Central:

- **`io.github.morpheapp:morphe-patches-library`** (modul `:patch-library`): berisi helper patch dan patch siap pakai seperti `sharedExtensionPatch`, `resourceMappingPatch`, `CrashLogPatch`, `SpoofSignaturePatch`, `ChangePackageInstallerPatch`, `RemoveLinkVerificationPatch`, `GmsCorePackageQueriesPatch`, `HermesPatch`, `HexPatchBuilder`, `TransformInstructionsPatch`, `PatchListGenerator`, dan utilitas `BytecodeUtils`/`ResourceUtils`.
- **`io.github.morpheapp:morphe-extensions-library`** (modul `:extension-library`): kode runtime Android untuk disuntikkan ke aplikasi target (`Logger`, `Utils`, `StringRef`, `TrieSearch`/`StringTrieSearch`, dan kerangka preferensi `Setting`/`IntegerSetting`/`LongSetting`/`SharedPrefCategory`).

Polanya bersih: hanya modul `extensions/shared` yang mengemas `morphe-extensions-library` dengan `implementation` (menghasilkan `extensions/shared.mpe`), sementara modul extension lain memakainya dengan `compileOnly` agar tidak terjadi duplikasi kelas saat merge DEX ke APK target.

### Mekanisme Build Bundel `.mpp` oleh `morphe-patches-gradle-plugin`

Plugin [`software.morphe.patches`](https://github.com/MorpheApp/morphe-patches-gradle-plugin/blob/bd6d385debf7d0f5870987483a9467dfdb5e176d/README.md) terdiri dari tiga plugin Gradle: `SettingsPlugin`, `PatchesPlugin`, dan `ExtensionPlugin`. Alur perakitan artefak `.mpp`:

1. **Kompilasi extension (`.mpe`)**: `ExtensionPlugin` menerapkan `com.android.application` (`compileSdk = 37`, `minSdk = 23`, Java 17), mengambil output `minifyReleaseWithR8` (atau `mergeDexRelease` bila ProGuard tidak aktif), lalu menyalin file `.dex` sebagai `extensions/<nama>.mpe` ke resource proyek `patches` ([ExtensionPlugin.kt](https://github.com/MorpheApp/morphe-patches-gradle-plugin/blob/bd6d385debf7d0f5870987483a9467dfdb5e176d/src/main/kotlin/app/morphe/patches/gradle/ExtensionPlugin.kt)).
2. **Pemisahan dependensi `patcherProvided`**: `PatchesPlugin` menambahkan `io.github.morpheapp:morphe-patcher` dan `com.github.MorpheApp.smali:smali` ke konfigurasi `patcherProvided` sehingga tersedia saat kompilasi, namun **dikecualikan** saat membungkus fat JAR `.mpp` karena disediakan oleh host runtime ([PatchesPlugin.kt](https://github.com/MorpheApp/morphe-patches-gradle-plugin/blob/bd6d385debf7d0f5870987483a9467dfdb5e176d/src/main/kotlin/app/morphe/patches/gradle/PatchesPlugin.kt)).
3. **Penulisan `MANIFEST.MF` dan `META-INF/morphe/patch-classes`**: Task `jar` menghasilkan arsip berekstensi `.mpp` dengan atribut manifest `Name`, `Description`, `Version`, `Timestamp`, `Source`, `Author`, `Contact`, `Website`, `License`, dan `Patcher-Version`. Segera sesudahnya, `PatchClassIndex.write()` memuat metadata kelas tanpa menginisialisasi (`Class.forName(name, false, loader)`), mencatat kelas mana saja yang memiliki field/method `public static` bertipe `Patch`, serta menulis `version=1` dan `max-class-file-version=<versi>` ke `META-INF/morphe/patch-classes` ([PatchClassIndex.kt](https://github.com/MorpheApp/morphe-patches-gradle-plugin/blob/bd6d385debf7d0f5870987483a9467dfdb5e176d/src/main/kotlin/app/morphe/patches/gradle/PatchClassIndex.kt)).
4. **Kompilasi Android (`buildAndroid`) & signing Ed25519**: Task `buildAndroid` menjalankan **D8** (`CompilationMode.RELEASE`, `OutputMode.DexIndexed`, `minApiLevel = 26`) atas `.mpp` lalu menggabungkan `classes.dex` kembali ke dalam `.mpp` yang sama. Dengan demikian, **satu file `.mpp` bersifat hibrida**: dapat dimuat oleh JVM desktop via `URLClassLoader` (`.class`) maupun oleh ART di Android via `DexClassLoader` (`classes.dex`). Terakhir, bila `MORPHE_SIGNING_KEY` atau `morphe-signing.key` tersedia, `BundleSigning.sign()` memverifikasi kecocokannya dengan `morphe-signing.pub` lalu menambahkan komentar ZIP `MorpheSig1 <publicKeyBase64> <signatureBase64>` yang menandatangani digest SHA-256 seluruh isi arsip dengan komentar bernilai nol ([BundleSigning.kt](https://github.com/MorpheApp/morphe-patches-gradle-plugin/blob/bd6d385debf7d0f5870987483a9467dfdb5e176d/src/main/kotlin/app/morphe/patches/gradle/BundleSigning.kt)).

### Konvensi & Validasi di `morphe-patches-template`

[`morphe-patches-template`](https://github.com/MorpheApp/morphe-patches-template/blob/14c57f5ed8013ca20bc8e39b0b5fd558a859331e/patches/build.gradle.kts) menambahkan pagar kualitas yang sangat layak ditiru `Morph`:

- **Task `desugarPatchesClasses` + `checkAndroidApi` (AnimalSniffer)**: Mengonversi bytecode `.mpp` lewat D8 (`OutputMode.ClassFile`, `minApiLevel = 26`) lalu memeriksanya dengan AnimalSniffer terhadap signature Android API 26, mencegah pemakaian API JDK yang tidak tersedia di Android.
- **Alur rilis otomatis**: Menggunakan branch `dev` (pre-release untuk `feat:`/`fix:`) dan `main` (rilis stabil), dengan `generatePatchesList` untuk menghasilkan `patches-list.json` serta `patches-bundle.json` secara otomatis melalui CI.

---

## 5. Bedah Mendalam `morphe-manager` & `morphe-jvm` (Android)

### Tech Stack & Struktur Modul Android

[`morphe-manager`](https://github.com/MorpheApp/morphe-manager/tree/ad23db98208b8bd650a051ed70295890b5d660eb) (rilis `2.12.0` di `app-release.json`) terdiri dari dua modul Gradle: `:app` dan `:patcher-core` (kode bersama yang ikut dikompilasi ke host OpenJDK 25 dan dikemas ke aset) ([settings.gradle.kts](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/settings.gradle.kts)).

Ringkasan stack dari [`gradle/libs.versions.toml`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/gradle/libs.versions.toml) dan [`app/build.gradle.kts`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/app/build.gradle.kts):

- **Core**: `minSdk = 26`, `compileSdk = 37` (minor 1), Kotlin `2.4.21` (sengaja ditahan di 2.4 sampai ProGuard `7.10.0` mendukung metadata Kotlin 2.5), AGP `9.5.3`, Coroutines `1.11.0`, `kotlinx-serialization` `1.13.0`.
- **UI**: Jetpack Compose (`compose-bom 2026.12.00`), Material 3, `navigation-compose 2.10.2`, `haze 2.3.0` (efek blur), `coil 2.7.0` + `app-icon-loader-coil 1.5.0`, `reorderable 3.1.0`, SplashScreen `1.2.0`.
- **DI, State, & Background**: Koin `4.2.2` (`koin-android`, `koin-compose`, `koin-workmanager`), pola Redux ringan (`data/redux/Redux.kt`), WorkManager `2.12.0` (`UpdateCheckWorker`, `AutoBackupWorker`, `PatcherWorker`).
- **Penyimpanan & Jaringan**: Room `2.8.5` (KSP; entity untuk bundel, opsi patch, pilihan patch, signature APK, `SelectionSet`, `SeenPatch`), DataStore Preferences `1.3.0`, Ktor `3.6.3` (engine OkHttp + Content Negotiation JSON), Firebase Messaging (FCM BOM `35.3.0`).
- **Sistem & Instalasi**: `libsu 6.0.0` (root), `shizuku 13.1.5`, `hiddenapibypass 6.2`, `xz 1.13` (ekstraksi aset JVM terkompresi), `app.cash.licensee 1.14.1`.

### Metode Instalasi & Fitur Manajemen

Direktori [`domain/installer/`](https://github.com/MorpheApp/morphe-manager/tree/ad23db98208b8bd650a051ed70295890b5d660eb/app/src/main/java/app/morphe/manager/domain/installer) mendukung tiga jalur instalasi:

1. **Non-root (`SessionInstaller` / `IntentInstallActivity`)**: Menggunakan Android `PackageInstaller` Session API standar dan intent hand-off.
2. **Root mount (`RootInstaller`)**: Berbasis `libsu`, mendukung deteksi Magisk maupun *NoMount*, snapshot/restore APK stok (`moduleStockInfo`, `snapshotInstalledStock`), staging modul mount, dan recompiling pasca-unmount (`unmount(packageName, recompile = true)`).
3. **Shizuku (`ShizukuInstaller`)**: Instalasi lewat hak `com.android.shell` tanpa root.

Selain itu, Manager menyediakan verifikasi signature APK dan bundel Ed25519, manajemen keystore (impor/ekspor PKCS12, JKS, BKS), *batch patching*, *auto-backup* terjadwal, serta pemantauan `MountReplacedReceiver`.

### Analisis Mendalam `morphe-jvm` & IPC Out-of-Process JVM

Ini adalah salah satu desain paling penting di ekosistem Morphe.

#### 1. Bagaimana Runtime OpenJDK 25 Dibangun (`morphe-jvm`)
[`morphe-jvm`](https://github.com/MorpheApp/morphe-jvm/blob/eea3d096264aa21048329248e1ba45b771da3ec4/README.md) mem-build paket `openjdk-25` dari resep `termux-packages` untuk `aarch64`, `arm` (32-bit), dan `x86_64`, lalu menambal 4 masalah nyata Android melalui [`prepare.sh`](https://github.com/MorpheApp/morphe-jvm/blob/eea3d096264aa21048329248e1ba45b771da3ec4/prepare.sh):

- **`build.sh.diff`**: Mengaktifkan kembali GC **G1** pada ARM 32-bit (dengan LTO tetap mati). Hasil pengujian di README: patching TikTok di Redmi 9 turun dari **194 detik** (SerialGC) menjadi **132 detik** (G1).
- **`morphe-0001-arm-align-DataLayout-header-to-cells.patch`**: Memperbaiki infinite loop pada build Clang ARM 32-bit akibat mismatch alignment CAS 8-byte vs sel profil 4-byte pada header `DataLayout`.
- **`morphe-0002-cds-sort-metadata-objects-without-qsort.patch`**: Menghindari degradasi kuadratik `qsort()` Bionic Android (sampai Android 16) saat menulis arsip AOT/CDS, menggantinya dengan partisi satu lintasan.
- **`morphe-0003-arm-pass-math-intrinsic-doubles-in-core-registers-with-softfp.patch`**: Memperbaiki hasil acak `Math.pow`, `sqrt`, `sin`, `String.format` di interpreter ARM 32-bit karena mismatch ABI `softfp` vs `hard-float`.

Skrip [`bundle.sh`](https://github.com/MorpheApp/morphe-jvm/blob/eea3d096264aa21048329248e1ba45b771da3ec4/bundle.sh) mengemas `openjdk-<arch>.tar.xz` beserta shared library Termux (`libandroid-spawn.so`, `libc++_shared.so`, `libz.so.1`) dan memeriksa graf `NEEDED` via `readelf` terhadap library sistem Android (`libc.so`, `libdl.so`, `libm.so`, `liblog.so`).

#### 2. Bagaimana `morphe-manager` Memaketkan & Menjalankan JVM
- **Pemangkasan `jlink` + Delta Image**: `PrepareEmbeddedJvmTask` di `buildSrc` mengunduh rilis `morphe-jvm` yang di-pin lewat SHA-256 pada `app/build.gradle.kts`, lalu menautkan hanya 7 modul: `java.base`, `java.logging`, `java.xml`, `java.sql`, `jdk.unsupported`, `jdk.charsets`, dan `java.management` ([app/build.gradle.kts](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/app/build.gradle.kts)). Untuk menghemat ukuran APK universal, image `lib/modules` untuk ABI non-utama disimpan sebagai delta biner sederhana (`OP_COPY`, `OP_DATA`, `OP_END` + CRC-32) dan direkonstruksi di perangkat oleh [`JvmImageDelta.kt`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/app/src/main/java/app/morphe/manager/patcher/runtime/jvm/JvmImageDelta.kt).
- **Kepatuhan W^X Android (`libjava_exec.so`)**: Karena Android hanya mengizinkan eksekusi binary dari `nativeLibraryDir`, launcher `bin/java` dikemas sebagai native library bernama **`libjava_exec.so`**.
- **Trust Store CA Sistem Manual (`JvmTrustStore`)**: Runtime tidak menyertakan `cacerts`. Agar patch yang mengunduh aset lewat HTTPS di dalam HotSpot JVM mempercayai CA sistem Android, [`JvmTrustStore.kt`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/app/src/main/java/app/morphe/manager/patcher/runtime/jvm/JvmTrustStore.kt) membaca alias berawalan `system:` dari `AndroidCAStore` dan merakit file biner **JKS** (magic `0xFEEDFEED`, password default `"changeit"`) secara manual ke disk.
- **Peluncuran Child Process via C (`process_spawner.c`)**: [`PatcherService`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/app/src/main/java/app/morphe/manager/patcher/runtime/PatcherService.kt) berjalan di proses Android tersendiri (terikat via AIDL `IPatcherService.Stub()`). Saat `startJvm()` dipanggil, kode native [`process_spawner.c`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/app/src/main/cpp/process_spawner.c) melakukan `fork()`, memasang `prctl(PR_SET_PDEATHSIG, SIGKILL)` agar anak mati bersama parent, **mereset signal mask dan semua signal handler** (karena ART memblokir sinyal yang dibutuhkan HotSpot), mengarahkan `stdin` ke `/dev/null` dan `stdout`/`stderr` ke `outputSink`, menutup seluruh FD kecuali `keepFds`, lalu memanggil `execve()` ke `libjava_exec.so` dengan argumen `-Xmx`, `-Xms`, serta `-XX:ReservedCodeCacheSize` (pada 32-bit).

#### 3. Protokol IPC JSON-Lines & Watchdog
- **Transport**: Dua pasang `ParcelFileDescriptor.createPipe()` (`commands` dan `events`) diteruskan ke proses JVM sebagai path `/proc/self/fd/<fd>`. Format pesannya adalah **JSON-Lines** (satu objek `@Serializable` per baris) yang dibangun dari modul bersama `:patcher-core` ([HostCommand.kt](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/patcher-core/src/main/kotlin/app/morphe/manager/patcher/host/HostCommand.kt), [HostEvent.kt](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/patcher-core/src/main/kotlin/app/morphe/manager/patcher/host/HostEvent.kt)).
- **Daftar pesan**:
  - `HostCommand`: `preload(bundles)`, `run(requestFile)`.
  - `HostEvent`: `started`, `jvm_ended(status, output)` (mendeteksi sinyal crash seperti `SIGSEGV`, `SIGSYS`, dll.), `log`, `step`, `split`, `patches`, `patch_executing`, `patch`, `task`, `patch_failed`, `patches_done`, dan `finished`.
- **Ketahanan (`HostMain.kt`)**: Menyediakan **GC overhead watchdog** (`GcOverheadWatch`) yang memakai array teralokasi di awal dan pesan `GC_OVERHEAD_FAILURE` yang di-encode sebelum dibutuhkan: bila pengumpulan sampah memakan >60% dari jendela 120 detik (polling 10 detik), host langsung menulis event gagal lalu memanggil `Runtime.getRuntime().halt(0)`. Terdapat juga **stall watchdog** (`STALL_TIMEOUT = 5 menit`) yang mengambil thread dump untuk diagnosa ([HostMain.kt](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/patcher-core/src/main/kotlin/app/morphe/manager/patcher/host/HostMain.kt)).

#### 4. Mengapa Out-of-Process JVM Dipilih?
1. **Isolasi sinyal & ruang alamat dari ART**: HotSpot dan ART sama-sama bergantung pada handler sinyal (`SIGSEGV`, dll.) dan alokasi ruang alamat besar; tidak aman menjalankan keduanya dalam satu proses yang sama.
2. **Batas heap lebih longgar dan prediktif**: Heap ART dibatasi ketat oleh OEM Android, sedangkan proses OpenJDK 25 terpisah dapat mengatur `-Xmx` dan menggunakan G1GC secara penuh.
3. **Ketahanan UI & pembatalan bersih**: Jika sistem melakukan OOM-kill atau pengguna membatalkan patching di tengah jalan, hanya proses anak/layanan yang berhenti (`PR_SET_PDEATHSIG`), sementara aplikasi utama tetap hidup untuk menampilkan diagnosa (`ApplicationExitInfo` / exit signal).
4. **Dukungan fitur JDK penuh & preloading**: Patch yang memakai pustaka Java standar atau `.class` JVM berjalan identik dengan desktop, dan host dapat di-preload saat pengguna masih memilih patch.

---

## 6. Bedah Mendalam `morphe-desktop` & `jadb`

### Tech Stack & Struktur Modul `morphe-desktop`

[`morphe-desktop`](https://github.com/MorpheApp/morphe-desktop/tree/663ed3efe3245b786e5a6104d390693daa580b03) adalah aplikasi ganda **CLI + GUI lintas platform** (Windows, macOS, Linux; membutuhkan JRE 21+ atau instalasi Homebrew `brew install morphe`). Stack utama dari [`gradle/libs.versions.toml`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/gradle/libs.versions.toml) dan [`build.gradle.kts`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/build.gradle.kts):

- **Core**: Kotlin `2.5.0`, `morphe-patcher 2.9.1`, `ARSCLib 07bc67108b`, Coroutines `1.11.0`, `kotlinx-serialization 1.13.0`.
- **CLI**: **Picocli `4.7.7`** dengan subcommand di [`MainCommand.kt`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/src/main/kotlin/app/morphe/desktop/command/MainCommand.kt): `patch`, `list-patches`, `list-compatible-versions`, `options`, dan `utility` (`clear-cache`, `install`, `uninstall`, `update`).
- **GUI**: **Compose Desktop `1.13.0`** (Skiko multi-target Win/macOS/Linux x64 & arm64), Material 3 `1.13.0`, `navigation-compose 2.10.0`, Koin `4.2.2`, `filekit-dialogs 0.17.1` (file picker native OS), `jna 5.19.1` (pewarnaan title bar Windows DWM), `oshi-core 7.9.0` (telemetri CPU/IO lintas platform), `aboutlibraries 15.3.0`.
- **Jaringan**: Ktor Client `3.6.2` (OkHttp + JSON).

### Fakta Penting Mengenai `jadb` vs `AdbManager`

Salah satu temuan kunci riset ini: **`morphe-desktop` saat ini sudah tidak bergantung pada [`jadb`](https://github.com/MorpheApp/jadb/tree/6fdaa5bec8369487e6c9d0460f02ac9970709d34)**.

- Repo `jadb` (`app.morphe:jadb:1.2.4-SNAPSHOT`, fork Apache-2.0 dari `vidstige/jadb` dengan tambahan Shell v2) hanya ditemukan di referensi [`morphe-library`](https://github.com/MorpheApp/morphe-library/blob/da0d2997365f17350a964b0ce04e41a7122eec46/gradle/libs.versions.toml) yang kini telah diarsipkan.
- Sebagai gantinya, `morphe-desktop` memakai [`AdbManager.kt`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/src/main/kotlin/app/morphe/engine/util/AdbManager.kt) yang mencari binary `adb`/`adb.exe` di `PATH` atau direktori SDK/Homebrew standar, mengecek daemon via soket TCP `127.0.0.1:5037`, lalu menjalankan operasi perangkat dan *spoof installer attribution* (seperti `com.amazon.venezia`, `com.sec.android.app.samsungapps`, `org.fdroid.fdroid`, dll.) langsung lewat CLI `adb`.

### Manajemen Bundel, Opsi, dan Keystore di Desktop

- **Sumber patch multi-provider**: [`RemotePatchSourceFactory.kt`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/src/main/kotlin/app/morphe/engine/patches/RemotePatchSourceFactory.kt) mengenali URL **GitHub** (termasuk **GitHub PR** `github.com/owner/repo/pull/123`), **GitLab**, **Codeberg**, endpoint **JSON** bebas, maupun deep-link `https://morphe.software/add-source?<host>=owner/repo`.
- **Verifikasi Ed25519 terintegrasi**: [`PatchRepository.kt`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/src/main/kotlin/app/morphe/engine/patches/PatchRepository.kt) memverifikasi setiap bundel `.mpp` menggunakan `PatchBundleSignature.verify()` dan mengunci kunci publik resmi `MorpheApp/morphe-patches` (`g8Ys9leTu2yeixojeR35HrNkK6eOSLpA6nNIizRutqI=`). Bila penanda tangan berubah, ia melempar `PatchBundleSignerChangedException`.
- **Keystore**: [`KeystoreService.kt`](https://github.com/MorpheApp/morphe-desktop/blob/663ed3efe3245b786e5a6104d390693daa580b03/src/main/kotlin/app/morphe/engine/util/KeystoreService.kt) membungkus `ApkSigner` dari `morphe-patcher` untuk membaca PKCS12/BKS/JKS dan membuat keystore PKCS12 baru (masa berlaku default 8 tahun).

---

## 7. Komponen Pendukung, Evolusi Arsip, & Ekosistem Web/Update

### Komponen Pendukung Aktif

- **[`MicroG-RE`](https://github.com/MorpheApp/MicroG-RE/blob/3670704dcf8eb8e61af5c689b5cbb76d9fd8ca04/README.md)**: Fork GmsCore dengan package name `app.morphe.android.gms` (dirilis dalam 6 varian: universal, `arm64-v8a`, `armeabi-v7a`, masing-masing versi ikon dan `-noicon`). Menjadi penyedia layanan akun Google untuk aplikasi hasil patch non-root. **Catatan penting**: sejak MicroG 8.0, fitur pembuatan PoToken disatukan di sini melalui biner native **`libpot.so`** yang dinyatakan *Copyright 2026 Morphe, All rights reserved* dan dilarang disalin atau didistribusikan ulang oleh fork/karya turunan.
- **[`quackjs-java`](https://github.com/MorpheApp/quackjs-java/blob/d2c86fc1142e7a8e144c3959d869492e91497f0b/README.md)**: Fork `MetrolistGroup/quackjs` yang menyediakan deobfuscation signature player YouTube dan transform parameter `n` murni dalam Java (min SDK 26, **tanpa** QuickJS, JNI, WebView, atau engine JS umum). Dipakai `morphe-patches` pada versi `0.2.0` (`io.github.morpheapp:quackjs-java`).
- **[`ejs`](https://github.com/MorpheApp/ejs/blob/280f0b361b40115709f453ced76621f07b303e83/README.md)**: Fork `yt-dlp/ejs` berlisensi Unlicense. Di `morphe-patches`, file hasil build-nya disematkan sebagai [`patches/src/main/resources/spoof/raw/yt.solver.core.js`](https://github.com/MorpheApp/morphe-patches/blob/99002f12e624a9003d5379faf25a22adb9d04aa1/patches/src/main/resources/spoof/raw/yt.solver.core.js) untuk jalur deobfuscation berbasis WebView (sementara `quackjs-java` menjadi opsi pengganti tanpa WebView).
- **[`libass-jni`](https://github.com/MorpheApp/libass-jni/blob/a1dcfe9d2b23b32d6705726eac935c3e91bbe024/README.md)**: Binding JNI Android untuk `libass 0.17.5` (API 26+, `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`, alignment 16 KB, build deterministik). Dipakai oleh `morphe-patches` (`io.github.morpheapp:libass-jni:0.1.2`) di `extensions/youtube/.../captions/NekoCapAssLayer.java` untuk merender subtitle ASS/SSA ke Bitmap `ARGB_8888`.

### Evolusi Repo yang Diarsipkan (`isArchived: true`)

| Repo Arsip | Mengapa Dipensiunkan | Pengganti Aktual di Ekosistem |
|---|---|---|
| [`PotHelper`](https://github.com/MorpheApp/PotHelper/blob/21f3dad51235bfeea98624bb32bf70a8c8b090c9/README.md) | README secara eksplisit menyatakan *"PotHelper has been superseded by Morphe MicroG"*. Biner native tertutup di dalamnya juga memunculkan masalah kompatibilitas GPLv3. | `MicroG-RE` v8.0+ (`app.morphe.android.gms`) dengan `libpot.so` terintegrasi. |
| [`Apktool`](https://github.com/MorpheApp/Apktool/tree/a3f22c3ab59860ee30312da8869e818648c24d38) | Arsitektur resource coder lama berbasis Apktool lambat dan memicu rebuild penuh `resources.arsc`/XML. | `ARSCLib` + `ArsclibResourceCoder` + `IncrementalResourceEncoder` di `morphe-patcher`. |
| [`multidexlib2`](https://github.com/MorpheApp/multidexlib2/tree/41cccc644cf1804362f7aa2fae96a6ffe67ffd22) | Fungsi baca/tulis multi-DEX paralel dan integrasi memori kini diimplementasikan khusus sesuai kebutuhan patcher (termasuk *in-place stripping*). | `DexReadWrite`, `MappedFile`, `MemoryDexFile`, dan `DexStripper` langsung di dalam `morphe-patcher`. |
| [`morphe-library`](https://github.com/MorpheApp/morphe-library/tree/da0d2997365f17350a964b0ce04e41a7122eec46) | Perannya sebagai perantara signing/repackaging/ADB terpecah dan terserap langsung ke modul konsumennya (terlihat dari komentar *"Code hard forked from revanced-library"* di `ApkSigner.kt` dan `ApkUtils.kt`). | `ApkSigner`, `ApkUtils`, `ApkMerger` di `morphe-patcher`; `AdbManager.kt` di `morphe-desktop`; `domain/installer/` di `morphe-manager`. |

### Ekosistem Web, Dokumentasi, `nowinandroid`, & Mekanisme Update

- **Distribusi & auto-update langsung via JSON**: [`morphe-manager/util/Constants.kt`](https://github.com/MorpheApp/morphe-manager/blob/ad23db98208b8bd650a051ed70295890b5d660eb/app/src/main/java/app/morphe/manager/util/Constants.kt) mengaktifkan `USE_MANAGER_DIRECT_JSON = true` dan `USE_PATCHES_DIRECT_JSON = true`. Klien mengambil manifest statis langsung dari branch `main` (stabil) atau `dev` (pre-release) tanpa membebani kuota GitHub REST API:
  - Aplikasi Manager: `app-release.json` (`created_at`, `description`, `download_url`, `signature_download_url` `.asc`, `version`).
  - Bundel Patch: `patches-bundle.json` (`created_at`, `description`, `download_url` `.mpp`, `signature_download_url`, `version`, `public_key`).
- **API & layanan situs (`morphe-website`)**: Dideploy ke Cloudflare Pages (`wrangler.toml`, output `public/`) dengan 23+ file lokalisasi `public/locales/*.json`, App Links `.well-known/assetlinks.json` untuk `app.morphe.manager`, serta redirect `/download` dan `/microg/download`. `Constants.kt` Manager juga merujuk endpoint `https://api.morphe.software` (`/v2/blocked-sources`, `/v2/people`, `/v2/people-summaries`) dan direktori komunitas `https://morphe-patches.software`.
- **CI/CD & `changelog`**: Repo [`changelog`](https://github.com/MorpheApp/changelog/tree/bd1d5aab2a103879ddda6df6158deb6a9e7122ac) menyediakan plugin `semantic-release` (`@MorpheApp/changelog`) untuk menghasilkan `CHANGELOG.md` secara otomatis lintas repo.
- **Peran `nowinandroid`**: Berdasarkan workflow GitHub-nya (`SyncUpstream.yml`, `Build.yaml`, `Release.yml`, `ReleaseFork.yml`, `NightlyBaselineProfiles.yaml`) dan pesan commit terbaru (`"Add GitHub workflows to automatically sync + build example app"`), [`MorpheApp/nowinandroid`](https://github.com/MorpheApp/nowinandroid/tree/ef6d320c013b0155a8a945a574e1a57ee92f1276) bukan bagian dari kode runtime Morphe, melainkan fork aplikasi contoh Compose yang disinkronkan dari upstream untuk membangun *example app* pengujian/demonstrasi.

---

## 8. Panduan & Blueprint Arsitektur untuk Me-remake (`Morph`)

### Urutan Pembangunan Komponen (Dependency Graph)

Jika `Morph` ingin membangun ekosistem modding yang bersih, modular, dan mudah dirawat, urutan pembangunan dari fondasi ke client mengikuti graf dependensi berikut:

```mermaid
flowchart LR
    T1["1. Fondasi DEX & Resource: smali/dexlib2 + ARSCLib"] --> T2["2. Core Patching Engine: morph-patcher (Fingerprint, DexStripper, IncrementalResourceEncoder, ApkMerger, ApkSigner)"]
    T2 --> T3["3. Build Tooling & SDK: morph-patches-gradle-plugin + morph-patches-library"]
    T3 --> T4["4. Ekosistem Patch: morph-patches + extensions + template"]
    T2 --> T5["5. Desktop Client: morph-desktop (CLI + GUI + ADB CLI)"]
    T2 --> T6["6. Runtime Android: morph-jvm (atau strategi runtime pilihan)"]
    T6 --> T7["7. Android Manager: morph-manager (Compose + PatcherService IPC + Installers)"]
    T4 --> T5
    T4 --> T7
    T8["8. Komponen Pendukung: MicroG alternatif bebas biner proprietary, deobfuscator JS"] --> T4
```

### Keputusan Arsitektur Kunci & Trade-off untuk `Morph`

1. **Manipulasi resource: Pertahankan ARSCLib vs AAPT2**
   - *Rekomendasi*: Pertahankan pendekatan **ARSCLib + incremental encoding**. Tanpa AAPT2, `Morph` bebas dari biner eksternal per platform dan mampu melakukan patch APK besar jauh lebih cepat karena hanya menulis ulang entri resource yang berubah.
   - *Trade-off*: ARSCLib tidak seketat AAPT2 dalam memvalidasi sintaks XML sehingga butuh unit test resource encoding yang solid (seperti di `morphe-patcher/src/test/.../resource/`).

2. **Eksekusi di Android: Out-of-process OpenJDK vs Pure-ART vs Rust/Native**
   - *Out-of-process JVM (pola Morphe)*: Paling kompatibel dengan ekosistem Kotlin/Java/smali/ARSCLib yang ada, heap fleksibel dengan G1GC, dan aman dari konflik sinyal ART. Kekurangannya: kompleksitas tinggi (`morphe-jvm` build farm Termux, patch Clang ARM 32-bit, `libjava_exec.so`, `JvmImageDelta`, `JvmTrustStore`), serta menambah ukuran APK.
   - *Pure-ART di proses terpisah*: Jauh lebih sederhana dan ukuran APK kecil, namun dibatasi heap ART milik OEM dan rentan OOM pada APK raksasa seperti YouTube atau TikTok.
   - *Opsi bertahap untuk `Morph`*: Mulai dengan **engine JVM tunggal + `morph-desktop` CLI/GUI** untuk memvalidasi format bundel dan engine inti, lalu tambahkan **`PatcherService` proses terpisah (ART dulu)** di Android. Bila target APK besar mulai terkena batas memori ART, barulah adopsi bundling OpenJDK modular (`jlink`) dengan IPC JSON-Lines. Jika kelak mempertimbangkan Rust untuk lapisan zip/DEX stripper/signing, simpan sebagai modul akselerator terpisah tanpa harus menulis ulang ekosistem patch sejak awal.

3. **Format bundel patch & keamanan rantai pasok**
   - Adopsi desain bundel hibrida (setara `.mpp`) dengan pemisahan `patcherProvided`, indeks kelas (`META-INF/<app>/patch-classes`) agar loading instan, dan atribut versi engine (`Patcher-Version`) di manifest agar bundel lama tidak mendadak patah.
   - **Wajib** terapkan signing asimetris **Ed25519** sejak v1 (seperti `MorpheSig1` di komentar ZIP) dan *pinning* kunci publik di manifest sumber (`patches-bundle.json`). Jangan bergantung pada URL rilis tanpa verifikasi tanda tangan.

4. **Strategi *fingerprinting* & pengujian**
   - Terapkan pengindeksan instruksi dan metode deklarasi sejak awal (pola `PatchClasses`), dukungan *backtracking* penuh pada filter instruksi, dan `resourceLiteral()` agar patch tahan terhadap obfuskasi ProGuard/R8 antar versi aplikasi target.
   - Gunakan mode `validate = true` di CI yang memeriksa keunikan match fingerprint, kesesuaian `minSdk`, kelengkapan metode interface, dan kompatibilitas API Android 26 (D8 + AnimalSniffer).

5. **Integrasi ADB di desktop**
   - Ikuti keputusan terbaru `morphe-desktop`: **panggil binary `adb` langsung** dengan deteksi `PATH` dan soket `127.0.0.1:5037`, alih-alih memelihara fork `jadb` sendiri. Ini mengurangi beban pemeliharaan protokol ADB/Shell v2.

6. **Distribusi rilis & update**
   - Gunakan pendekatan manifest statis JSON (`app-release.json` dan `patches-bundle.json` per branch `main`/`dev`) agar klien tidak terkena *rate limit* GitHub API dan mudah mendukung sumber patch pihak ketiga (GitHub, GitLab, Codeberg, maupun URL JSON bebas).

### Rambu Hukum & Kepatuhan Lisensi Open-Source

Sebelum memakai ulang satu baris kode pun dari `MorpheApp`, `Morph` wajib mematuhi ketentuan lisensi aktual yang ditemukan di tiap repo:

1. **Komponen Copyleft Kuat (GPL-3.0) dan Klausul Section 7b/7c**:
   - `morphe-patcher`, `morphe-patches`, `morphe-patches-library`, `morphe-patches-gradle-plugin`, `morphe-patches-template`, `morphe-manager`, `morphe-desktop`, `quackjs-java`, `libass-jni`, `find-smali-usages-plugin`, serta perubahan Morphe di `smali` berada di bawah **GPL-3.0**.
   - Jika `Morph` mendistribusikan karya turunan dari repo tersebut, kode sumber `Morph` **wajib** tetap di bawah lisensi GPL-3.0 yang kompatibel dan menyertakan teks `NOTICE` asli (Section 7b).
   - Berdasarkan **Section 7c** pada `NOTICE` dan `LICENSE`, `Morph` **tidak boleh** memakai nama "Morphe", logo, atau branding yang mirip/menyesatkan sebagai identitas utama. Penggunaan nama baru `Morph` harus secara visual dan tekstual jelas terpisah dari Morphe; rujukan kepada Morphe hanya boleh bersifat faktual/deskriptif (misalnya "berdasarkan/kompatibel dengan konsep Morphe").
   - Untuk *clean-room remake* dengan lisensi permisif (misalnya MIT/Apache-2.0), `Morph` **tidak boleh** menyalin kode dari repo GPL-3.0 di atas, dan hanya boleh memanfaatkan pustaka permisif seperti `ARSCLib` (Apache-2.0), `jadb` (Apache-2.0), `ejs` (Unlicense), `google/smali` upstream (BSD-3-Clause), atau implementasi baru dari nol.

2. **Biner & Aset Proprietary (Dilarang Keras Disalin)**:
   - **`libpot.so` di `MicroG-RE`**: Secara tegas dinyatakan *Copyright 2026 Morphe, All rights reserved* dan **dilarang** digunakan atau didistribusikan oleh fork maupun karya turunan. Jika `Morph` membutuhkan dukungan GmsCore non-root, gunakan upstream microG/GmsCore Apache-2.0 murni atau implementasi mandiri.
   - **`morphe-branding`**: Seluruh logo, ikon, dan wordmark dilindungi hak cipta dan tidak berada di bawah lisensi open source.
   - **`morphe-website`**: Dinyatakan secara eksplisit *"copyrighted and not licensed under open source terms"*. Bangun situs/landing page `Morph` sendiri dari nol.
   - **`PotHelper` (arsip)**: Memuat biner native tanpa source code sehingga README memperingatkan ketidakcocokannya bila ditautkan/didistribusikan bersama kode GPLv3.

3. **Distribusi OpenJDK (`morphe-jvm`)**:
   - Skrip dan workflow berlisensi MIT, tetapi biner dan patch OpenJDK berada di bawah **GPL-2.0 with Classpath Exception**. Bila `Morph` memaketkan build OpenJDK sendiri di APK Android, wajib turut menyediakan *corresponding source code* beserta resep/patch yang dipakai pada halaman rilis (sebagaimana dilakukan `morphe-jvm` dengan `openjdk-recipe.tar.xz` dan `openjdk-source.tar.gz`).

4. **Repo tanpa file `LICENSE`**:
   - `morphe-documentation` dan `.github` tidak memiliki file `LICENSE` eksplisit (dan catatan di `morphe-documentation` menyebut hard fork dari `revanced-documentation`). Perlakukan sebagai referensi bacaan saja dan tulis dokumentasi `Morph` secara orisinal.
