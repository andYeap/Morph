# DESIGN.md

> **Status:** Kontrak visual terkunci. Baca dokumen ini sebelum membuat atau mengubah layar, tema, maupun komponen UI pada `Morph`.

## 1. Tesis Estetika & Mode

- **Gaya:** Swiss Editorial Minimalism (*Precision Daily-Driver*)
- **Platform & Stack:** Android (`morph-manager`) & Desktop (`morph-desktop`: Linux, Windows, macOS) berbasis Kotlin + Compose Multiplatform
- **Mode Utama:** `Operate` (meja kerja inspeksi kriptografi, **Security Audit**, dan patching APK)
- **Gambaran Satu Kalimat:** Meja kerja keamanan bergaya editorial Swiss yang hening, tajam, dan bebas distraksi; struktur dibangun melalui tipografi presisi serta garis grid `1dp` alih-alih tumpukan kartu dan efek dekoratif.

## 2. Referensi (`Adopt / Drop`)

| Referensi | Sumber | Adopt | Drop |
| :--- | :--- | :--- | :--- |
| Vercel Geist | [vercel.com/geist/introduction](https://vercel.com/geist/introduction) | Pembagian bidang dengan *hairline* `1dp`, CTA monokrom hitam-putih kontras tinggi, pasangan `Geist Sans` + `Geist Mono`, ketiadaan bayangan blur | Pola interaksi khusus *hover* web yang tidak terlihat pada layar sentuh Android |
| Linear | [linear.app](https://linear.app) | Kepadatan data rapi dalam bidang datar tanpa kartu berlapis, hierarki baris presisi, transisi cepat bebas *bounce* | Pendar cahaya (*ambient glow*), gradien latar, dan lapisan kaca (*glassmorphism*) |

## 3. Token Warna & Rasio Pemakaian

- **Rasio Pemakaian:** `75% kanvas netral / 20% tinta & garis grid 1dp / 5% Swiss Vermilion & penanda semantik keamanan`
- **Polaritas:** Adaptive (**Dark** sebagai default utama, **Light** untuk keterbacaan luar ruang)

| Token | Peran | Dark Hex (Default) | Light Hex | Catatan Kontras & Pemakaian |
| :--- | :--- | :--- | :--- | :--- |
| `bg.canvas` | Latar utama layar | `#0A0A0B` | `#FAFAFA` | Arang netral murni / putih kertas bersih |
| `bg.surface` | Panel, dialog modal, & bidang input | `#121214` | `#FFFFFF` | Pemisahan bidang datar tanpa bayangan |
| `bg.subtle` | Baris aktif, header tabel, & blok diff | `#18181B` | `#F4F4F5` | Umpan balik tekan & pengelompokan halus |
| `ink.primary` | Judul, teks isi utama, & ikon aktif | `#F4F4F5` | `#111113` | `18.0:1` (Dark) / `18.1:1` (Light) pada kanvas |
| `ink.muted` | Keterangan sekunder & metadata | `#A1A1AA` | `#52525B` | `7.3:1` (Dark) / `7.4:1` (Light) pada permukaan |
| `border.hairline` | Garis grid & pemisah baris pasif (`1dp`) | `#26262A` | `#E4E4E7` | Pengganti kartu pembungkus |
| `border.strong` | Garis tepi input & kontrol interaktif | `#71717A` | `#71717A` | `3.8:1` (Dark) / `4.6:1` (Light), lulus WCAG 1.4.11 |
| `cta.primary.fill` | Latar tombol aksi utama | `#F4F4F5` | `#111113` | Monokrom tegas ala Geist |
| `cta.primary.ink` | Teks & ikon di atas `cta.primary.fill` | `#0A0A0B` | `#FAFAFA` | `18.0:1` |
| `accent.primary` | Fokus aktif, garis tab terpilih, & penanda Swiss | `#FF5A2C` | `#C8320A` | Swiss Vermilion (`6.0:1` Dark / `5.4:1` Light) |
| `accent.onPrimary` | Tinta di atas bidang penuh `accent.primary` | `#0A0A0B` | `#FFFFFF` | `6.4:1` (Dark) / `5.4:1` (Light) |
| `semantic.success` | Lulus **Security Audit** / tanda tangan sah | `#22C55E` | `#15803D` | `8.2:1` Dark / `5.0:1` Light; padukan dengan teks/ikon |
| `semantic.warning` | Flag Developer / *unsigned* / izin baru sah | `#F59E0B` | `#B45309` | `8.7:1` Dark / `5.0:1` Light; padukan dengan teks/ikon |
| `semantic.error` | Pelanggaran kapabilitas / indikasi backdoor | `#F87171` | `#B91C1C` | `6.8:1` Dark / `6.5:1` Light; padukan dengan teks/ikon |
| `semantic.info` | Metadata netral, ABI, & rujukan hash | `#60A5FA` | `#1D4ED8` | Gunakan hemat untuk penanda informasi non-kritis |

## 4. Permukaan, Garis Tepi, & Bayangan

- **Ketebalan Garis:** `1.dp` untuk pembagi grid dan tepi kontrol (`border.hairline` / `border.strong`), `1.5.dp` untuk kondisi fokus aktif, `2.dp` khusus indikator tab atau navigasi aktif (`accent.primary`).
- **Model Bayangan:** Nol bayangan (`0.dp` elevation, `blur = 0`) di seluruh layar dan komponen. Pemisahan hierarki hanya memakai kontras `bg.canvas` ke `bg.surface` serta garis `1.dp`.
- **Skala Sudut (`Corner Radius`):**
  - `radius.none`: `0.dp` (baris daftar **Patch**, tabel diff **Security Audit**, pembagi *split-pane* Desktop, header bagian, `TopBar`)
  - `radius.xs`: `2.dp` (badge status `[VERIFIED]`/`[BLOCKED]` dan label kapabilitas)
  - `radius.sm`: `4.dp` (tombol, input teks, kotak centang/toggle)
  - `radius.md`: `6.dp` (dialog modal dan *bottom sheet*; batas maksimum sudut di seluruh aplikasi adalah `6.dp`)
- **Catatan Implementasi Compose:** Gunakan `Modifier.border(1.dp, ...)` dan `HorizontalDivider` / `VerticalDivider` secara langsung pada `Modifier` tanpa menambah wrapper `Box` ekstra. Jangan pernah menggunakan `CardDefaults.elevatedCardElevation`, `shadowElevation > 0.dp`, atau `RenderEffect` blur.

## 5. Hierarki Tipografi

Seluruh aplikasi memakai keluarga font terbuka berlisensi OFL: **Geist Sans** untuk teks UI dan **Geist Mono** untuk data teknis, indeks kolom, serta laporan audit.

| Peran | Font Family | Weight | Ukuran / Line Height | Catatan |
| :--- | :--- | :--- | :--- | :--- |
| Display / Judul Layar | Geist Sans | `600` (SemiBold) | `24.sp / 30.sp` | Tracking `-0.02em` |
| Judul Bagian | Geist Sans | `600` (SemiBold) | `16.sp / 22.sp` | Rata kiri tegas di atas garis grid `1.dp` |
| Overline / Header Grid | Geist Mono | `500` (Medium) | `11.sp / 16.sp` | Kapital (`UPPERCASE`), tracking `+0.06em`, `ink.muted` |
| Teks Isi (`Body`) | Geist Sans | `400` (Regular) | `14.sp / 20.sp` | Nyaman untuk panjang kata bahasa Indonesia |
| Label & Tombol | Geist Sans | `500` / `600` | `13.sp / 18.sp` | Tanpa huruf kapital semua pada tombol panjang |
| Data Teknis & Audit | Geist Mono | `400` / `500` | `12.sp / 18.sp` | Wajib `fontFeatureSettings = "tnum, zero"` untuk hash SHA-256, ukuran byte, alignment `16 KiB`, dan alamat ELF |

## 6. Ritme Spasi & Tata Letak

- **Grid Dasar:** `4.dp` (skala spasi: `4, 8, 12, 16, 24, 32.dp`)
- **Padding Horizontal Layar:** `16.dp` (Android) / `20.dp` per panel (Desktop)
- **Jarak Antar Bagian:** `24.dp`
- **Padding Internal Baris / Panel:** `16.dp`
- **Jarak Antar Kontrol:** `12.dp`
- **Kepadatan:** Balanced-Precision
- **Struktur Platform:**
  - **Android (`morph-manager`):** Satu kolom datar bersekat garis horizontal penuh (`full-bleed 1.dp hairline`), tinggi baris interaktif minimum `52.dp`.
  - **Desktop (`morph-desktop`):** Tata letak *split-pane* bersekat garis vertikal `1.dp` (rail navigasi kiri `220.dp`, daftar tengah, dan panel detail/**Security Audit** di kanan dengan lebar baca teks terkendali).

## 7. Komponen Inti yang Dapat Dipakai Ulang

Bangun komponen fondasi ini lebih dulu di paket tema dan komponen bersama sebelum merakit layar fitur:

- **`MorphButton`:** Varian Primary (monokrom `cta.primary.fill`), Secondary (`1.dp` `border.strong`), Destructive (`semantic.error`), dan Ghost. Sudut `4.dp`, tinggi minimum `48.dp` di Android (`36.dp` di Desktop dengan hit-target nyaman), tanpa bayangan.
- **`MorphSectionRow`:** Pengganti kartu bertumpuk untuk daftar **Target APK**, **Patch**, **Trusted Keyring**, dan opsi. Permukaan datar dengan garis pemisah `1.dp` (`border.hairline`), umpan balik tekan ke `bg.subtle`.
- **`MorphAuditDiffBlock`:** Blok diff statis **Security Audit** beralas `bg.subtle` dengan sudut `0.dp`, menampilkan simbol teks eksplisit (`+`, `!`, `x`) di samping warna semantik serta data teknis dalam `Geist Mono` (`tnum, zero`).
- **`MorphTextField`:** Sudut `4.dp`, border `1.dp` `border.strong` yang beralih ke `1.5.dp` `ink.primary` atau `accent.primary` saat fokus, disertai teks bantu/error `>= 4.5:1`.
- **`MorphStatusBadge`:** Sudut `2.dp`, teks `Geist Mono` kapital (`[VERIFIED]`, `[WARN]`, `[BLOCKED]`, `[16 KiB]`) dipasangkan dengan ikon atau simbol non-warna.
- **`MorphTopBar` & Navigasi:** `TopBar`, `BottomBar` (Android), dan `NavRail` (Desktop) datar dengan garis batas `1.dp` serta garis indikator aktif `2.dp` `accent.primary`.
- **`MorphModalSheet`:** Dialog atau *bottom sheet* bersudut maksimum `6.dp`, border `1.dp` `border.strong`, dan scrim gelap datar tanpa blur kaca.
- **State Kosong, Memuat, & Gagal:** Disajikan dalam grid yang sama dengan judul ringkas, penjelasan aksi konkret, dan indikator progres garis tipis (`2.dp` `accent.primary`) tanpa ilustrasi dekoratif berlebih.

## 8. Gerak & Rasa Interaksi

- **Umpan Balik Tekan:** Pergeseran warna bidang instan ke `bg.subtle` atau perubahan opasitas tinta; tanpa efek riak berlebih maupun efek membal.
- **Transisi:** Cepat dan presisi `120ms` sampai `160ms` dengan kurva decelerate (`LinearOutSlowIn` / `FastOutLinearIn`), nol *spring bounce*.
- **Reduced Motion:** Hormati pengaturan *reduced motion* sistem dengan menurunkannya ke pergantian status instan atau *fade* singkat.

## 9. Lantai Platform & Aksesibilitas

- **Target Sentuh:** Minimum `48.dp x 48.dp` untuk seluruh elemen interaktif di Android.
- **Kontras:** WCAG AA/AAA (`>= 4.5:1` teks isi, `>= 3.0:1` batas kontrol interaktif dan teks besar).
- **Keyboard & Semantik:** Ring fokus keyboard `1.5.dp` `accent.primary` yang jelas pada seluruh kontrol Desktop; gunakan `Modifier.semantics` dan `contentDescription` pada setiap ikon maupun status audit.
- **Safe Area & Penskalaan:** Hormati `WindowInsets` *edge-to-edge* di Android, reflow rapi pada mode lanskap/tablet/jendela sempit Desktop, dan tahan terhadap pembesaran skala font sistem tanpa memotong teks.
- **Penanda Non-Warna:** Setiap status keamanan wajib memadukan warna dengan teks `Geist Mono` atau ikon eksplisit.

## 10. Anti-Pattern ("Jangan Pernah Dilakukan")

- Jangan pernah menumpuk kartu di dalam kartu (*nested cards*); gunakan tajuk seksi `Geist Mono` kapital dan garis pemisah `1.dp`.
- Jangan pernah menggunakan `CardDefaults.elevatedCardElevation`, bayangan blur lembut, efek kaca *backdrop blur*, atau gradien warna apa pun.
- Jangan pernah menyisipkan warna ungu bawaan Material (`#6750A4`) atau warna di luar tabel token Bagian 3.
- Jangan pernah memakai sudut membulat lebih besar dari `6.dp` atau bentuk kapsul/*pill* (`50%`) pada tombol, chip, maupun panel.
- Jangan pernah menampilkan hash SHA-256, nama package Android, diff izin, alamat ELF, atau angka alignment dengan font proporsional (wajib `Geist Mono` dengan `tnum, zero`).
- Jangan pernah mengecilkan area sentuh di bawah `48.dp` di Android demi memadatkan layar.
- Jangan pernah menyampaikan status lolos, peringatan, atau blokir **Security Audit** hanya melalui warna tanpa label teks/simbol pendamping.

## 11. Sumber Mockup & Blueprint Visual (`FigCraft`)

- **File Sumber Editable:** `figcraft/morph.figcraft` (3 halaman: `00 - UI Kit`, `01 - Android Screens`, dan `02 - Desktop Screens`; memakai `Inter` + `JetBrainsMono Nerd Font Mono` untuk rendering lokal FigCraft, selaras dengan keluarga neo-grotesk + monospace `Geist Sans` + `Geist Mono` pada build Compose Multiplatform).
- **Ekspor Blueprint 2x PNG (`docs/design/`):**
  - `docs/design/00-ui-kit-foundations.png`
  - `docs/design/00-ui-kit-components.png`
  - `docs/design/01-android-workbench.png`
  - `docs/design/02-android-patches.png`
  - `docs/design/03-android-security-audit.png`
  - `docs/design/04-android-progress.png`
  - `docs/design/05-android-keyring-vault.png`
  - `docs/design/06-desktop-workbench-audit.png`
  - `docs/design/07-desktop-keyring-adb.png`
