## Agent skills

### Issue tracker

Semua `issue` dan `spec` dilacak lewat GitHub Issues di `andYeap/Morph` memakai `gh` CLI. Lihat `docs/agents/issue-tracker.md`.

### Triage labels

Memakai lima label *triage* bawaan (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). Lihat `docs/agents/triage-labels.md`.

### Domain docs

Layout `single-context` (`GLOSSARY.md` dan `docs/adr/` di root repo). Lihat `docs/agents/domain.md`.

### Binary verification & reverse engineering

Gunakan skill `reverse-engineer-anything` (REA) di lingkungan kerja dan pengujian sebagai saksi verifikasi biner independen (*independent binary witness*) atas artefak build **Native Core** (`inspect_rust_binary` dengan metadata `cargo-auditable`, `inspect_binary_hardening`, `inspect_elf_dependencies`, `inspect_native_initializers`, `inspect_native_exports`) dan **Patched APK** (`inspect_apk_signature`, `inspect_android_package`), untuk audit forensik statis atas **Target APK** mentah saat diminta pengguna, serta untuk membedah APK rilis ketika merancang **Fingerprint** pada Fase 2. Jangan pernah membundle REA ke dalam runtime aplikasi klien.

### UI & Design System

Seluruh layar, komponen, dan state UI WAJIB mengikuti gaya visual serta token di `DESIGN.md`. Baca `DESIGN.md` sebelum membangun atau mengubah UI apa pun, dan tegakkan aturan bagian Anti-Pattern ("Jangan Pernah Dilakukan") saat `/code-review`.

### UI design workflow

Sebelum menulis kode UI Compose Multiplatform pada Fase 3, kunci arah desain lebih dulu memakai skill `design-brief` (`DESIGN.md`) dan bangun mockup interaktif memakai `figcraft-mockup` (mode *live*).

### Verifikasi

- `scripts/check.sh` menjalankan seluruh verifikasi (aturan teks, Cargo, Gradle). Hook `pre-push`: `git config core.hooksPath .githooks`.
- Build offline. `Cargo.lock` dan `gradle/verification-metadata.xml` terkunci: entri baru hanya untuk dependency baru.
- Tes saksi butuh `rea` (`MORPH_REA_BIN` atau `PATH`), serta `clang` dan `ld.lld`.
- `gh` butuh akses jaringan, jadi jalankan di luar sandbox.
- Aturan review: `CODING_STANDARDS.md`.
