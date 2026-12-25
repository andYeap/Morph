# Sistem Desain Swiss Editorial Minimalism (Adaptive Dark-First)

Antarmuka `morph-manager` (Android) dan `morph-desktop` (Desktop) menggunakan gaya **Swiss Editorial Minimalism** (*Precision Daily-Driver*, Adaptive Dark-first dengan tema Light pendamping), pasangan tipografi `Geist Sans` dan `Geist Mono`, struktur garis grid `1dp` tanpa bayangan blur, CTA monokrom hitam-putih tegas, serta satu aksen terkendali Swiss Vermilion (`#FF5A2C` Dark / `#C8320A` Light) sebagaimana terkunci di `DESIGN.md`. Pendekatan ini dipilih agar informasi keamanan kritis seperti hash SHA-256, status **Source Certificate Pin**, dan diff **Security Audit** langsung terbaca tanpa gangguan visual, tetap ringan di Android tanpa *backdrop blur*, dan konsisten di seluruh platform Compose Multiplatform.

## Considered Options

- **Tactile Bento / Soft Industrial**: ditolak karena kecenderungan kartu modular bertumpuk kurang ringkas untuk membaca daftar diff izin dan log keamanan panjang dibanding daftar datar bersekat garis `1dp`.
- **Frosted Glass / Dashboard Gelap dengan Gradien & Glow**: ditolak karena menurunkan keterbacaan teks audit, menambah beban GPU Android, dan mudah terlihat seperti antarmuka generik.

## Consequences

- Setiap komponen UI bersama wajib dibangun di atas token `DESIGN.md` dengan batas maksimum sudut `6dp`, nol `shadowElevation`, dan `Geist Mono` (`tnum, zero`) untuk seluruh data teknis dan kriptografi.
- Mockup layar interaktif sebelum Fase 3 akan dibuat di FigCraft (`figcraft-mockup` mode *live*) mengikuti token `DESIGN.md`, lalu setiap penyempurnaan visual disinkronkan kembali ke `DESIGN.md`.
