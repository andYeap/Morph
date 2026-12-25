# Coding standards

Dibaca saat `/code-review`. Aturan mekanis ada di `scripts/check.sh`, bukan di sini.

## Gerbang keamanan fail-closed

Berlaku untuk pre-extraction gate, sandbox, Security Audit, `verify`, dan `install`.

- Field yang hilang, opsional, atau tidak dikenali berarti **ditolak**.
- Data dari artefak yang diperiksa adalah klaim. Kepercayaan bersandar pada kunci atau pin lokal.
- Batas ukuran dan jumlah dihitung dari byte nyata saat dibaca, bukan dari nilai di header.
- Tiap gerbang punya tes dengan input palsu buatan penyerang, selain tes input yang sah.

## Output dari input tidak tepercaya

- Teks dari bundle, APK, atau sertifikat lewat `printable()` sebelum sampai ke terminal.
- JSON disusun lewat satu encoder per bahasa dan diparse lewat `SimpleJson`.

## Komentar kode

Komentar dan KDoc berbahasa Inggris. Prosa dokumen berbahasa Indonesia.
