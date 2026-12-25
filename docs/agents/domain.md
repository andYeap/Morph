# Domain Docs

Panduan bagi kumpulan skill rekayasa dalam membaca dokumentasi domain repo ini saat mengeksplorasi *codebase*.

## Baca lebih dulu sebelum eksplorasi

- **`GLOSSARY.md`** di root repo, atau
- **`GLOSSARY-MAP.md`** di root repo jika tersedia: file ini menunjuk ke masing-masing `GLOSSARY.md` untuk tiap konteks. Baca setiap file yang relevan dengan topik yang sedang dikerjakan.
- **`docs/adr/`**: baca `ADR` yang berkaitan dengan area yang akan kamu sentuh. Pada repo *multi-context*, periksa juga `src/<context>/docs/adr/` untuk keputusan yang berlaku khusus di konteks tersebut.

Jika salah satu file atau direktori di atas belum ada, **lanjutkan saja tanpa komentar**. Jangan melaporkan ketiadaannya dan jangan menyarankan pembuatannya di awal. Skill `/domain-modeling` (yang dipanggil lewat `/grill-with-docs` dan `/improve-codebase-architecture`) akan membuatnya secara *lazy* saat ada istilah atau keputusan arsitektur yang benar-benar sudah disepakati.

## Struktur file

Repo `single-context` (sebagian besar repo, termasuk repo ini):

```
/
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-event-sourced-orders.md
│   └── 0002-postgres-for-write-model.md
└── src/
```

Repo `multi-context` (ditandai adanya `GLOSSARY-MAP.md` di root):

```
/
├── GLOSSARY-MAP.md
├── docs/adr/                          <- keputusan lintas sistem
└── src/
    ├── ordering/
    │   ├── GLOSSARY.md
    │   └── docs/adr/                  <- keputusan khusus konteks
    └── billing/
        ├── GLOSSARY.md
        └── docs/adr/
```

## Pakai kosakata dari glosarium

Saat output kamu menyebut suatu konsep domain (di judul `issue`, usulan `refactor`, hipotesis, maupun nama pengujian), gunakan istilah persis seperti yang didefinisikan di `GLOSSARY.md`. Jangan bergeser memakai sinonim yang sudah ditolak di glosarium.

Jika konsep yang kamu butuhkan belum tercatat di glosarium, jadikan itu sinyal: bisa jadi kamu sedang mengarang istilah yang tidak dipakai proyek ini (pertimbangkan ulang), atau memang ada celah kosakata yang nyata (catat untuk `/domain-modeling`).

## Tandai konflik dengan ADR

Jika output kamu bertentangan dengan `ADR` yang sudah ada, angkat secara terbuka alih-alih menimpanya diam-diam:

> _Bertentangan dengan ADR-0007 (event-sourced orders), tetapi layak dibuka kembali karena..._
