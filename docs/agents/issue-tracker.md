# Issue tracker: GitHub

Semua `issue` dan `spec` untuk repo ini disimpan sebagai GitHub Issues. Gunakan `gh` CLI untuk seluruh operasi.

## Konvensi

- **Buat issue**: `gh issue create --title "..." --body "..."`. Gunakan heredoc untuk isi multi-baris.
- **Baca issue**: `gh issue view <number> --json number,title,body,labels,comments`.
- **Daftar issue**: `gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'` dengan filter `--label` dan `--state` sesuai kebutuhan.
- **Jadikan sub-issue dari parent**: `gh issue create --parent <parent> ...`, atau `gh issue edit <parent> --add-sub-issue <child>` setelah dibuat (`gh` 2.94+). Untuk `gh` versi lama: `gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>` (pakai *database id*, sama seperti bagian **Blocking** di bawah). Jika fitur *sub-issues* tidak tersedia, tulis `Part of #<parent>` di baris paling atas isi *child issue*.
- **Blocking**: Gunakan *native issue dependencies* bawaan GitHub sebagai representasi utama yang langsung tampil di UI. Tambahkan relasi dengan `gh issue create --blocked-by <n>,<n> ...` atau `gh issue edit <child> --add-blocked-by <blocker>` (`gh` 2.94+). Untuk `gh` versi lama: `gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`, dengan `<blocker-db-id>` berupa **database id** numerik milik *blocker* (`gh api repos/<owner>/<repo>/issues/<n> --jq .id`, _bukan_ `#number` maupun `node_id`). Jika fitur *dependencies* tidak tersedia, gunakan baris `Blocked by: #<n>, #<n>` di bagian paling atas isi *child issue*. Sebuah `ticket` tidak lagi terblokir setelah semua *blocker*-nya ditutup.
- **Hitung blocker yang masih open**: `gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by` (hanya menghitung *blocker* terbuka; nilai `0` berarti siap dikerjakan). Perintah `gh issue view <n> --json blockedBy` ikut memuat *blocker* yang sudah ditutup, jadi saring dengan `--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`.
- **Komentar di issue**: `gh issue comment <number> --body "..."`
- **Tambah / hapus label**: `gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **Tutup issue**: kirim penjelasannya dulu lewat `gh issue comment <number> --body "..."`, lalu jalankan `gh issue close <number>`. Pada `issue` yang sudah tertutup, `gh issue close --comment` akan mengabaikan komentar dan tetap selesai dengan kode `0`.

Kenali target repo dari `git remote -v`; `gh` melakukannya otomatis saat dijalankan di dalam direktori *clone*.

Buat `issue` hanya di repo milik user sendiri (`andYeap/Morph`). Jangan pernah membuat `issue` ke `mattpocock/skills` (repo asal kumpulan skill ini) kecuali user memang pemiliknya. Pada repo hasil *fork*, `gh` bisa mengarah ke repo *upstream* induk secara bawaan; karena itu, sebelum menjalankan `gh issue create` pertama pada suatu sesi, periksa targetnya lewat `gh repo view --json nameWithOwner` dan konfirmasi ke user jika bukan repo miliknya.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Ubah ke `yes` jika repo ini memperlakukan PR eksternal sebagai usulan fitur; `/triage` membaca flag ini.)_

Saat diset ke `yes`, `PR` melewati alur label dan status yang sama dengan `issue` memakai perintah padanan `gh pr`:

- **Baca PR**: `gh pr view <number>`, lalu `gh pr view <number> --comments` (di luar TTY, `--comments` hanya mencetak komentar tanpa isi deskripsi `PR`), serta `gh pr diff <number>` untuk melihat `diff`.
- **Daftar PR eksternal untuk triage**: `gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`.
- **Komentar / label / tutup**: `gh pr comment`, `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

GitHub memakai satu urutan nomor yang sama untuk `issue` dan `PR`, sehingga `#42` bisa merujuk ke salah satunya: cek dulu dengan `gh pr view 42`, lalu *fallback* ke `gh issue view 42`.

## When a skill says "publish to the issue tracker"

Buat GitHub `issue`.

## When a skill says "fetch the relevant ticket"

Baca `issue` sesuai panduan **Baca issue** di atas.

## Wayfinding operations

Dipakai oleh `/wayfinder`. Satu **map** direpresentasikan sebagai satu `issue` induk dengan *child issues* sebagai `ticket`.

- **Map**: satu `issue` berlabel `wayfinder:map` yang memuat bagian `Notes` / `Decisions so far` / *Fog*. Buat dengan `gh issue create --label wayfinder:map`.
- **Child ticket**: `issue` yang ditautkan ke *map* sebagai GitHub *sub-issue* (lihat **Jadikan sub-issue dari parent**). Jika fitur *sub-issues* tidak aktif, tambahkan *child* ke daftar tugas (*task list*) di badan *map* dan tulis `Part of #<map>` di baris paling atas isi *child*. Label: `wayfinder:<type>` (`research`/`prototype`/`grilling`/`task`). Saat diklaim, `ticket` di-*assign* ke developer yang menjalankannya.
- **Blocking**: lihat **Blocking** pada bagian Konvensi.
- **Frontier query**: ambil daftar *sub-issues* terbuka milik *map* yang belum punya *assignee* dan tidak punya *blocker* terbuka, sesuai urutan pada *map*; urutan pertama yang diambil. `gh api --paginate repos/{owner}/{repo}/issues/<map>/sub_issues --jq '.[] | select(.state == "open" and (.assignees | length) == 0 and .issue_dependencies_summary.blocked_by == 0) | "#\(.number) \(.title)"'`. Tanpa fitur *sub-issues*, baca daftar *child* dari *task list* pada badan *map*, lalu abaikan yang sudah punya *assignee* atau masih punya `issue` terbuka pada baris `Blocked by`.
- **Claim**: `gh issue edit <n> --add-assignee @me`, operasi tulis pertama pada sesi tersebut.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, lalu `gh issue close <n>`, kemudian tambahkan penunjuk konteks (intisari singkat + tautan) di bawah subjudul `## Decisions so far` pada *map*.
