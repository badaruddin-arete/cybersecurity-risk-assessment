# Playbook Respons Insiden

Panduan langkah demi langkah untuk tim kecil (3 sampai 15 orang) saat IDS atau IPS memberi sinyal, atau saat staf melaporkan kejadian mencurigakan. Dokumen ini pendamping [SECURITY_POLICY.md](SECURITY_POLICY.md).

---

## Peran IDS dan IPS

| | IDS (Intrusion Detection System) | IPS (Intrusion Prevention System) |
|---|---|---|
| Tugas | Mendeteksi, memberi **alert**, dan menyimpan **log** | Mendeteksi lalu **memblokir (drop)** paket berbahaya secara otomatis |
| Posisi | Memantau salinan trafik, tidak menghalangi aliran | Berada di jalur trafik (inline) |
| Risiko | Serangan tetap lolos sampai manusia bertindak | Salah blokir (false positive) dapat menghentikan layanan klinik |
| Tindakan manusia | Wajib: triase alert, putuskan respons | Tinjau paket yang diblokir, buka blokir jika salah |

Pada anggaran Rp30 juta, IDS (Rp4 juta) dibeli karena deteksi dini menurunkan kerugian secara terukur. IPS (Rp6 juta) belum didanai karena risikonya sudah ditutup kontrol lain, sehingga menjadi kandidat tahun berikutnya. Selama IPS belum ada, pemblokiran dilakukan manual lewat firewall pada langkah Penahanan.

## Tingkat keparahan

| Level | Contoh | Waktu respons awal |
|---|---|---|
| P1 Kritis | Rekam medis bocor, ransomware aktif, akun admin diambil alih | 15 menit, 24 jam sehari |
| P2 Tinggi | IPS memblokir eksploitasi berulang, malware di satu perangkat | 1 jam di jam kerja |
| P3 Sedang | Port scan, phishing dilaporkan sebelum diklik | 1 hari kerja |
| P4 Rendah | Alert tunggal yang kemungkinan false positive | Ditinjau mingguan |

## Langkah respons

### 1. Deteksi dan triase (0 sampai 15 menit)
1. Petugas on-call menerima alert IDS atau laporan staf.
2. Cek log: IP sumber, tujuan, port, waktu, akun yang terlibat.
3. Tentukan level P1 sampai P4. Jika ragu, pilih level yang lebih tinggi.
4. Buka catatan insiden: waktu, pelapor, temuan awal.

### 2. Penahanan (15 menit sampai 2 jam)
1. Isolasi perangkat atau server yang terdampak dari jaringan. Jangan matikan perangkat agar bukti di memori tidak hilang.
2. Blokir IP sumber di firewall atau aktifkan aturan IPS terkait.
3. Cabut sesi dan reset kredensial akun yang terlibat. Pastikan MFA aktif.
4. Untuk P1, beri tahu pimpinan dan penanggung jawab data pribadi.

### 3. Pemberantasan
1. Temukan akar masalah: kerentanan software (input tidak divalidasi, buffer overflow, race condition), praktik keamanan yang lemah, atau celah tata kelola.
2. Pasang patch, perbaiki konfigurasi, hapus malware.
3. Pindai ulang sebelum perangkat kembali terhubung.

### 4. Pemulihan
1. Pulihkan dari backup offline terakhir yang bersih jika data rusak atau terenkripsi.
2. Pantau ketat selama 72 jam setelah pemulihan.
3. Ukur waktu pemulihan aktual dan bandingkan dengan RTO 24 jam.

### 5. Komunikasi
1. Internal: kabari klinik mitra tentang dampak layanan dan perkiraan pulih.
2. Jika data pribadi pasien bocor, siapkan pemberitahuan kepada pasien dan otoritas sesuai UU No. 27 Tahun 2022. Batas waktu pemberitahuan mengikuti ketentuan yang berlaku.
3. Satu juru bicara. Staf lain tidak memberi keterangan ke publik atau media sosial.

### 6. Tinjauan pasca-insiden (maksimal 5 hari kerja)
1. Kronologi singkat, akar masalah, dampak dalam rupiah.
2. Perbarui SLE dan ARO skenario terkait di `data/threats.csv`, lalu jalankan ulang `python src/risk_engine.py`.
3. Tetapkan kontrol tambahan beserta pemilik dan tenggat.

---

## Templat catatan insiden

```
ID insiden      :
Waktu deteksi   :
Sumber          : IDS / IPS / laporan staf / pihak luar
Level           : P1 / P2 / P3 / P4
State data      : Storage / Transmission / Processing
Aset terdampak  :
Ringkasan       :
Tindakan        :
Waktu pulih     :
Akar masalah    :
Kerugian (Rp)   :
Tindak lanjut   :
```
