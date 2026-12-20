# Kebijakan Keamanan Informasi

Templat ringkas untuk UMKM dan startup healthtech (contoh: Medira Health, fiktif). Sesuaikan nama peran, angka, dan alat dengan organisasi Anda. Berlaku untuk seluruh karyawan, kontraktor, dan klinik mitra yang mengakses data pasien.

Versi 1.0 · Pemilik dokumen: penanggung jawab keamanan · Tinjauan: tiap kuartal bersama register risiko

---

## 1. Klasifikasi data

| Kelas | Contoh | Aturan dasar |
|---|---|---|
| Rahasia | Rekam medis, hasil lab, identitas pasien | Enkripsi wajib, akses berbasis peran, tercatat di audit log |
| Internal | SOP, laporan keuangan, kode sumber | Hanya akun perusahaan dengan MFA |
| Publik | Situs web, materi promosi | Persetujuan sebelum terbit |

## 2. Tiga state data rekam medis

| State | Aturan |
|---|---|
| **Storage (at rest)** | Database dan backup dienkripsi AES-256. Database tidak memiliki IP publik dan berada di belakang NAT. Backup offline immutable disimpan terpisah. Perangkat medis memakai enkripsi disk dan kunci biometrik. |
| **Transmission (in transit)** | Seluruh koneksi memakai TLS 1.3. Telekonsultasi memakai enkripsi end-to-end. API hanya menerima IP klinik terdaftar dan port 443. Dilarang mengirim rekam medis lewat email pribadi atau aplikasi chat. |
| **Processing (in process)** | Penulisan rekam medis memakai locking transaksi. Semua input formulir divalidasi dan query memakai parameter. Proses data pasien berjalan di instans CPU dedicated dengan patch terbaru. Data yang ditampilkan di layar dibatasi sesuai peran. |

## 3. Autentikasi dan akses

1. MFA wajib untuk akun admin cloud, email, dan EMR. Kode OTP tidak boleh dibagikan ke siapa pun, termasuk yang mengaku dari tim IT atau bank.
2. Perangkat medis memakai sidik jari atau pengenalan suara sebagai kunci layar, dengan kunci otomatis setelah 2 menit tidak aktif.
3. Hak akses mengikuti peran (dokter, perawat, admin, keuangan). Hak akses ditinjau tiap bulan dan dicabut di hari terakhir kerja.
4. Kata sandi minimal 12 karakter, unik per layanan, disimpan di password manager perusahaan.

## 4. Wi-Fi publik dan endpoint

1. Rekam medis hanya dibuka dari jaringan kantor atau lewat VPN perusahaan.
2. Saat memakai Wi-Fi publik (bandara, kafe, hotel): VPN wajib aktif, file sharing dan media sharing dimatikan, dan perangkat diatur ke profil jaringan publik.
3. Dilarang memasang software bajakan atau ekstensi browser tanpa persetujuan.
4. Perangkat hilang wajib dilaporkan dalam 1 jam agar akses dapat dicabut dan data dihapus dari jarak jauh.

## 5. Pertahanan berlapis

| Lapisan | Kontrol | Status anggaran Rp30 juta |
|---|---|---|
| Jaringan | NAT untuk server internal | Aktif |
| Jaringan | Firewall filter IP, proxy server untuk akses internet staf | Kandidat tahun berikutnya |
| Transport | Firewall stateful, hanya port dan koneksi yang sah | Aktif |
| Aplikasi | Web application firewall dan validasi input | Aktif |
| Pemantauan | IDS mengirim alert dan menyimpan log. Lihat [INCIDENT_PLAYBOOK.md](INCIDENT_PLAYBOOK.md) | Aktif |
| Pemantauan | IPS memblokir paket berbahaya secara otomatis | Kandidat tahun berikutnya |

## 6. Kelangsungan usaha dan pemulihan bencana

- Target pemulihan (RTO) 24 jam untuk layanan EMR. Batas kehilangan data (RPO) 24 jam.
- Backup harian dengan pola 3-2-1: tiga salinan, dua media berbeda, satu salinan offline.
- Uji pemulihan tiap kuartal. Hasilnya dicatat beserta waktu pemulihan aktual.
- Selama gangguan, klinik memakai formulir rekam medis cadangan dan memasukkannya kembali setelah sistem pulih.

## 7. Etika data

**Internal.** Rekam medis hanya dibuka untuk keperluan layanan pasien. Setiap akses tercatat dan diaudit secara acak tiap bulan. Membuka data kerabat, rekan kerja, atau tokoh publik tanpa keperluan klinis adalah pelanggaran.

**Eksternal.** Data untuk mitra (asuransi, riset, pemerintah) hanya dibagikan dengan dasar hukum dan persetujuan pasien, dalam bentuk anonim atau agregat bila memungkinkan, serta dengan perjanjian pemrosesan data. Data pasien tidak dijual.

Kebijakan ini disusun dengan mempertimbangkan UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi dan Permenkes No. 24 Tahun 2022 tentang Rekam Medis. Dokumen ini bukan nasihat hukum.

## 8. Manajemen risiko

- Register risiko (`output/risk_register.csv`) ditinjau tiap kuartal. Setiap risiko memiliki pemilik.
- Kontrol wajib kebijakan (enkripsi at rest, BCP/DR) didanai lebih dulu. Kontrol lain diprioritaskan berdasarkan ROSI.
- Risiko yang diterima tanpa kontrol harus disetujui pimpinan dan ditinjau ulang kuartal berikutnya.

## 9. Pelanggaran

Pelanggaran kebijakan ditangani sesuai tingkat dampaknya, mulai dari teguran tertulis sampai pemutusan hubungan kerja atau kontrak.
