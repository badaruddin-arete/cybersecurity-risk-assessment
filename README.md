![License MIT](https://img.shields.io/badge/code-MIT-000000?style=flat-square&labelColor=333333)
![License CC BY 4.0](https://img.shields.io/badge/docs-CC--BY--4.0-000000?style=flat-square&labelColor=333333)
![Python 3](https://img.shields.io/badge/Python_3-zero_deps-000000?style=flat-square&labelColor=333333)
![Tests](https://img.shields.io/badge/tests-26_passing-000000?style=flat-square&labelColor=333333)
![Cisco](https://img.shields.io/badge/Cisco_Intro_to_Cybersecurity-score_100%25-000000?style=flat-square&labelColor=333333)
![Version](https://img.shields.io/badge/version-v1.0.0-000000?style=flat-square&labelColor=333333)

# SME Healthtech Cyber Risk & Governance Audit Kit

Alat penilaian risiko siber dengan hitungan rupiah untuk startup healthtech kecil. Studi kasus: **Medira Health**, platform rekam medis elektronik (EMR) fiktif untuk 6 klinik mitra.

Pertanyaan bisnis: *dengan anggaran keamanan Rp30 juta per tahun, kontrol mana yang didanai lebih dulu, dan berapa kerugian yang bisa dicegah?*

Proyek ini menerapkan seluruh materi **Cisco Networking Academy: Introduction to Cybersecurity (Ver. 3.0)** ke keputusan anggaran dan tata kelola. Skor ujian akhir 100% (15/15), selesai 6 Desember 2026.

> Semua angka (nilai kerugian, frekuensi kejadian, biaya, efektivitas kontrol) adalah **asumsi simulasi**, bukan data perusahaan nyata.

---

## Hasil

| Metrik | Sebelum | Sesudah |
|---|---:|---:|
| Perkiraan kerugian tahunan (ALE) | Rp178.250.000 | Rp31.210.000 |
| Risiko Kritis | 2 | 0 |
| Risiko Tinggi | 6 | 0 |
| Biaya 13 kontrol terpilih per tahun | | Rp29.200.000 |
| Manfaat bersih per tahun | | Rp117.840.000 |

Kerugian tahunan turun 82,5%. Dari 13 ancaman, 11 turun ke Rendah, 2 tersisa Sedang (T07 phishing akun admin dan T10 malware dari jaringan mitra) dan perlu dipantau. T04 (Meltdown/Spectre, ALE Rp4 juta) diterima tanpa kontrol.

**Temuan utama**

1. **Dua risiko Kritis adalah kelalaian dasar, bukan serangan canggih.** Database EMR yang punya IP publik dan akun admin cloud tanpa MFA. Kontrol penutupnya (NAT, enkripsi at rest, MFA) hanya Rp3,7 juta per tahun dan menurunkan ALE kedua skenario itu sekitar Rp52 juta.
2. **Kontrol wajib kebijakan didanai sebelum perhitungan ROSI.** Enkripsi at rest dan backup offline dengan uji pemulihan (BCP/DR) masuk lebih dulu karena rekam medis bersifat sensitif dan layanan klinik tidak boleh berhenti. Keduanya Rp6,5 juta dari anggaran.
3. **Lima kontrol tidak didanai tahun ini:** IPS (Rp6 juta), filter IP, proxy server, patch dengan CPU dedicated, dan aturan Wi-Fi publik. Dengan anggaran Rp60 juta, proxy dan patch ikut terpilih (ALE turun ke Rp22,9 juta), sedangkan IPS, filter IP, dan aturan Wi-Fi tetap tidak layak secara ROSI karena risikonya sudah ditutup kontrol lain. Aturan Wi-Fi publik tetap berlaku lewat kebijakan karena nyaris tanpa biaya.
4. **Batasan model:** hanya menghitung kerugian langsung. Denda, sanksi, dan hilangnya kepercayaan mitra klinik tidak masuk SLE, sehingga ALE di sini cenderung terlalu rendah untuk data kesehatan.

---

## Arsitektur pertahanan berlapis

```mermaid
flowchart LR
    U["Pengguna: dokter, pasien, admin"] --> MFA["Biometrics + MFA"]
    MFA --> L3["Network layer<br/>Firewall filter IP, NAT, Proxy"]
    L3 --> L4["Transport layer<br/>Firewall port dan state"]
    L4 --> L7["Application layer<br/>WAF dan validasi input"]
    L7 --> IDS["IDS<br/>alert dan log"]
    IDS --> IPS["IPS<br/>drop paket berbahaya"]
    IPS --> P["Processing<br/>locking, patch, CPU dedicated"]
    P --> S[("Storage<br/>AES-256, backup offline")]
    S -. "Transmission: TLS 1.3" .- U
    G["Governance<br/>risk management, BCP/DR, etika data"] -.-> P
    G -.-> S
```

Diagram menunjukkan arsitektur target. Pada anggaran Rp30 juta, filter IP, proxy server, dan IPS belum didanai (lihat temuan 3). Lapis lain sudah aktif.

Tiga state data ke lapisan kontrol:

| State | Ancaman utama | Kontrol |
|---|---|---|
| Storage | Database terbuka, ransomware, perangkat hilang | NAT, AES-256, backup offline, biometrik |
| Transmission | Penyadapan, Wi-Fi publik, malware dari jaringan mitra | TLS 1.3, firewall IP dan port, VPN |
| Processing | SQL injection, race condition, Meltdown/Spectre | WAF, parameterized query, locking, patch |

---

## Pemetaan materi Cisco (23 topik, 100% terpetakan)

Engine memeriksa pemetaan ini setiap kali berjalan dan menampilkan topik yang belum tercakup. Hasil saat ini: 23/23.

| Modul | Topik | Di mana dipakai |
|---|---|---|
| Three states of data | Storage, Transmission, Processing | Kolom `state_of_data` pada setiap ancaman |
| Kerentanan software dan hardware | Race condition | T01, kontrol C14 |
| | Non-validated input | T02, kontrol C03 |
| | Buffer overflow | T03, kontrol C13 |
| | Weaknesses in security practices | T05 sampai T10 |
| | Meltdown/Spectre | T04, kontrol C13 |
| Defense-in-depth | Network layer firewall (filter IP) | C01 |
| | Transport layer firewall (port, state) | C02 |
| | Application layer firewall | C03 |
| | NAT firewall | C04 |
| | Proxy server | C05 |
| | IDS (alert dan log) | C06 |
| | IPS (drop paket berbahaya) | C07 |
| Autentikasi dan privasi endpoint | MFA | C08 |
| | Biometrics (sidik jari, suara) | C09 |
| | Pembatasan file dan media sharing di Wi-Fi publik | C10 |
| Tata kelola dan etika | Risk management | C18 |
| | Business continuity | C15 |
| | Disaster recovery | C15 |
| | Etika data internal | C16, T13 |
| | Etika data eksternal | C17, T12 |

---

## Metode

```
assets.csv -> threats.csv -> controls.csv
10 aset       13 skenario     18 kontrol kandidat
                  |
                  v
    ALE = SLE x ARO  (rupiah per tahun)
                  |
                  v
    Kontrol wajib kebijakan dulu, lalu ROSI marginal tertinggi dalam anggaran
                  |
                  v
    risk_register.csv + control_plan.csv + matriks risiko 5x5
```

| Istilah | Arti |
|---|---|
| SLE | Kerugian rupiah jika kejadian terjadi satu kali |
| ARO | Perkiraan frekuensi per tahun (0,25 = sekali dalam 4 tahun) |
| ALE | SLE x ARO, kerugian rata-rata per tahun |
| ROSI | (Penurunan ALE - biaya kontrol) / biaya kontrol |

- Kontrol menurunkan frekuensi (`aro`, contoh MFA) atau besar kerugian (`sle`, contoh backup).
- Beberapa kontrol pada satu ancaman digabung secara perkalian: dua kontrol 50% menyisakan 25%.
- Manfaat dihitung marginal terhadap kontrol yang sudah dipilih, sehingga kontrol yang tumpang tindih tidak dihitung dua kali.
- Kontrol dengan ROSI marginal 0 atau negatif tidak dipilih.

**Skala matriks risiko** (kemungkinan x dampak, 1 sampai 25)

| Level | Kemungkinan (ARO/tahun) | Dampak (SLE) |
|---:|---|---|
| 5 | >= 0,5 | >= Rp100 juta |
| 4 | >= 0,3 | >= Rp50 juta |
| 3 | >= 0,2 | >= Rp25 juta |
| 2 | >= 0,1 | >= Rp10 juta |
| 1 | di bawahnya | di bawahnya |

Rating: Kritis >= 15, Tinggi >= 10, Sedang >= 5, Rendah < 5.

## Register risiko

Daftar lengkap 13 skenario ada di [`output/risk_register.csv`](output/risk_register.csv) dengan kolom: skenario, state of data, kategori kerentanan, skor awal, kontrol (pemetaan Cisco), skor residual, dan status mitigasi. Rencana kontrol ada di [`output/control_plan.csv`](output/control_plan.csv).

| ID | Skenario | State | Rating awal | ALE sebelum | ALE sesudah | Status |
|---|---|---|---|---:|---:|---|
| T06 | Database EMR terekspos ke internet | Storage | Kritis | Rp30.000.000 | Rp1.800.000 | Termitigasi |
| T07 | Phishing mengambil alih akun admin cloud | Storage | Kritis | Rp30.000.000 | Rp6.000.000 | Sebagian (pantau) |
| T02 | SQL injection di formulir pendaftaran | Processing | Tinggi | Rp22.500.000 | Rp2.700.000 | Termitigasi |
| T11 | Ransomware, layanan berhenti 5 hari | Storage | Tinggi | Rp20.000.000 | Rp1.920.000 | Termitigasi |
| T10 | Malware dari jaringan klinik mitra | Transmission | Tinggi | Rp12.500.000 | Rp4.500.000 | Sebagian (pantau) |

## Dokumen tata kelola

- [`SECURITY_POLICY.md`](SECURITY_POLICY.md): aturan data at rest, in transit, in process, Wi-Fi publik, autentikasi, BCP/DR, dan etika data.
- [`INCIDENT_PLAYBOOK.md`](INCIDENT_PLAYBOOK.md): SOP respons insiden, termasuk pembagian peran IDS (alert dan log) dan IPS (drop paket).

## Cara menjalankan

Python 3.10 atau lebih baru, hanya library standar.

```bash
python src/risk_engine.py                      # anggaran default Rp30.000.000
python src/risk_engine.py --budget 60000000    # skenario anggaran lain
python -m unittest discover -s tests -v        # 26 unit test
```

Contoh keluaran: [`docs/terminal_run.txt`](docs/terminal_run.txt) dan [`docs/terminal_unittest.txt`](docs/terminal_unittest.txt).

## Struktur

```
cybersecurity-risk-assessment/
  data/      assets.csv, threats.csv, controls.csv
  src/       risk_engine.py
  tests/     test_risk_engine.py
  output/    risk_register.csv, control_plan.csv
  docs/      terminal_run.txt, terminal_unittest.txt
  SECURITY_POLICY.md, INCIDENT_PLAYBOOK.md, LICENSE
```

## Batasan

- Angka simulasi, belum dikalibrasi dengan data insiden sektor kesehatan Indonesia.
- ALE adalah rata-rata jangka panjang. Satu insiden besar di tahun pertama tetap bisa melampaui angka ini.
- Efektivitas kontrol diasumsikan tetap. Pemilihan greedy tidak selalu optimal untuk setiap anggaran.
- Dokumen kebijakan adalah templat, bukan nasihat hukum.

## Lisensi

Kode (`.py`): MIT. Dokumen dan data (`.md`, `.csv`, `.json`): CC BY 4.0. Lihat [`LICENSE`](LICENSE).

M. Badaruddin
