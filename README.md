# PROYEK AKHIR: PUNK RECORDS-V1

**Universitas Negeri Surabaya**
**Fakultas Matematika dan Ilmu Pengetahuan Alam**
**Program Studi Sains Data**

**Mata Kuliah:** Keamanan dan Integritas Data
**Dosen Pengampu:** Hasanuddin Al-Habib, M.Si.

---

## Anggota Kelompok

1. **M. Habiburrohman Al-Fathir** (24031554145)
2. **Muhammad Habib Nur Aiman** (24031554152)
3. **Maria Agatha Metri Tetrajati** (24031554189)

---

## Deskripsi Pekerjaan: Punk Records-v1

Tim kami bekerja untuk **Vegapunk**, seorang ilmuwan jenius yang memiliki fasilitas laboratorium canggih di **Pulau Egghead**. Operasional lab bergantung pada keamanan dan integritas data pada database utama Vegapunk, yaitu **Punk Records**. Punk Records berfungsi untuk menerima dan mengirim data antar peneliti laboratorium.

Vegapunk ingin meningkatkan keamanan fasilitas tersebut dengan mengimplementasikan teknik-teknik kriptografi melalui API. Tugas kami adalah merealisasikan permintaan Vegapunk tersebut menggunakan aplikasi berbasis **FastAPI**.

### Layanan yang Dibutuhkan
Secara umum, layanan yang dibutuhkan Punk Records-v1 adalah sebagai berikut:
1.  **Menyimpan Public Key**: Menyimpan kunci publik dari para peneliti Egghead agar terdata di sistem.
2.  **Verifikasi Signature**: Melakukan verifikasi tanda tangan digital dari suatu pesan yang dipertukarkan oleh peneliti untuk menjamin otentikasi dan integritas.
3.  **Relay Pesan Aman**: Melakukan proses pengiriman (relay) pesan aman antar 2 peneliti.

---

## Fitur & Implementasi (Grade: Stella/A)

Untuk memenuhi standar keamanan tinggi Vegapunk, kami telah mengembangkan sistem dengan fitur tambahan berikut:

### 1. Multi-Algorithm Support (Variasi Cipher)
Sistem mendukung 5 algoritma tanda tangan digital untuk fleksibilitas para peneliti:
*   **SECP256K1** (Standard Awal)
*   **ED25519** (Standard Awal)
*   **RSA-2048** (Tambahan)
*   **ECDSA P-256** (Tambahan)
*   **ECDSA P-384** (Tambahan)

### 2. Keamanan Tingkat Lanjut
*   **Secure Session**: Menggunakan `Bearer Token` untuk setiap sesi komunikasi peneliti.
*   **Integrity Check**: Validasi ketat untuk setiap kunci dan pesan yang masuk.
*   **Multiuser**: Mendukung penyimpanan banyak peneliti dalam satu database (`punk_records.json`).

---

## Struktur File Project

*   `api.py`: Core logic aplikasi Punk Records berbasis FastAPI.
*   `test.py`: Suite pengujian untuk memverifikasi seluruh fungsi keamanan.
*   `pyproject.toml` & `uv.lock`: Konfigurasi project manager menggunakan `uv`.
*   `punk_records.json`: Database simulasi penyimpanan data peneliti dan pesan.
*   `punkhazard-keys/`: Folder berisi kunci server.
    *   `priv.pem` & `pub.pem`: Algoritma EC, Curve SECP256K1.
    *   `priv19.pem` & `pub19.pem`: Algoritma ED25519.
    *   `rsa_priv.pem` & `rsa_pub.pem`: Algoritma RSA-2048.
    *   `p256_priv.pem` & `p256_pub.pem`: Algoritma ECDSA P-256 (NIST).
    *   `p384_priv.pem` & `p384_pub.pem`: Algoritma ECDSA P-384 (NIST).

---

## Instalasi dan Cara Penggunaan

Project ini menggunakan **uv** sebagai project manager. **WAJIB** menggunakan `uv` untuk kemudahan eksekusi.

### 1. Persiapan Environment
Pastikan `uv` sudah terinstall. Jika belum, silakan install sesuai dokumentasi resmi `uv`.

### 2. Menjalankan Server API
Jalankan perintah berikut di terminal:
```bash
uv run uvicorn api:app --reload --port 8080
```
Server akan aktif di `http://localhost:8080`.

### 3. Mengakses Dokumentasi (Swagger UI)
Buka browser dan kunjungi:
`http://localhost:8080/docs`

### 4. Menjalankan Pengujian (Testing)
Untuk memastikan sistem Punk Records berjalan sesuai spesifikasi Vegapunk, jalankan script testing tanpa perlu mengaktifkan virtual environment manual:
```bash
uv run --with requests --with ecdsa --with cryptography test.py
```
Script ini akan menguji seluruh skenario: Health Check, Store Key (5 Cipher), PDF Signing, Message Verification, dan Message Relay.
