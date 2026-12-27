# Panduan pemasangan

Aplikasi ini terdiri dari **database** (Supabase) dan **halaman aplikasi** (GitHub Pages). Keduanya bisa memakai paket gratis.

## 1. Database

1. Masuk ke supabase.com, buat proyek baru. Pilih wilayah Singapore. Simpan password database di tempat aman.
2. Buka **SQL Editor**, tempel seluruh isi `database.sql`, klik **Run**.
3. Catat **kode_pemasangan** yang muncul di hasil. Kode ini hanya berlaku sekali, untuk membuat admin pertama.
4. Buka **Project Settings > API Keys**. Salin alamat proyek (`https://xxxx.supabase.co`) dan kunci **publishable** (atau **anon**).

Jangan pernah memakai kunci **secret** atau **service_role** di aplikasi ini.

## 2. Halaman aplikasi

1. Isi `config.js` dengan alamat dan kunci dari langkah 1.4.
2. Buat repositori GitHub (publik, karena GitHub Pages gratis memerlukannya) dan unggah semua isi folder ini.
3. Buka **Settings > Pages**, pilih branch `main` dan folder `/ (root)`, klik **Save**.
4. Buka alamat yang muncul, lalu isi kode pemasangan untuk membuat admin.

Repositori publik hanya berisi kode aplikasi. Data anak tersimpan di Supabase. **Jangan pernah mengunggah file cadangan ke repositori ini.**

## 3. Mulai dipakai

1. Admin: tab **Guru**, tambahkan guru dan password awalnya.
2. Admin: tab **Murid**, tambahkan satu per satu atau tempel banyak sekaligus dari Excel.
3. Admin: tab **Sekolah**, periksa kop, unggah logo, isi nama kepala sekolah.
4. Guru masuk dan mencatat di tab **Catat**.
5. Orang tua masuk dengan nama anak dan tanggal lahir (ddmmyyyy), lalu sebaiknya langsung klik **Ganti password**.

Di HP Android: buka alamatnya di Chrome, menu titik tiga, **Tambahkan ke layar utama**.

## 4. Perawatan

- **Cadangan:** tab Sekolah > Unduh cadangan, seminggu sekali. Paket gratis jangan diandalkan untuk cadangan otomatis.
- **Jeda otomatis:** proyek gratis dijeda bila sepi seminggu. File `.github/workflows/jaga-aktif.yml` menyapa database tiap hari. GitHub dapat mematikan jadwal di repositori publik yang 60 hari tanpa perubahan; aktifkan lagi di tab **Actions**.
- **Lupa password:** guru dan orang tua direset admin. Jika admin lupa, jalankan ini di SQL Editor lalu buka aplikasi untuk membuat admin baru (data lain tidak hilang):

```sql
delete from app.admin;
insert into app.pengaturan values ('kode_pasang', to_jsonb(upper(encode(extensions.gen_random_bytes(6),'hex'))));
select nilai from app.pengaturan where kunci = 'kode_pasang';
```

## 5. Hak akses

| | Admin | Guru | Orang tua |
|---|---|---|---|
| Data murid, guru, kop, cadangan | ya | tidak | tidak |
| Mencatat observasi | tidak | ya | tidak |
| Melihat laporan | semua anak | semua anak | anaknya saja |
| Menghapus catatan | semua | miliknya | tidak |

Aturan ini diperiksa di server. Lima kali salah password mengunci nama itu selama 15 menit.
