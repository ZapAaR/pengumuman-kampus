# Sistem Pengumuman Kampus

## Menjalankan
1. Salin `.env.example` menjadi `.env`, lalu isi ketiga nilainya (buat sendiri, tanpa tanda kutip).
2. `docker build -t pengumuman-kampus .`
3. `docker run -d --name pengumuman -p 127.0.0.1:5000:5000 --env-file .env -v pengumuman-data:/app/data --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges pengumuman-kampus`
4. Buka http://localhost:5000 (akun: `admin` dan `mahasiswa`).

Password akun hanya dibuat saat database pertama kali dibentuk. Untuk menggantinya, hapus container lalu `docker volume rm pengumuman-data` (data ikut terhapus).

## Bukti pengujian
1. Login benar: masuk ke beranda.
2. Password salah: ditolak (401); setelah 5 kali diblokir 5 menit.
3. Login `mahasiswa`, buka `/admin`: Access Denied.
4. Secret: `git grep -n -i "password" -- app.py` hanya menunjukkan pembacaan environment variable dan hash.
5. Container: `docker exec pengumuman id` menampilkan uid=10001, bukan root.

Lainnya: `docker images`, `docker ps`, `docker logs pengumuman` (log AUDIT), `docker scout cves pengumuman-kampus` (scan).

docker start pengumuman
docker ps

docker images
docker ps

docker exec pengumuman whoami
docker exec pengumuman id
docker exec pengumuman ls -la /app

docker logs pengumuman

docker stop pengumuman

python -c "import secrets; print(secrets.token_hex(32))"