# 🔎 SecAudit — HTTP Security Header & TLS Auditor

## 📖 Deskripsi
**SecAudit** adalah tool Python sederhana untuk melakukan **audit keamanan web**.  
Script ini akan mengecek konfigurasi dasar sebuah website, meliputi **TLS/HTTPS**, **masa berlaku sertifikat**, **security headers**, serta **cookie flags**.  

Cocok untuk belajar dasar **security auditing**, **secure configuration**, dan sebagai demo portfolio di bidang **cybersecurity**.

---

## ✨ Fitur
- ✅ Cek penggunaan **HTTPS** & redirect otomatis dari HTTP → HTTPS  
- ✅ Audit **sertifikat TLS** (issuer, expiry date, days left)  
- ✅ Audit header keamanan penting:
  - Content-Security-Policy (CSP)  
  - Strict-Transport-Security (HSTS)  
  - X-Content-Type-Options  
  - X-Frame-Options  
  - Referrer-Policy  
  - Permissions-Policy  
  - Cross-Origin-Opener-Policy  
- ✅ Audit cookie flags: `Secure`, `HttpOnly`, `SameSite`  
- ✅ Skoring otomatis (0–100) dengan rekomendasi prioritas  

---

## 🛠 Persyaratan
- Python 3.8+  
- Hanya menggunakan **stdlib** (tidak butuh library tambahan)  

---

## 🚀 Cara Menjalankan
1. Clone atau download project.  
2. Buat virtual environment (opsional):
   ```bash
   python -m venv .venv
