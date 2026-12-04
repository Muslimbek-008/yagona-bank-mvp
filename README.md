# 🛡️ Yagona Bank — Keksalar uchun Xavfsiz FinTech va Oila Nazorati Platformasi

**Yagona Bank** — O‘zbekistondagi keksa yoshdagi fuqarolar va pensionerlarni telefon firibgarlaridan himoya qilish, shuningdek, bir nechta bank kartalarini bitta sodda interfeysda boshqarish uchun ishlab chiqilgan veb-ilova.

🌐 **Jonli demo (HTTPS):** [https://yagona-bank-mvp.onrender.com](https://yagona-bank-mvp.onrender.com)  
🔑 **Sinov PIN-kodi:** `1234`

---

## 🎯 Hal qilinadigan muammo
1. **Ijtimoiy injiniring va telefon firibgarligi:** Firibgarlar ko‘pincha keksalar nomiga masofadan pul o‘tkazish yoki kartani blokdan chiqarishga urinadi.
2. **Murakkab bank ilovalari:** Ko‘rish qobiliyati pasaygan yoki texnologiyaga qiynaladigan foydalanuvchilar uchun mayda shriftli menyular noqulaylik tug‘diradi.
3. **Byurokratik ovoragarchilik:** Pensiya rekvizitlari yoki kredit qarzdorligi yo‘qligi haqidagi ma'lumotnomalar uchun bank filiallariga borish talab etiladi.

---

## ✨ Asosiy funksiyalar

* **👨‍👩‍👦 Oila Nazorati va Telegram 2FA:**
  * Vasiy (farzand yoki yaqin qarindosh) Telegram-bot orqali tizimga bog‘lanadi.
  * Muzlatilgan kartani faollashtirish, yangi karta buyurtma qilish yoki belgilangan limitdan (**standart 500 000 so‘m**) yuqori P2P o‘tkazmalarni bajarish uchun vasiyning Telegramiga **4 xonali bir martalik 2FA kod** yuboriladi.
* **🚨 SOS: Bir tugma bilan kartani muzlatish:**
  * Karta yo‘qolganda yoki shubhali qo‘ng‘iroq bo‘lganda karta darhol bloklanadi va vasiyga Telegram orqali shoshilinch ogohlantirish yuboriladi.
* **🎙️ Ovozli AI-Bankir va "Oson rejim":**
  * O‘zbek tilidagi ovozli buyruqlar (*"Balansim qancha?"*, *"Pul o‘tkazish"*, *"Kartamni muzlat"*).
  * **Oson rejim:** Kattalashtirilgan shriftlar, yuqori kontrastli dizayn va sonlarni o‘zbek tilida so‘zga aylantirib o‘qib beruvchi ovozli sintezator (TTS).
* **📄 QR-kodli Elektron Ma'lumotnomalar (PDF):**
  * Bir tugma bilan rasmiy PDF ma'lumotnoma yaratiladi va hujjat haqiqiyligini istalgan telefondan tekshirish uchun unikal QR-kod (`/verify/{cert_id}`) biriktiriladi.

---

## 🔐 Kiberxavfsizlik arxitekturasi (Hardened Security)

| Himoya qatlami | Texnik yechim |
| :--- | :--- |
| **Autentifikatsiya** | SHA-256 + Salt bilan xeshlangan PIN-kod, zaif PIN-kodlar (`1111`, `1234`, `0000`) filtrlanadi |
| **Sessiya nazorati** | 10 daqiqalik TTL token, `User-Agent` qurilma bog‘lanishi va server-side `logout` |
| **Brute-Force himoyasi** | 3 marta xato PIN terilganda 30 soniyalik blok; 3 marta xato 2FA kod terilganda amal bekor qilinib, vasiyga ogohlantirish yuboriladi |
| **Rate Limiting** | Har bir IP manzil uchun daqiqasiga 30 ta API so‘rov cheklovi (`HTTP 429`) |
| **Ma'lumotlar xavfsizligi** | API Tokenlarni maskalash (`123456789...abcd`), XSS (`html.escape`) filtrlash va HTTP himoya sarlavhalari (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`) |
| **Audit Jurnali** | Barcha kirishlar, xato urinishlar va moliyaviy amallar IP va vaqt kesimida bazada qayd etiladi |

---

## 🛠️ Texnologik stek
* **Backend:** Python 3, FastAPI, Uvicorn, Pydantic
* **Ma'lumotlar bazasi:** SQLite3 (tranzaksiyalar, audit loglar, kartalar va sozlamalar)
* **Frontend:** HTML5, CSS3 (Responsive + High-Contrast Accessibility), Vanilla JavaScript, Web Speech API
* **Hujjat generatsiyasi:** `fpdf2`, `qrcode[pil]`
* **Bulutli infratuzilma:** GitHub + Render Cloud (HTTPS)

---

## 🚀 Lokal ishga tushirish

```bash
git clone [https://github.com/Muslimbek-008/yagona-bank-mvp.git](https://github.com/Muslimbek-008/yagona-bank-mvp.git)
cd yagona-bank-mvp
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
