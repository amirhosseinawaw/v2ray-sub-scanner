# اسکنر کانفیگ V2Ray / Xray

این پروژه هر ۵ دقیقه یک‌بار به‌صورت خودکار کانفیگ‌های جدید را از کانال‌های عمومی تلگرام و ریپوهای گیتهاب جمع می‌کند، تکراری‌ها و خراب‌ها را می‌اندازد دور، بقیه را با خود `xray` تست واقعی می‌گیرد و لیست سالم‌ها را روی برنچ `subs` آپدیت می‌کند.

اگر فقط می‌خواهید وصل شوید، لازم نیست چیزی نصب کنید؛ یکی از لینک‌های زیر را کپی کنید و داخل برنامه خودتان (v2rayNG، v2rayN، Hiddify، Streisand، Shadowrocket یا V2Box) به‌عنوان سابلینک اضافه کنید.

---

## لینک‌های سابلینک

همه سرورهای تست‌شده (پیشنهادی):

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/sub_base64.txt
```

۵۰ سرور سریع‌تر:

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/top_base64.txt
```

لیست خام (یک کانفیگ در هر خط):

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/sub.txt
```

### جدا بر اساس پروتکل

VLESS:

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/by_protocol/vless.txt
```

VMess:

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/by_protocol/vmess.txt
```

Shadowsocks:

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/by_protocol/ss.txt
```

Trojan:

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/by_protocol/trojan.txt
```

آمار آخرین آپدیت:

```text
https://raw.githubusercontent.com/amirhosseinawaw/v2ray-sub-scanner/subs/stats.json
```

---

## چطور خودکار آپدیت می‌شود؟

الان روی GitHub Actions تنظیم شده و هر ۵ دقیقه یک‌بار بدون نیاز به روشن بودن سیستم شما اجرا می‌شود (۵ دقیقه کمترین بازه‌ای است که گیتهاب اجازه می‌دهد). هر موقع خواستید زودتر آپدیت شود، بروید تب **Actions** و روی **Run workflow** بزنید.

اگر یک روزی خواستید دقیقاً هر ۱ دقیقه آپدیت شود، باید روی سیستم خودتان، VPS یا Termux اجرا شود و خروجی را روی Gist بفرستد:

1. یک Gist جدید بسازید و شناسه‌اش (`GIST_ID`) را از آدرس صفحه بردارید.
2. فایل `.env.example` را کپی کنید به نام `.env` و `GITHUB_TOKEN` (با دسترسی `gist`) و `GIST_ID` را داخلش بگذارید.
3. فایل `run_loop.bat` را اجرا کنید (یا در ترمینال بزنید):

```bash
python main.py --mode auto --loop --interval 60 --publish gist
```

لینک Gist شما این شکلی می‌شود:

```text
https://gist.githubusercontent.com/amirhosseinawaw/<GIST_ID>/raw/sub_base64.txt
```

---

## اضافه یا کم کردن کانال‌ها و منابع

همه تنظیمات داخل فایل `sources.json` است:
- کانال‌های تلگرام عمومی را بدون `@` داخل `telegram_channels` بگذارید.
- لینک‌های خام ساب گیتهاب را داخل `github_raw_urls` اضافه کنید.
- تایم‌اوت، تعداد تست و حداکثر پینگ هم در بخش `settings` قابل تغییر است.

## اجرای دستی روی سیستم

پکیج اضافی لازم نیست و فقط با پایتون استاندارد کار می‌کند. اگر فایل `xray.exe` یا `xray` را داخل پوشه `bin/` بگذارید، تست واقعی پروکسی هم انجام می‌دهد؛ وگرنه فقط پینگ TCP می‌گیرد.

```bash
python main.py
```

تست‌های پروژه:

```bash
python -m unittest discover -s tests -v
```
