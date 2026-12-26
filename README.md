# اسکنر خودکار سرورهای V2Ray / Xray (تلگرام + گیتهاب)

این پروژه به‌صورت خودکار سرورها و کانفیگ‌های عمومی (`vless`، `vmess`، `trojan`، `ss`، `hy2`، `tuic`) را از **کانال‌های عمومی تلگرام (`t.me/s/...`)** و **ریپازیتوری‌ها/لینک‌های خام گیتهاب** جمع‌آوری می‌کند، موارد تکراری و خراب را حذف می‌کند، سلامت و پینگ سرورها را تست می‌کند (در صورت وجود `xray` به‌صورت **تست واقعی اند-تو-اند** و در غیر این‌صورت با تست سریع TCP) و خروجی سابلینک آماده برای **v2rayNG / v2rayN / Hiddify / Streisand / Shadowrocket / V2Box / NekoBox** روی گیتهاب منتشر می‌کند.

> بدون نیاز به نصب هیچ پکیج اضافی! فقط از کتابخانه‌های استاندارد پایتون استفاده می‌کند.

---

## نکته مهم درباره آپدیت «هر دقیقه» روی گیتهاب

- **GitHub Actions** (اجرای خودکار روی سرور گیتهاب بدون روشن بودن سیستم شما) حداقل بازه‌ی مجاز **۵ دقیقه** (`*/5 * * * *`) دارد و گاهی با تأخیر چنددقیقه‌ای اجرا می‌شود.
- برای **آپدیت واقعی هر ۶۰ ثانیه** می‌توانید اسکنر را روی کامپیوتر شخصی، VPS یا Termux با `--loop --interval 60` اجرا کنید تا هر دقیقه خروجی را روی **GitHub Gist** (پیشنهادی، بدون باد کردن حجم ریپو) یا ریپو آپدیت کند.

هر دو روش در این پروژه آماده است:

---

## روش ۱: کاملاً رایگان و خودکار روی گیتهاب (بدون نیاز به سیستم روشن)

1. این پروژه را در یک ریپازیتوری گیتهاب (Public یا Private) آپلود کنید.
2. وارد تب **Settings → Actions → General → Workflow permissions** شوید و گزینه **Read and write permissions** را فعال کنید.
3. وارد تب **Actions** شوید، ورک‌فلو **Auto Update Proxy Subscription** را انتخاب کنید و یک‌بار روی **Run workflow** بزنید.
4. ورک‌فلو به‌صورت خودکار:
   - آخرین نسخه `Xray-core` را دانلود و کش می‌کند،
   - سرورها را از تلگرام و گیتهاب جمع‌آوری و **تست واقعی** می‌کند،
   - نتیجه را در یک برنچ سبک به‌نام `subs` (تک‌کامیت؛ تاریخچه ریپو شلوغ نمی‌شود) ذخیره می‌کند.
5. **لینک سابلینک شما:**
   - همه سرورهای سالم (Base64):
     ```
     https://raw.githubusercontent.com/<USERNAME>/<REPO>/subs/sub_base64.txt
     ```
   - ۵۰ سرور سریع‌تر (Base64):
     ```
     https://raw.githubusercontent.com/<USERNAME>/<REPO>/subs/top_base64.txt
     ```
   - لیست خام (URI):
     ```
     https://raw.githubusercontent.com/<USERNAME>/<REPO>/subs/sub.txt
     ```
   - تفکیک‌شده بر اساس پروتکل:
     ```
     https://raw.githubusercontent.com/<USERNAME>/<REPO>/subs/by_protocol/vless.txt
     https://raw.githubusercontent.com/<USERNAME>/<REPO>/subs/by_protocol/trojan.txt
     https://raw.githubusercontent.com/<USERNAME>/<REPO>/subs/by_protocol/vmess.txt
     https://raw.githubusercontent.com/<USERNAME>/<REPO>/subs/by_protocol/ss.txt
     ```

---

## روش ۲: آپدیت واقعی هر دقیقه (۶۰ ثانیه) با GitHub Gist

1. یک **Gist** جدید در [gist.github.com](https://gist.github.com) بسازید (مثلاً با نام فایل `sub_base64.txt` و یک متن نمونه) و `GIST_ID` را از آدرس صفحه بردارید.
2. یک **Personal Access Token** با دسترسی `gist` از تنظیمات گیتهاب بسازید.
3. فایل `.env.example` را کپی کرده به `.env` تغییر نام دهید و `GITHUB_TOKEN` و `GIST_ID` را پر کنید.
4. (اختیاری ولی پیشنهادی) فایل `xray.exe` (یا `xray`) را داخل پوشه `bin/` قرار دهید تا تست واقعی پروکسی انجام شود.
5. اسکنر را اجرا کنید:
   - ویندوز: روی `run_loop.bat` دوبار کلیک کنید یا در PowerShell بزنید `.\run_loop.ps1`
   - ترمینال/لینوکس/Termux:
     ```bash
     python main.py --mode auto --loop --interval 60 --publish gist
     ```
6. **لینک سابلینک Gist شما:**
   ```
   https://gist.githubusercontent.com/<USERNAME>/<GIST_ID>/raw/sub_base64.txt
   ```
   (برای ۵۰ سرور برتر: `/raw/top_base64.txt`)

> اگر می‌خواهید به‌جای Gist مستقیم روی برنچ `subs` ریپو آپلود کنید، می‌توانید از `--publish repo-api` یا `--publish git-orphan` استفاده کنید.

---

## تنظیم منابع (تلگرام و گیتهاب)

فایل `sources.json` را می‌توانید مطابق نیاز ویرایش کنید:
- `telegram_channels`: لیست نام کاربری کانال‌های عمومی تلگرام (بدون `@`).
- `telegram_channel_list_urls`: لینک‌های خام گیتهاب حاوی لیست کانال‌های تلگرام برای کشف خودکار کانال‌های تازه.
- `github_raw_urls`: لینک‌های مستقیم ساب/کانفیگ خام گیتهاب.
- `github_search`: جست‌وجوی خودکار ریپازیتوری‌های تازه آپدیت‌شده در API گیتهاب.
- `settings`: تایم‌اوت‌ها، تعداد تردها، حداکثر کاندیداها، URL تست (`generate_204`) و حداکثر پینگ مجاز.

---

## اجرای دستی یک‌باره و تست

```bash
# اجرای عادی (تست خودکار با Xray اگر موجود باشد، در غیر این‌صورت TCP)
python main.py

# فقط تست سریع TCP
python main.py --mode tcp --max-tcp 200

# تست واقعی اجباری با Xray
python main.py --mode xray --xray-path bin/xray.exe

# اجرای یونیت‌تست‌ها
python -m unittest discover -s tests -v
```

---

## ساختار پروژه

- `main.py` — رابط خط فرمان و حلقه آپدیت خودکار
- `sources.json` — تنظیمات منابع تلگرام/گیتهاب و پارامترهای تست
- `scanner/parser.py` — استخراج، اعتبارسنجی، فیلتر آدرس‌های محلی و حذف تکراری
- `scanner/sources.py` — دریافت از تلگرام عمومی، لینک‌های خام و جست‌وجوی API گیتهاب
- `scanner/tester.py` — تست دومرحله‌ای (TCP سریع + تست واقعی Xray از طریق SOCKS5)
- `scanner/exporter.py` — ساخت خروجی‌های Base64، خام، برترین‌ها، تفکیک پروتکل و آمار
- `scanner/publisher.py` — انتشار روی GitHub Gist، Repository API یا تک‌کامیت orphan
- `.github/workflows/update.yml` — اتوماسیون GitHub Actions (هر ۵ دقیقه + اجرای دستی)
