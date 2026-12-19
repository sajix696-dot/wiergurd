# ww-game-panel v3.6 (Production Launch-Ready)

پنل وب تک‌باینری، رمزنگاری‌شده و فوق‌سبک (نوشته‌شده با Go 1.22 خالص بدون هیچ وابستگی خارجی) برای راه‌اندازی و مدیریت **تانل گیمینگ ایران ⇄ خارج**، سرور **وایرگارد پلیرها (`wg0` با ظرفیت +۱٬۰۰۰ پلیر)**، قفل **Split Tunneling (`ipset`)** و **نگهبان هوشمند دوطرفه (`Watchdog`)**.

## ویژگی‌های کلیدی و معماری شبکه نسخه v3.6
- **موتور ۱ (پیش‌فرض ضد-DPI): `WireGuard (wgtun0 + PSK)` درون `WaterWall v1.6.1 (Ping + RawSocket)`**
  - ترافیک پلیرها با **ChaCha20-Poly1305 + PresharedKey** رمزنگاری شده و روی لینک نقطه‌به‌نقطه `ww0` عبور می‌کند (`workers=1` برای حذف Packet Reordering + `raw CT --notrack` برای کاهش بار CPU/conntrack).
  - **پشتیبانی کامل از کلودهای پشت 1:1 NAT (آروان، اوراکل، AWS و...):** تفکیک خودکار آی‌پی لوکال کارت شبکه (`ip_out_src`) از آی‌پی عمومی.
  - **ایمنی و کیفیت گیمینگ:** Kill-Switch دائمی PBR (`priority 110 unreachable`) برای جلوگیری از نشت ترافیک به جدول `main`، Client Isolation بین پلیرها، مسدودسازی Cloud Metadata (`169.254.169.254`) و نشت IPv6، `TCPMSS` دوطرفه و صف‌بندی `CAKE` (`dual-srchost` روی تانل داخلی و `dual-dsthost` روی `wg0`).
- **موتور ۲ (کرنل خالص UDP): `AmneziaWG (awg0 + PSK)`**
  - تولید خودکار پارامترهای ضد-DPI (`Jc/Jmin/Jmax/S1/S2/H1-H4`) + **Auto-Fallback** تاییدشده با تست پینگ و Rollback خودکار دوطرفه.
- **امنیت و پایداری در سطح Production:**
  - ارتباط Master ⇄ Node با **TLS 1.3 + SHA-256 Certificate Pinning + Expiry Check**، چرخش بدون قطعی کلید نود و خاموش‌سازی تمیز نود قبلی هنگام مهاجرت.
  - بکاپ و بازیابی تا ۱۰ مگابایت با امضای آینده‌نگر `SHA-256` و رمزنگاری اختیاری **AES-256-GCM** + حالت مهاجرت به سرور ایران جدید (`preserve_tunnel`).
  - پشتیبانی از `--trust-proxy` برای اجرا پشت Nginx/Caddy، محافظت CSRF با بازیابی خودکار چندتبی، Audit Log و بازیابی خودکار `state.json` از `state.json.bak`.

## پورت‌های مورد نیاز در فایروال خارجی (Cloud Firewall)
| سرور | پورت / پروتکل | کاربرد |
| :--- | :--- | :--- |
| **سرور خارج (Node)** | `8443/tcp` (پیش‌فرض) | ارتباط HTTPS با TLS 1.3 Pinning بین Master و Node |
| **سرور خارج (Node)** | **ICMP** | تانل `WaterWall Ping+RawSocket` |
| **سرور خارج (Node)** | `41523/udp` (اختیاری) | موتور `AmneziaWG` یا `Auto-Fallback` (فقط از IP سرور ایران) |
| **سرور ایران (Master)** | `2096/tcp` (پیش‌فرض) | پنل وب HTTPS با مسیر مخفی و HSTS |
| **سرور ایران (Master)** | `51820/udp` (پیش‌فرض) | اتصال پلیرها به وایرگارد (`wg0`) |
| **سرور ایران (Master)** | **ICMP** | تانل `WaterWall Ping+RawSocket` |

---

## گام ۱: آپلود روی گیت‌هاب و ساخت خودکار باینری (GitHub Actions)

1. در خط ۹ فایل `install.sh` مقدار `REPO_SLUG` را به `YOUR_USER/ww-game-panel` تغییر دهید.
2. مخزن را روی گیت‌هاب Push کرده و تگ نسخه را بزنید:
   ```bash
   git init && git add . && git commit -m "Release v3.6.0"
   git branch -M main
   git remote add origin https://github.com/YOUR_USER/ww-game-panel.git
   git push -u origin main

   git tag v3.6.0
   git push origin v3.6.0
   ```
3. در تب **Actions**، `gofmt`، `go vet`، تست‌های واحد با Race Detector (`go test -race ./...`)، بررسی `bash -n` و `shellcheck` روی `install.sh`، بررسی `node --check` روی `app.js` و Smoke Test باینری اجرا شده و فایل‌ها در **Releases** منتشر می‌شوند.

## گام ۲: نصب سریع روی سرور خارج و ایران

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/YOUR_USER/ww-game-panel/main/install.sh)
```
*(در سرورهای ایران با محدودیت دسترسی به گیت‌هاب می‌توانید متغیر `GH_PROXY="https://mirror.example.com/"` را پیش از اجرا تنظیم کنید.)*

1. **سرور خارج (ترکیه):** گزینه **`2` (Exit Node)** ← توکن `wwg2://...` را کپی کنید.
2. **سرور ایران:** گزینه **`1` (Master Web Panel)** ← وارد لینک HTTPS مخفی شوید ← در تب **نودها و تانل** توکن را وارد کرده، **تست دوطرفه مسیر و MTU** را بزنید و روی **استقرار خودکار** کلیک کنید.

---

## REST API برای ربات فروش تلگرام (Least-Privilege `X-API-Key`)

| متد و مسیر | توضیح | بدنه نمونه (JSON) |
| :--- | :--- | :--- |
| `GET /api/overview` | وضعیت حداقلی تانل و تعداد پلیرهای آنلاین | — |
| `GET /api/peers` | لیست پلیرها (پشتیبانی از `?id=...` و `?name=...`) | — |
| `POST /api/peers` | ساخت پلیر جدید بدون قطعی (`wg syncconf` + PSK) | `{"name":"p1","limit_gb":50,"expire_days":30,"use_game_subnets":true}` |
| `POST /api/peers/update` | تمدید تاریخ، حذف انقضا، تغییر حجم یا ریست مصرف | `{"id":"...","extend_days":30,"reset_usage":true}` |
| `POST /api/peers/toggle` | قطع یا وصل دستی اکانت پلیر | `{"id":"..."}` |
| `POST /api/peers/rotate-keys` | چرخش کلید پلیر و ابطال کانفیگ قبلی بدون تغییر سابقه | `{"id":"..."}` |
| `POST /api/peers/delete` | حذف کامل پلیر از پنل و کرنل وایرگارد | `{"id":"..."}` |
| `GET /api/peers/config?id=...` | دریافت متن فایل `.conf` (با `&download=1` برای دانلود) | — |
| `GET /api/peers/qr?id=...` | دریافت کد QR به فرمت SVG استاندارد + متن کانفیگ | — |

## تقدیر از پروژه‌های متن‌باز بالادستی (Credits)
- [WaterWall](https://github.com/radkesvat/WaterWall) (radkesvat)
- [AmneziaWG](https://github.com/amnezia-vpn/amneziawg-linux-kernel-module) و [WireGuard](https://www.wireguard.com/)
