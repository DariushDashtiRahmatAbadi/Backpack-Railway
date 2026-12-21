<div dir="rtl">

# SlipGate روی Fly.io (جدا از BackPack)

تونل DNSTT / NoizDNS در یک اپ جدا. BackPack هیچ تغییری نمی‌کند.

## راه‌اندازی

۱. در GitHub → Settings → Secrets and variables → Actions:
   - Secret با نام `FLY_API_TOKEN` (الزامی)
   - Variable با نام `SLIPGATE_DOMAIN` (دامنهٔ خودت)
۲. تب Actions → «SlipGate on Fly.io» → اجرای مجدد (یا push روی شاخه).

workflow اپ را می‌سازد، دیپلوی می‌کند و از بیرون تست می‌کند.

## متغیرها

| نام | توضیح |
|---|---|
| `SLIPGATE` | `true` (پیش‌فرض) |
| `SLIPGATE_DOMAIN` | دامنه؛ تونل روی `t.<domain>` |
| `SLIPGATE_PASSWORD` | اختیاری (Secret)؛ وگرنه یک بار ساخته و روی Volume می‌ماند |

## DNS

- `A ns.<domain>` → IPv4 اختصاصی اپ (در لاگ workflow)
- `NS t.<domain>` → `ns.<domain>`

کانفیگ کلاینت (`slipnet://`): `fly logs -a <app>`

## هزینه و حذف

IPv4 اختصاصی ماهانه حساب می‌شود، علاوه بر ماشین و Volume. برای حذف کامل: `fly apps destroy <app>`

</div>
