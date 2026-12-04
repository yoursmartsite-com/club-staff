# الإعداد النهائي — Nexus Social Pro

الموقع منشور من GitHub Pages، لكن تشغيل الحسابات والتخزين يحتاج إنهاء إعداد Cloudflare مرة واحدة.

## 1) إعداد أسرار النشر في GitHub

افتح المستودع ثم:
Settings → Secrets and variables → Actions → New repository secret

أضف:

- `CLOUDFLARE_API_TOKEN`: توكن Cloudflare بصلاحيات Workers Scripts Edit وR2 Storage Edit وAccount Settings Read.
- `CLOUDFLARE_ACCOUNT_ID`: رقم الحساب من لوحة Cloudflare.

لا تضع مفتاح Firebase أو أي كلمة مرور داخل ملفات GitHub.

## 2) إعداد مخزن الصور R2

من Cloudflare Dashboard → R2:

1. أنشئ Bucket بالاسم الدقيق: `nexus-social-media`.
2. فعّل Public access باستخدام نطاق مخصص أو رابط R2.dev.
3. انسخ عنوان النطاق الأساسي فقط، بدون مسار صورة.

ثم افتح Worker `club-staff-apideploy` → Settings → Variables and Secrets وأضف متغيراً عادياً:

- الاسم: `MEDIA_PUBLIC_URL`
- القيمة: عنوان النطاق العام الذي نسخته، مثال شكلي: `https://media.example.com`

ملف `wrangler.toml` يربط الـBucket باسم `MEDIA_BUCKET` عند النشر.

## 3) نشر الـAPI

بعد إضافة أسرار GitHub وإنشاء R2:

1. افتح تبويب Actions في المستودع.
2. اختر workflow باسم `Deploy Nexus Social API to Cloudflare Workers`.
3. اضغط Run workflow.

اترك سر Cloudflare Worker الحالي `FIREBASE_SERVICE_ACCOUNT_JSON` كما هو؛ الـAPI يستخدمه للاتصال بمشروع Firebase الحالي `field-guard-4cbb8`.

## 4) اختبار التشغيل

- افتح `https://club-staff-apideploy.fibrahem865.workers.dev/api/health` وتأكد أن الحالة online.
- افتح موقع Nexus Social Pro، وأنشئ حساباً تجريبياً.
- جرّب منشوراً نصياً، ثم منشور صورة، ثم إعجاباً وتعليقاً وطلب صداقة ورسالة.

## ملاحظات

- رفع الصور محدود بـ5 ميجابايت، والأنواع المدعومة JPG وPNG وWEBP وGIF.
- المكالمات الصوتية/المرئية غير مفعلة؛ لن تظهر كمكالمة وهمية.
- الإشعارات داخل التطبيق تعمل بعد نشر الـAPI؛ إشعارات الهاتف Push تحتاج إعداداً منفصلاً.
- بلاغات المحتوى تُحفظ للمراجعة، لكن لوحة إدارة البلاغات وحظر الحسابات لم تُبنَ بعد.
