# 🛡️ Log Analyzer & Brute-Force Detector

A Python command-line tool that parses server login logs (SSH `auth.log` or
Apache/Nginx web server logs) and detects IP addresses showing brute-force
login behavior — many failed attempts from the same IP within a short time
window. Built as a personal cybersecurity project.

**Features:** dual log format support (SSH / web), a sliding-window
detection algorithm (time-aware, not just a raw count), PNG bar-chart
reporting, and automatic Telegram alerts.

```bash
python log_analyzer.py auth.log
python log_analyzer.py access.log --format web --chart report.png
python log_analyzer.py auth.log --telegram-token XXXX --telegram-chat-id YYYY
```

See the Arabic section below for the full write-up: motivation, the
detection algorithm in detail, and setup instructions.

---

## 🧭 لماذا هذا المشروع؟

بنيت هذه الأداة كجزء من تحضيري للتقديم على **duales Studium** في مجال
الأمن السيبراني. هدفي كان أفهم عملياً كيف تُكتشف محاولات الاختراق في
الأنظمة الحقيقية (مفهوم Blue Team / SIEM المبسّط)، لا أن أقرأ عنها فقط.

## 💡 الفكرة

برنامج بايثون يقرأ ملف سجلات دخول (auth.log من SSH، أو access.log من
Apache/Nginx)، ويكتشف أي عنوان IP حاول تسجيل الدخول عدة مرات فاشلة خلال
دقائق قليلة — وهو النمط الكلاسيكي لهجوم Brute-Force.

## ⚙️ كيف تعمل الأداة (خطوة بخطوة)

1. **استخراج البيانات (Regex)**: نمطان مختلفان من Regex، واحد لصيغة
   `auth.log` (كلمات "Failed password"/"Accepted password") وواحد لصيغة
   Apache/Nginx (يعتمد على رمز حالة HTTP: `401`/`403`/`429` = فشل،
   `200`/`301`/`302`/`304` = نجاح).
2. **التجميع حسب IP**: كل محاولة (وقتها + نتيجتها) تُجمع في قاموس
   مفتاحه عنوان IP.
3. **خوارزمية الكشف — نافذة منزلقة (Sliding Window)**: لكل IP، نأخذ
   محاولات الفشل فقط، نرتبها زمنياً، ثم نتحرك بنافذة زمنية (مثلاً 5
   دقائق) فوق القائمة. إذا دخل عدد محاولات أكبر أو يساوي الحد الأدنى
   (مثلاً 5) داخل نفس النافذة، يُعتبر هذا IP مشبوهاً. هذا أدق بكثير من
   مجرد عدّ كل المحاولات الفاشلة، لأنه يميّز الهجوم السريع (خطر حقيقي)
   عن محاولات فاشلة عادية متباعدة على مدار اليوم (غير خطيرة).
4. **التقرير**: ملخص نصي بكل IP مشبوه، عدد محاولاته، وأول/آخر محاولة.
5. **رسم بياني (اختياري)**: مخطط أعمدة أفقي (matplotlib) لأكثر عناوين
   IP اشتباهاً.
6. **إشعار تيليجرام (اختياري)**: إرسال تلقائي لملخص الهجوم عند اكتشافه،
   عبر `urllib` المدمجة ببايثون (بدون أي مكتبة خارجية).

## 🚀 الإعداد والتشغيل

```bash
# 1) ثبّت المتطلبات (matplotlib للرسم البياني، python-dotenv لقراءة .env)
pip install matplotlib python-dotenv

# 2) انسخ ملف الإعدادات وعبّئ قيمك الحقيقية (لا تُرفع .env لـ GitHub أبداً)
cp .env.example .env
# ثم افتح .env واكتب التوكن وchat_id الخاصين فيك

# 3) شغّل الأداة
python log_analyzer.py sample_auth.log
python log_analyzer.py sample_web_access.log --format web --chart web_chart.png
```

إذا كان `.env` معبّأ، ما تحتاج تمرر `--telegram-token` و`--telegram-chat-id`
يدوياً بكل مرة — الأداة بتقرأهم تلقائياً.

## 🔐 ملاحظة أمنية مهمة

توكن بوت تيليجرام **سرّي بالكامل** — أي حدا يشوفه يقدر يتحكم بالبوت. لهذا:
- التوكن الحقيقي يُحفظ بملف `.env` فقط (مش بالكود، ومش بأي ملف يُرفع لـ GitHub).
- `.gitignore` يستثني `.env` تلقائياً من أي رفع.
- `.env.example` هو الملف الوحيد المرفوع، وهو فاضي من أي قيم حقيقية —
  غرضه بس توضيح أسماء المتغيرات المطلوبة لأي شخص يشغّل المشروع.

## 🧪 ملفات تجريبية

- `sample_auth.log`: سجل SSH تجريبي فيه IP حقيقي يقوم بهجوم Brute-Force
  وIP آخر عنده محاولات فاشلة لكن متباعدة زمنياً (للتمييز بين النمطين).
- `sample_web_access.log`: نفس الفكرة بصيغة Apache/Nginx.

## 🛣️ أفكار للتوسع لاحقاً

- **Watch mode**: مراقبة الملف بشكل مستمر (live) بدل تحليله مرة واحدة.
- **Blocklist تلقائي**: إضافة أي IP مكتشَف لملف `blocked_ips.txt`
  (محاكاة بسيطة لعمل IDS/IPS حقيقي).

## 🧰 المتطلبات

- Python 3.8+
- `matplotlib` (للرسم البياني فقط)
- `python-dotenv` (اختياري — لقراءة `.env` تلقائياً)
