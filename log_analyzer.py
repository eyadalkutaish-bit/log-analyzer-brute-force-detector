#!/usr/bin/env python3
"""
log_analyzer.py
================
أداة تحليل سجلات (Logs) واكتشاف محاولات اختراق عبر تقنية Brute-Force.

تدعم نوعين من السجلات:
  1) سجلات SSH على لينكس (auth.log)
  2) سجلات خوادم الويب Apache / Nginx (Combined Log Format)

ميزات إضافية:
  - رسم بياني (PNG) لأكثر عناوين IP اشتباهاً
  - إرسال إشعار تلقائي على تيليجرام عند اكتشاف هجوم

طريقة الاستخدام:
    python3 log_analyzer.py auth.log
    python3 log_analyzer.py access.log --format web
    python3 log_analyzer.py auth.log --threshold 5 --window 5 --chart report.png
    python3 log_analyzer.py auth.log --telegram-token XXXX --telegram-chat-id YYYY
"""

import re
import os
import sys
import ssl
import argparse
import urllib.request
import urllib.parse
from datetime import datetime, timedelta
from collections import defaultdict

# يحمّل القيم من ملف .env تلقائياً إذا كانت مكتبة python-dotenv مثبّتة.
# هذا يخلي التوكن وchat_id يقعدوا بملف .env (غير مرفوع على GitHub) بدل
# ما تكتبهم كل مرة بسطر الأوامر أو بالكود نفسه.
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# ---------------------------------------------------------------------------
# 1) أنماط Regex لاستخراج المعلومات من كل سطر في السجل
# ---------------------------------------------------------------------------

# --- صيغة auth.log (خدمة sshd على لينكس) ---
#   Dec  1 10:15:32 myserver sshd[1234]: Failed password for invalid user admin from 203.0.113.50 port 54321 ssh2
SSH_PATTERN = re.compile(
    r"""
    ^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})
    .*?
    (?P<status>Failed\ password|Accepted\ password)
    .*?
    from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})
    """,
    re.VERBOSE,
)

# --- صيغة Apache / Nginx (Combined Log Format) ---
#   203.0.113.50 - - [01/Dec/2026:10:15:32 +0000] "POST /wp-login.php HTTP/1.1" 401 487 "-" "Mozilla/5.0"
WEB_PATTERN = re.compile(
    r"""
    ^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+
    \[(?P<timestamp>[^\]]+)\]\s+
    "(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+
    (?P<status_code>\d{3})
    """,
    re.VERBOSE,
)

# رموز حالة HTTP التي نعتبرها "محاولة فاشلة" (رفض دخول / ممنوع / طلبات كثيرة)
FAILED_HTTP_STATUSES = {401, 403, 429}
# رموز حالة HTTP التي نعتبرها "محاولة ناجحة"
SUCCESS_HTTP_STATUSES = {200, 301, 302, 304}


def parse_ssh_line(line: str, assumed_year: int):
    match = SSH_PATTERN.search(line)
    if not match:
        return None
    try:
        timestamp = datetime.strptime(
            f"{assumed_year} {match.group('timestamp')}", "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        return None
    status = "FAILED" if match.group("status") == "Failed password" else "SUCCESS"
    return timestamp, status, match.group("ip")


def parse_web_line(line: str):
    match = WEB_PATTERN.search(line)
    if not match:
        return None
    try:
        # مثال: 01/Dec/2026:10:15:32 +0000
        timestamp = datetime.strptime(match.group("timestamp"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None

    code = int(match.group("status_code"))
    if code in FAILED_HTTP_STATUSES:
        status = "FAILED"
    elif code in SUCCESS_HTTP_STATUSES:
        status = "SUCCESS"
    else:
        return None  # رمز غير مهم لتحليلنا (مثل 404)، نتجاهله

    return timestamp, status, match.group("ip")


def parse_log_line(line: str, log_format: str, assumed_year: int):
    """
    يوزّع كل سطر على المحلل المناسب حسب log_format: 'ssh' أو 'web' أو 'auto'.
    في وضع 'auto' يجرّب صيغة SSH أولاً، وإذا فشلت يجرّب صيغة الويب.
    """
    if log_format == "ssh":
        return parse_ssh_line(line, assumed_year)
    if log_format == "web":
        return parse_web_line(line)

    # auto
    result = parse_ssh_line(line, assumed_year)
    if result is not None:
        return result
    return parse_web_line(line)


# ---------------------------------------------------------------------------
# 2) قراءة الملف وتجميع الأحداث حسب IP
# ---------------------------------------------------------------------------

def collect_events(file_path: str, log_format: str, assumed_year: int):
    events_by_ip = defaultdict(list)

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parsed = parse_log_line(line, log_format, assumed_year)
            if parsed is None:
                continue
            timestamp, status, ip = parsed
            events_by_ip[ip].append((timestamp, status))

    return events_by_ip


# ---------------------------------------------------------------------------
# 3) خوارزمية كشف الـ Brute-Force: نافذة منزلقة (Sliding Window)
# ---------------------------------------------------------------------------

def detect_brute_force(events_by_ip, threshold: int, window_minutes: int):
    suspicious = []
    window = timedelta(minutes=window_minutes)

    for ip, events in events_by_ip.items():
        failed_times = sorted(ts for ts, status in events if status == "FAILED")
        if not failed_times:
            continue

        max_in_window = 0
        left = 0
        for right in range(len(failed_times)):
            while failed_times[right] - failed_times[left] > window:
                left += 1
            max_in_window = max(max_in_window, right - left + 1)

        if max_in_window >= threshold:
            suspicious.append({
                "ip": ip,
                "failed_count": len(failed_times),
                "first_attempt": failed_times[0],
                "last_attempt": failed_times[-1],
                "max_in_window": max_in_window,
            })

    suspicious.sort(key=lambda x: x["max_in_window"], reverse=True)
    return suspicious


# ---------------------------------------------------------------------------
# 4) بناء التقرير النصي
# ---------------------------------------------------------------------------

def build_report(suspicious, events_by_ip, threshold, window_minutes) -> str:
    lines = []
    lines.append("=" * 60)
    lines.append("تقرير تحليل السجلات - كاشف محاولات الاختراق (Brute-Force)")
    lines.append("=" * 60)
    lines.append(f"عدد عناوين IP الكلي الذي ظهرت في السجل: {len(events_by_ip)}")
    lines.append(f"معايير الكشف: {threshold} محاولة فاشلة أو أكثر خلال {window_minutes} دقيقة")
    lines.append("")

    if not suspicious:
        lines.append("✅ لم يتم العثور على أي نشاط يطابق نمط Brute-Force.")
    else:
        lines.append(f"🚨 تم العثور على {len(suspicious)} عنوان IP مشبوه:")
        lines.append("")
        for item in suspicious:
            duration = item["last_attempt"] - item["first_attempt"]
            lines.append(f"  IP: {item['ip']}")
            lines.append(f"    - إجمالي المحاولات الفاشلة: {item['failed_count']}")
            lines.append(f"    - أقصى عدد محاولات داخل نافذة {window_minutes} دقيقة: {item['max_in_window']}")
            lines.append(f"    - أول محاولة: {item['first_attempt']}")
            lines.append(f"    - آخر محاولة: {item['last_attempt']}")
            lines.append(f"    - المدة الزمنية الكلية للهجوم: {duration}")
            lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 5) إشعار تيليجرام (يعمل مباشرة بدون مكتبات خارجية، فقط urllib المدمجة)
# ---------------------------------------------------------------------------

def send_telegram_alert(message: str, bot_token: str, chat_id: str, insecure_ssl: bool = False) -> bool:
    """
    يرسل رسالة نصية لبوت تيليجرام.
    لإنشاء بوت: تحدث مع @BotFather على تيليجرام واطلب /newbot، بيعطيك TOKEN.
    لمعرفة chat_id الخاص فيك: تحدث مع @userinfobot وبيعطيك رقمه.
    يرجع True عند النجاح، و False عند فشل الإرسال (بدون إيقاف البرنامج).

    insecure_ssl=True يتجاوز التحقق من شهادة SSL — مفيد فقط إذا كان مضاد
    الفيروسات أو شبكتك يعترض الاتصالات المشفّرة (HTTPS Scanning) ويمنع
    بايثون من التحقق من الشهادة الحقيقية. لا يُنصح باستخدامه إلا للتجربة
    على جهازك الشخصي.
    """
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": message}).encode("utf-8")

    context = None
    if insecure_ssl:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    try:
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=10, context=context) as response:
            return response.status == 200
    except Exception as exc:  # نتعمد التقاط أي خطأ شبكة/توكن خاطئ دون تعطيل التقرير
        print(f"⚠️  تعذّر إرسال إشعار تيليجرام: {exc}")
        return False


# ---------------------------------------------------------------------------
# 6) رسم بياني لأكثر عناوين IP اشتباهاً
# ---------------------------------------------------------------------------

def build_chart(suspicious, output_path: str, top_n: int = 10):
    """
    يرسم مخطط أعمدة أفقي (Horizontal Bar Chart) لأكثر top_n عناوين IP
    اشتباهاً، حسب أقصى عدد محاولات داخل النافذة الزمنية، ويحفظه كصورة PNG.
    """
    if not suspicious:
        print("لا يوجد عناوين مشبوهة لرسمها.")
        return

    import matplotlib
    matplotlib.use("Agg")  # لا يحتاج واجهة رسومية (يعمل من سطر الأوامر)
    import matplotlib.pyplot as plt

    top_items = suspicious[:top_n]
    ips = [item["ip"] for item in top_items]
    counts = [item["max_in_window"] for item in top_items]

    # نعكس الترتيب كي يظهر الأعلى في الأعلى بالرسم الأفقي
    ips = ips[::-1]
    counts = counts[::-1]

    fig, ax = plt.subplots(figsize=(8, max(3, 0.5 * len(ips))))
    bars = ax.barh(ips, counts, color="#d9534f")

    ax.set_xlabel("عدد المحاولات الفاشلة داخل النافذة الزمنية")
    ax.set_title("أكثر عناوين IP اشتباهاً بمحاولات Brute-Force")

    for bar, count in zip(bars, counts):
        ax.text(bar.get_width() + 0.1, bar.get_y() + bar.get_height() / 2,
                 str(count), va="center")

    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"(تم حفظ الرسم البياني في: {output_path})")


# ---------------------------------------------------------------------------
# 7) نقطة الدخول الرئيسية (main)
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="أداة تحليل سجلات SSH أو خوادم الويب وكشف محاولات Brute-Force"
    )
    parser.add_argument("logfile", help="مسار ملف السجل")
    parser.add_argument(
        "--format", choices=["auto", "ssh", "web"], default="auto",
        help="نوع السجل: ssh (auth.log) أو web (Apache/Nginx) أو auto (كشف تلقائي، افتراضي)"
    )
    parser.add_argument("--threshold", type=int, default=5,
                         help="عدد المحاولات الفاشلة المعتبرة مشبوهة (افتراضي: 5)")
    parser.add_argument("--window", type=int, default=5,
                         help="النافذة الزمنية بالدقائق (افتراضي: 5)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                         help="السنة المفترضة لسجلات SSH التي لا تذكر السنة")
    parser.add_argument("--output", type=str, default=None,
                         help="مسار لحفظ التقرير كملف نصي (اختياري)")
    parser.add_argument("--chart", type=str, default=None,
                         help="مسار لحفظ رسم بياني PNG لأكثر الـIPs اشتباهاً (اختياري)")
    parser.add_argument("--telegram-token", type=str,
                         default=os.environ.get("TELEGRAM_BOT_TOKEN"),
                         help="توكن بوت تيليجرام (اختياري - أو حطه بملف .env باسم TELEGRAM_BOT_TOKEN)")
    parser.add_argument("--telegram-chat-id", type=str,
                         default=os.environ.get("TELEGRAM_CHAT_ID"),
                         help="معرّف المحادثة على تيليجرام (اختياري - أو حطه بملف .env باسم TELEGRAM_CHAT_ID)")
    parser.add_argument("--insecure-ssl", action="store_true",
                         help="تجاوز فحص شهادة SSL عند إرسال تيليجرام (فقط إذا كان مضاد الفيروسات/الشبكة يعترض الاتصال)")

    args = parser.parse_args()

    try:
        events_by_ip = collect_events(args.logfile, args.format, args.year)
    except FileNotFoundError:
        print(f"خطأ: لم يتم العثور على الملف '{args.logfile}'")
        sys.exit(1)

    if not events_by_ip:
        print("لم يتم العثور على أي سطر يطابق الصيغ المعروفة (ssh/web) في هذا الملف.")
        sys.exit(0)

    suspicious = detect_brute_force(events_by_ip, args.threshold, args.window)
    report = build_report(suspicious, events_by_ip, args.threshold, args.window)
    print(report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"(تم حفظ التقرير في: {args.output})")

    if args.chart:
        build_chart(suspicious, args.chart)

    if suspicious and args.telegram_token and args.telegram_chat_id:
        summary = "\n".join(
            f"🚨 {item['ip']} — {item['max_in_window']} محاولة فاشلة خلال {args.window} دقيقة"
            for item in suspicious[:10]
        )
        message = f"تم اكتشاف نشاط Brute-Force مشبوه:\n\n{summary}"
        sent = send_telegram_alert(message, args.telegram_token, args.telegram_chat_id, args.insecure_ssl)
        if sent:
            print("(تم إرسال إشعار تيليجرام بنجاح)")


if __name__ == "__main__":
    main()
