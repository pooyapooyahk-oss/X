import os, re, json, hmac, hashlib, secrets, urllib.request, urllib.error
from flask import Flask, request, jsonify, send_file
from werkzeug.exceptions import HTTPException

URL = os.environ.get("UPSTASH_URL", "https://unbiased-buzzard-227891.upstash.io")
TOKEN = os.environ.get("UPSTASH_TOKEN", "").strip().strip('"')   # توکن کامل: فقط در تنظیمات Render
OLD, USERS, HOUSES, PASS = "sayarex_data_v2", "sayarex_users_v3", "sayarex_houses_v3", "sayarex_pass_v3"
CAPACITY = 443   # تعداد جای خانه روی جزیره (مطابق index.html)
ADMIN = os.environ.get("ADMIN_PASSWORD", "")   # فقط در تنظیمات Render
KEYS = ["wall", "roof", "door", "window", "light", "rug", "painting", "sofa", "table"]
app = Flask(__name__)


def redis(*args):
    req = urllib.request.Request(URL, json.dumps(args).encode(),
          {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)["result"]


def read_users():
    old = redis("GET", OLD)
    users = json.loads(old) if old else {}
    flat = redis("HGETALL", USERS) or []
    for i in range(0, len(flat), 2):
        users[flat[i]] = json.loads(flat[i + 1])
    return users


_renumbered = False


def renumber():
    """یک بار: خانه‌های قبلی را از ۱ پشت سر هم می‌کند (رنگ‌ها و رمزها حفظ می‌شوند)."""
    global _renumbered
    if _renumbered:
        return
    if not redis("GET", "sayarex_renumbered_v1"):
        users = read_users()
        cmds = [["SET", "sayarex_backup_before_renumber", json.dumps(users), "NX"], ["DEL", HOUSES]]
        for i, name in enumerate(sorted(users, key=lambda n: (users[n]["idx"], n))):
            users[name]["idx"] = i
            cmds += [["HSET", USERS, name, json.dumps(users[name])], ["HSET", HOUSES, i, name]]
        cmds.append(["SET", "sayarex_renumbered_v1", "1"])
        transaction(cmds)   # همه با هم انجام می‌شوند یا هیچ‌کدام
    _renumbered = True


def transaction(cmds):
    req = urllib.request.Request(URL.rstrip("/") + "/multi-exec", json.dumps(cmds).encode(),
          {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        out = json.load(r)
    if not isinstance(out, list) or any("error" in x for x in out):
        raise RuntimeError("transaction failed: " + str(out)[:200])


def load():
    renumber()
    return read_users()


def sign(name):
    # با حذف خانه یا پاک شدن رمز، ورودهای قبلی باطل می‌شوند
    saved = redis("HGET", PASS, name) or ""
    return hmac.new(TOKEN.encode(), (name + saved).encode(), hashlib.sha256).hexdigest()


def body():
    d = request.get_json(silent=True) or {}
    name = str(d.get("username", "")).lower()
    return d, name if re.fullmatch(r"[a-z0-9._]{2,30}", name) else None


def fail(msg, code=400):
    return jsonify(error=msg), code


@app.errorhandler(Exception)
def on_error(e):
    if isinstance(e, HTTPException):
        return e
    if not TOKEN:
        return fail("متغیر UPSTASH_TOKEN در Render تنظیم نشده", 500)
    msg = e.read().decode(errors="replace")[:200] if isinstance(e, urllib.error.HTTPError) else str(e)
    app.logger.exception("database error")
    return fail("خطای دیتابیس: " + msg.replace(TOKEN, "***"), 500)


@app.get("/")
def home():
    return send_file("index.html")


@app.get("/api/data")
def data():
    return jsonify(load())


def create_house(name, users):
    taken = {u["idx"] for u in users.values()}
    for i in range(CAPACITY):   # اولین خانه خالی، به ترتیب از ۱
        if i in taken:
            continue
        if redis("HSETNX", HOUSES, i, name) or redis("HGET", HOUSES, i) == name:
            rec = {"idx": i, "custom": dict.fromkeys(KEYS, 0)}
            return rec if redis("HSETNX", USERS, name, json.dumps(rec)) else "exists"
    return None


@app.post("/api/enter")
def enter():
    d, name = body()
    if not name:
        return fail("آیدی معتبر نیست")
    users = load()
    rec, new = users.get(name), d.get("mode") == "create"
    if new:
        rec = "exists" if rec else create_house(name, users)
        if rec == "exists":
            return fail("خانه‌ای با این اسم وجود دارد؛ دکمه «ورود» را بزن", 409)
        if not rec:
            return fail("همه خانه‌ها پر شده‌اند")
    elif not rec:
        return fail("خانه‌ای با این اسم نیست", 404)
    return jsonify(rec=rec, isNew=new, hasPass=bool(redis("HEXISTS", PASS, name)))


@app.post("/api/password")
def password():
    d, name = body()
    pw = str(d.get("password", ""))
    if not name or name not in load():
        return fail("خانه پیدا نشد")
    saved = redis("HGET", PASS, name)
    if saved:
        tries = "sayarex_try:" + name
        n = redis("INCR", tries)
        if n == 1:
            redis("EXPIRE", tries, 600)
        if n > 10:
            return fail("تلاش زیاد؛ ده دقیقه بعد امتحان کن", 429)
        salt, good = saved.split(":")
    else:
        if not 6 <= len(pw) <= 64:
            return fail("رمز حداقل ۶ کاراکتر باشد")
        salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200000).hex()
    if saved:
        if not hmac.compare_digest(h, good):
            return fail("رمز اشتباه است", 403)
    elif not redis("HSETNX", PASS, name, salt + ":" + h):
        return fail("این خانه قبلاً رمز گرفته", 409)
    return jsonify(token=sign(name))


@app.post("/api/save")
def save():
    d, name = body()
    if not name or not hmac.compare_digest(str(d.get("token", "")).encode(), sign(name).encode()):
        return fail("اول رمز را وارد کن", 403)
    rec = load().get(name)
    custom = d.get("custom")
    if not rec or not isinstance(custom, dict):
        return fail("اطلاعات نادرست")
    rec["custom"] = {k: v if type(v := custom.get(k)) is int and 0 <= v < 10 else 0 for k in KEYS}
    redis("HSET", USERS, name, json.dumps(rec))
    return jsonify(rec=rec)


# ---------- مدیریت ----------
@app.get("/admin")
def admin_page():
    return send_file("admin.html")


@app.post("/api/admin")
def admin():
    d, name = body()
    if len(ADMIN) < 12:
        return fail("در Render متغیر ADMIN_PASSWORD را با حداقل ۱۲ کاراکتر بساز", 503)
    if not hmac.compare_digest(str(d.get("password", "")).encode(), ADMIN.encode()):
        return fail("رمز مدیریت اشتباه است", 403)
    action = d.get("action")
    users = load()
    if action != "list":
        if not name:
            return fail("آیدی معتبر نیست")
        if action == "add":
            if name in users:
                return fail("خانه‌ای با این اسم وجود دارد", 409)
            if create_house(name, users) in (None, "exists"):
                return fail("ساخته نشد")
        elif name not in users:
            return fail("خانه پیدا نشد", 404)
        elif action == "delete":
            cmds = [["HDEL", USERS, name], ["HDEL", PASS, name], ["HDEL", HOUSES, users[name]["idx"]]]
            old = json.loads(redis("GET", OLD) or "{}")
            if old.pop(name, None) is not None:
                cmds.append(["SET", OLD, json.dumps(old)])
            transaction(cmds)
        elif action == "move":
            number = d.get("number")
            if type(number) is not int or not 1 <= number <= CAPACITY:
                return fail("شماره باید بین ۱ و %d باشد" % CAPACITY)
            new, cur = number - 1, users[name]["idx"]
            other = next((n for n, u in users.items() if u["idx"] == new and n != name), None)
            users[name]["idx"] = new
            cmds = [["HDEL", HOUSES, cur], ["HSET", HOUSES, new, name],
                    ["HSET", USERS, name, json.dumps(users[name])]]
            if other:   # شماره پر است: جایشان عوض می‌شود
                users[other]["idx"] = cur
                cmds += [["HSET", HOUSES, cur, other], ["HSET", USERS, other, json.dumps(users[other])]]
            transaction(cmds)
        elif action == "vip":   # خانه لوکس: روشن / خاموش
            users[name]["vip"] = not users[name].get("vip", False)
            redis("HSET", USERS, name, json.dumps(users[name]))
        elif action == "resetpass":
            redis("HDEL", PASS, name)
        else:
            return fail("دستور ناشناخته")
        users = load()
    return jsonify(houses=sorted(([u["idx"] + 1, n, u.get("vip", False)] for n, u in users.items())))
