import logging, os, secrets, sqlite3, time
from functools import wraps
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

DB = os.environ.get("DB_PATH", "data/app.db")

app = Flask(__name__)
# Secret diambil dari environment variable; aplikasi gagal start jika tidak ada
app.config.update(SECRET_KEY=os.environ["SECRET_KEY"], SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=1800)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
gagal = {}  # alamat IP -> daftar waktu login gagal


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def tutup(_):
    if "db" in g:
        g.db.close()


def init_db():
    os.makedirs(os.path.dirname(DB) or ".", exist_ok=True)
    with sqlite3.connect(DB) as c:
        c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS pengumuman(id INTEGER PRIMARY KEY, judul TEXT, kategori TEXT, isi TEXT, dibuat TEXT DEFAULT (date('now','localtime')))")
        for nama, env, role in (("admin", "ADMIN_PASSWORD", "ADMIN"), ("mahasiswa", "USER_PASSWORD", "USER")):
            c.execute("INSERT OR IGNORE INTO users(username,password,role) VALUES(?,?,?)",
                      (nama, generate_password_hash(os.environ[env]), role))


def catat(aksi):
    app.logger.warning("AUDIT ip=%s user=%s %s", request.remote_addr,
                       g.user["username"] if g.get("user") else "-", aksi)


@app.before_request
def periksa():
    # Zero Trust: identitas dan role diperiksa ulang dari database di setiap request
    g.user = db().execute("SELECT * FROM users WHERE id=?", (session.get("uid"),)).fetchone()
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and not secrets.compare_digest(
            request.form.get("csrf", "").encode(), session["csrf"].encode()):
        abort(400)


@app.after_request
def header_aman(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'"
    r.headers["Cache-Control"] = "no-store"
    return r


def wajib_login(f):
    @wraps(f)
    def w(*a, **k):
        if not g.user:
            return redirect(url_for("login"))
        return f(*a, **k)
    return w


def wajib_admin(f):
    @wraps(f)
    @wajib_login
    def w(*a, **k):
        if g.user["role"] != "ADMIN":
            catat(f"AKSES_DITOLAK {request.path}")
            abort(403)
        return f(*a, **k)
    return w


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip, now = request.remote_addr, time.time()
        gagal[ip] = [t for t in gagal.get(ip, []) if now - t < 300]
        if len(gagal[ip]) >= 5:
            flash("Terlalu banyak percobaan. Coba lagi dalam 5 menit.")
            return render_template("login.html"), 429
        u = db().execute("SELECT * FROM users WHERE username=?", (request.form.get("username", ""),)).fetchone()
        if u and check_password_hash(u["password"], request.form.get("password", "")):
            session.clear()
            session.permanent = True
            session["uid"] = u["id"]
            g.user = u
            catat("LOGIN_BERHASIL")
            return redirect(url_for("index"))
        gagal[ip].append(now)
        catat("LOGIN_GAGAL")
        flash("Username atau password salah.")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.post("/logout")
def logout():
    catat("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@wajib_login
def index():
    q = request.args.get("q", "")
    rows = db().execute("SELECT * FROM pengumuman WHERE judul LIKE ? OR isi LIKE ? ORDER BY id DESC",
                        (f"%{q}%", f"%{q}%")).fetchall()
    return render_template("index.html", rows=rows, q=q)


@app.route("/admin")
@wajib_admin
def admin():
    rows = db().execute("SELECT * FROM pengumuman ORDER BY id DESC").fetchall()
    return render_template("admin.html", rows=rows)


@app.route("/admin/tambah", methods=["GET", "POST"])
@app.route("/admin/ubah/<int:pid>", methods=["GET", "POST"])
@wajib_admin
def form(pid=None):
    p = db().execute("SELECT * FROM pengumuman WHERE id=?", (pid,)).fetchone()
    if pid and not p:
        abort(404)
    if request.method == "POST":
        data = [request.form.get(k, "").strip() for k in ("judul", "kategori", "isi")]
        if not all(data) or len(data[0]) > 120 or len(data[2]) > 2000:
            flash("Isi semua kolom. Judul maksimal 120 dan isi maksimal 2000 karakter.")
            return render_template("form.html", p=request.form), 400
        if pid:
            db().execute("UPDATE pengumuman SET judul=?,kategori=?,isi=? WHERE id=?", (*data, pid))
        else:
            db().execute("INSERT INTO pengumuman(judul,kategori,isi) VALUES(?,?,?)", data)
        db().commit()
        catat(f"SIMPAN_PENGUMUMAN id={pid or 'baru'}")
        flash("Pengumuman disimpan.")
        return redirect(url_for("admin"))
    return render_template("form.html", p=p)


@app.post("/admin/hapus/<int:pid>")
@wajib_admin
def hapus(pid):
    db().execute("DELETE FROM pengumuman WHERE id=?", (pid,))
    db().commit()
    catat(f"HAPUS_PENGUMUMAN id={pid}")
    flash("Pengumuman dihapus.")
    return redirect(url_for("admin"))


@app.errorhandler(403)
def ditolak(_):
    return render_template("403.html"), 403


init_db()
