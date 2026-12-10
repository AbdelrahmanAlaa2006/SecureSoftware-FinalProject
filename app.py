import os, sqlite3
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, flash, jsonify, abort, send_file, render_template_string, current_app
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")
app.config["DATABASE"] = os.path.join(app.root_path, "instance", "cyberrange.sqlite")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

LAYOUT = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>CyberRange CTF</title>
<style>
@font-face{font-family:'Outfit';font-weight:500;src:url(/static/fonts/Outfit-500.ttf)}
@font-face{font-family:'Outfit';font-weight:600;src:url(/static/fonts/Outfit-600.ttf)}
@font-face{font-family:'Outfit';font-weight:700;src:url(/static/fonts/Outfit-700.ttf)}
@font-face{font-family:'Outfit';font-weight:800;src:url(/static/fonts/Outfit-800.ttf)}
:root{--paper:#f5f3ee;--ink:#191714;--soft:#3f3a32;--muted:#736c60;--line:#dcd7cc;
 --accent:#175e54;--accent-dark:#0f463e;--accent-2:#9fd0c7;--gold:#a8841f;--gold-b:#f5c84c;--panel:#142a25}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:500 16px/1.6 'Outfit','Segoe UI',system-ui,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.topbar{position:relative;overflow:hidden;background:var(--panel)}
.topbar::before{content:"";position:absolute;inset:0;opacity:.16;background-size:60px 104px;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='60' height='104'%3E%3Cpath d='M0 0V104M60 0V104M0 0L60 34.6M0 34.6L60 69.2M0 69.2L60 103.8M60 0L0 34.6M60 52L0 86.6' fill='none' stroke='%23d4af37' stroke-width='0.8'/%3E%3C/svg%3E");
 -webkit-mask-image:linear-gradient(to right,#000 0%,transparent 65%);mask-image:linear-gradient(to right,#000 0%,transparent 65%)}
.topbar .in{position:relative;max-width:1040px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;gap:16px}
.lab{font-size:11px;font-weight:700;letter-spacing:.14em;color:var(--accent-2);
 border:1px solid rgba(159,208,199,.35);border-radius:999px;padding:3px 11px}
.najdi{height:12px;background-color:var(--panel);border-bottom:2px solid var(--gold-b);background-size:24px 12px;background-repeat:repeat-x;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='24' height='12'%3E%3Cpath d='M0 9L6 3L12 9L18 3L24 9' fill='none' stroke='%23d4af37' stroke-opacity='0.7' stroke-width='1'/%3E%3C/svg%3E")}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;opacity:.07;background-size:60px 104px;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='60' height='104'%3E%3Cpath d='M0 0V104M60 0V104M0 0L60 34.6M0 34.6L60 69.2M0 69.2L60 103.8M60 0L0 34.6M60 52L0 86.6' fill='none' stroke='%23175e54' stroke-width='0.8'/%3E%3C/svg%3E");
 -webkit-mask-image:radial-gradient(circle at 0% 100%,#000 0%,transparent 55%);mask-image:radial-gradient(circle at 0% 100%,#000 0%,transparent 55%)}
.deco{position:fixed;right:-70px;bottom:-60px;width:520px;height:520px;color:var(--accent);opacity:.09;pointer-events:none;z-index:0}
.brand{display:flex;align-items:center;gap:9px;color:#fff;font-weight:800;font-size:20px}
.brand b{color:var(--gold-b)}.brand:hover{text-decoration:none}
.links{display:flex;gap:4px;margin-left:auto;flex-wrap:wrap}
.links a{color:#d7e7e2;padding:7px 13px;border-radius:8px;font-weight:600;font-size:15px}
.links a:hover{background:rgba(159,208,199,.14);text-decoration:none}
.links a.on{background:rgba(159,208,199,.2);color:#fff}
.links a.out{border:1px solid rgba(245,200,76,.55);color:var(--gold-b)}
main{position:relative;z-index:1;max-width:1040px;margin:34px auto;padding:0 20px}
h1{font-size:30px;font-weight:800;margin:0 0 20px;line-height:1.25}
h1::after{content:"";display:block;width:120px;height:14px;margin-top:8px;background-size:40px 14px;background-repeat:repeat-x;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='40' height='14'%3E%3Cpath d='M0 7H40' stroke='%23d4af37' stroke-opacity='0.6' stroke-width='1'/%3E%3Cpath d='M20 2L25 7L20 12L15 7Z' fill='%23d4af37'/%3E%3C/svg%3E")}
h2,h3{color:var(--accent);font-weight:700;margin:0 0 6px}
p{color:var(--soft);margin:6px 0}
small,.muted{color:var(--muted)}
.card,details,main>form{background:#fff;border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin:14px 0;
 box-shadow:0 1px 2px rgba(25,23,20,.05)}
main>form{max-width:520px}
.card,main>form{position:relative}
.card::before,main>form::before{content:"";position:absolute;top:-1px;left:-1px;width:20px;height:20px;
 border-top:2px solid var(--gold-b);border-left:2px solid var(--gold-b);border-top-left-radius:14px;pointer-events:none}
.card::after,main>form::after{content:"";position:absolute;right:-1px;bottom:-1px;width:20px;height:20px;
 border-bottom:2px solid var(--accent-2);border-right:2px solid var(--accent-2);border-bottom-right-radius:14px;pointer-events:none}
.card a{display:inline-block;margin:8px 8px 0 0;padding:7px 15px;border-radius:999px;background:#e6f1ee;font-weight:600;font-size:14px}
.card a:hover{background:var(--accent);color:#fff;text-decoration:none}
summary{cursor:pointer;font-weight:700;color:var(--accent)}
label{display:block;font-weight:600;font-size:14px;color:var(--soft);margin-top:6px}
input,textarea,select{display:block;width:100%;margin:6px 0 14px;padding:11px 13px;font:inherit;color:var(--ink);
 background:#fbfaf7;border:1px solid var(--line);border-radius:10px}
input:focus,textarea:focus,select:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px rgba(23,94,84,.15)}
button{font:inherit;font-weight:700;color:#fff;background:var(--accent);border:0;border-radius:10px;padding:11px 22px;cursor:pointer}
button:hover{background:var(--accent-dark)}
.flash{background:#fbf3dc;border:1px solid #ecd9a0;color:#5c4610;padding:12px 16px;border-radius:10px;margin:0 0 16px}
table{width:100%;border-collapse:separate;border-spacing:0;background:#fff;border:1px solid var(--line);border-radius:12px;overflow:hidden}
th{background:var(--accent);color:#eafaf5;text-align:left;padding:12px 16px;font-weight:700}
td{padding:12px 16px;border-top:1px solid var(--line)}
tr:nth-child(odd) td{background:#faf8f3}
ul{list-style:none;padding:0}
li{background:#fff;border:1px solid var(--line);border-radius:10px;padding:11px 16px;margin:8px 0}
footer{position:relative;z-index:1;text-align:center;color:var(--muted);font-size:13px;padding:10px 0 34px}
footer .zig{width:220px;height:12px;margin:0 auto 10px;background-size:24px 12px;background-repeat:repeat-x;opacity:.8;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='24' height='12'%3E%3Cpath d='M0 9L6 3L12 9L18 3L24 9' fill='none' stroke='%23b08d24' stroke-width='1'/%3E%3C/svg%3E")}
</style></head><body>
<header class="topbar"><div class="in">
<a class="brand" href="/dashboard"><svg width="24" height="28" viewBox="0 0 34 40" aria-hidden="true">
<path d="M17 1 L32 7 V19 C32 30 25 36 17 39 C9 36 2 30 2 19 V7 Z" fill="none" stroke="#f5c84c" stroke-width="2.4"/>
<circle cx="17" cy="17" r="4.3" fill="none" stroke="#9fd0c7" stroke-width="2.4"/>
<rect x="15.3" y="19" width="3.4" height="8" rx="1.3" fill="#9fd0c7"/></svg><span>Cyber<b>Range</b></span></a>
<span class="lab">CTF LAB</span>
<nav class="links">
{% if session.get('user_id') %}
<a href="/dashboard" class="{{ 'on' if request.path.startswith('/dashboard') }}">Dashboard</a>
<a href="/search" class="{{ 'on' if request.path.startswith('/search') }}">Search</a>
{% if session.get('role') in ('admin','author') %}<a href="/manage" class="{{ 'on' if request.path.startswith('/manage') }}">Manage</a>{% endif %}
<a href="/profile" class="{{ 'on' if request.path.startswith('/profile') }}">Profile</a>
<a href="/logout" class="out">Logout</a>
{% else %}
<a href="/login" class="{{ 'on' if request.path.startswith('/login') }}">Sign in</a>
<a href="/register" class="{{ 'on' if request.path.startswith('/register') }}">Register</a>
{% endif %}
</nav></div></header>
<div class="najdi"></div>
<svg class="deco" viewBox="0 0 400 400" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2">
<path d="M250 60 L360 104 V196 C360 286 310 336 250 360 C190 336 140 286 140 196 V104 Z"/>
<path d="M250 84 L338 120 V196 C338 270 298 312 250 334 C202 312 162 270 162 196 V120 Z" stroke-width="1" stroke-dasharray="4 6"/>
<circle cx="250" cy="188" r="24"/><path d="M240 206 H260 L266 262 H234 Z"/>
<path d="M140 150 H86 V92 H34"/><circle cx="28" cy="92" r="6"/>
<path d="M140 236 H62 V306"/><circle cx="62" cy="312" r="6"/>
<path d="M162 270 L118 314 H110"/><circle cx="104" cy="314" r="6"/>
<path d="M30 196 l14 -8 l14 8 v16 l-14 8 l-14 -8 z"/><path d="M58 204 H140"/>
<path d="M100 26 l14 -8 l14 8 v16 l-14 8 l-14 -8 z"/><path d="M114 50 V92"/>
<text x="20" y="384" font-family="monospace" font-size="15" fill="currentColor" stroke="none">0x4C 0x41 0x42 0101 1100</text>
</svg>
<main>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
{{ body|safe }}
</main>
<footer><div class="zig"></div>CyberRange CTF · local training build</footer>
</body></html>
"""

def page(body, **kwargs):
    return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'player');
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, name TEXT UNIQUE, captain_id INTEGER,
 invite_code TEXT);
CREATE TABLE IF NOT EXISTS members(team_id INTEGER, user_id INTEGER, member_role TEXT DEFAULT 'member',
 PRIMARY KEY(team_id,user_id));
CREATE TABLE IF NOT EXISTS competitions(id INTEGER PRIMARY KEY, name TEXT, description TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS challenges(id INTEGER PRIMARY KEY, competition_id INTEGER, title TEXT,
 category TEXT, description TEXT, points INTEGER, flag_hash TEXT, hint TEXT, file_name TEXT,
 is_published INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, user_id INTEGER, team_id INTEGER,
 challenge_id INTEGER, submitted_flag TEXT, is_correct INTEGER, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS solves(id INTEGER PRIMARY KEY, team_id INTEGER, challenge_id INTEGER,
 points_awarded INTEGER, solved_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT, body TEXT);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn: conn.close()

def setup():
    conn = db()
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo = [
            ("admin","admin@cyberrange.local","AdminPass!2026","admin"),
            ("maya","maya@cyberrange.local","MayaPass!2026","player"),
            ("omar","omar@cyberrange.local","OmarPass!2026","player"),
            ("sara","sara@cyberrange.local","SaraPass!2026","author")
        ]
        for u,e,p,r in demo:
            conn.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                         (u,e,generate_password_hash(p),r))
        conn.execute("INSERT INTO teams VALUES(1,'NullPointers',2,'NULL-2026')")
        conn.execute("INSERT INTO teams VALUES(2,'PacketPirates',3,'PACKET-2026')")
        conn.execute("INSERT INTO members VALUES(1,2,'captain')")
        conn.execute("INSERT INTO members VALUES(2,3,'captain')")
        conn.execute("INSERT INTO competitions VALUES(1,'Winter CTF','Practice competition for web, crypto, forensics and reversing.','open')")
        for title,cat,desc,pts,flag,hint,pub in [
            ("Cookie Crumbs","Web","Inspect how identity and session state are handled.",100,"flag{cookie_crumbs}","What does the browser send on every request?",1),
            ("Hidden in Plain Sight","Forensics","Download the evidence bundle and inspect its metadata.",150,"flag{metadata_matters}","Look beyond the visible file contents.",1),
            ("Team Spirit","Web","A challenge about team membership and access boundaries.",200,"flag{teams_need_boundaries}","Compare the UI with what the server enforces.",0),
            ("The Scorekeeper","Business Logic","One successful solve should count once.",250,"flag{one_solve_one_score}","Think about simultaneous requests.",0)
        ]:
            conn.execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published)
                            VALUES(1,?,?,?,?,?,?,?)""",
                         (title,cat,desc,pts,generate_password_hash(flag),hint,pub))
        conn.execute("INSERT INTO announcements VALUES(1,1,'Welcome to Winter CTF','Welcome! Read the rules before submitting flags.')")
        conn.commit()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("user_id"): return redirect("/login")
            row = db().execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
            if not row or row["role"] not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

@app.before_request
def initialize():
    setup()

@app.route("/")
def index(): return redirect("/dashboard" if session.get("user_id") else "/login")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        email=request.form.get("email","").strip()
        password=request.form.get("password","")
        if len(username)<3 or len(password)<8:
            flash("Username or password does not meet requirements."); return redirect("/register")
        try:
            cur=db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (username,email,generate_password_hash(password)))
            db().commit()
            session["user_id"]=cur.lastrowid
            return redirect("/dashboard")
        except Exception:
            flash("Registration failed."); return redirect("/register")
    return page("""<h1>Create player account</h1><form method=post>
      Username<input name=username><Email><input name=email><label>Password</label><input name=password type=password>
      <button>Create account</button></form>""")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        identity=request.form.get("identity","").strip()
        password=request.form.get("password","")
        # Search by username or email.
        sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
        user=db().execute(sql).fetchone()
        if user and check_password_hash(user["password_hash"],password):
            session["user_id"]=user["id"]; session["role"]=user["role"]
            return redirect("/dashboard")
        flash("Invalid credentials.")
    return page("""<h1>Sign in to CyberRange</h1><form method=post>
      <label>Username or email</label><input name=identity>
      <label>Password</label><input name=password type=password><button>Sign in</button></form>
      <p>Demo: admin / AdminPass!2026 · maya / MayaPass!2026 · omar / OmarPass!2026 · sara / SaraPass!2026</p>
      <a href=/register>Register</a>""")

@app.route("/logout")
def logout():
    session.pop("user_id",None)
    return redirect("/login")

@app.route("/dashboard")
@login_required
def dashboard():
    comps=db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns=db().execute("SELECT announcements.*,users.username author FROM announcements JOIN users ON users.id=announcements.author_id ORDER BY id DESC").fetchall()
    body="<h1>CyberRange Operations Hub</h1><p>Welcome, "+str(session.get("user_id"))+"</p>"
    for c in comps: body+=f"<div class=card><h2>{c['name']}</h2><p>{c['description']}</p><a href=/competition/{c['id']}>Open competition</a> <a href=/leaderboard/{c['id']}>Leaderboard</a></div>"
    for a in anns: body+=f"<div class=card><h3>{a['title']}</h3><div>{a['body']}</div><small>By {a['author']}</small></div>"
    return page(body)

@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp=db().execute("SELECT * FROM competitions WHERE id=?",(cid,)).fetchone()
    if not comp: abort(404)
    rows=db().execute("SELECT * FROM challenges WHERE competition_id=?",(cid,)).fetchall()
    body=f"<h1>{comp['name']}</h1><p>{comp['description']}</p>"
    for c in rows:
        body+=f"<div class=card><h3>{c['title']}</h3><p>{c['category']} · {c['points']} points</p><p>{c['description']}</p><a href=/challenge/{c['id']}>Open challenge</a></div>"
    return page(body)

@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    c=db().execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c: abort(404)
    return page("""<h1>{{c.title}}</h1><p>{{c.category}} · {{c.points}} points</p>
      <div class=card>{{c.description|safe}}</div>
      <details><summary>Hint</summary><p>{{c.hint}}</p></details>
      {% if c.file_name %}<a href="/challenge-file/{{c.file_name}}">Download challenge file</a>{% endif %}
      <form method=post action="/submit/{{c.id}}"><label>Flag</label><input name=flag><button>Submit flag</button></form>""", c=c)

@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    conn=db(); c=conn.execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c: abort(404)
    team=conn.execute("SELECT t.* FROM teams t JOIN members m ON m.team_id=t.id WHERE m.user_id=? LIMIT 1",(session["user_id"],)).fetchone()
    if not team: flash("Join a team first."); return redirect(f"/challenge/{challenge_id}")
    flag=request.form.get("flag","").strip()
    correct=check_password_hash(c["flag_hash"],flag)
    conn.execute("INSERT INTO submissions(user_id,team_id,challenge_id,submitted_flag,is_correct) VALUES(?,?,?,?,?)",
                 (session["user_id"],team["id"],challenge_id,flag[:250],int(correct)))
    if correct:
        conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
                     (team["id"],challenge_id,c["points"]))
        flash("Correct flag! Points added.")
    else: flash("Incorrect flag.")
    conn.commit()
    return redirect(f"/challenge/{challenge_id}")

@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    rows=db().execute("""SELECT t.name,COALESCE(SUM(s.points_awarded),0) score FROM teams t
      LEFT JOIN solves s ON s.team_id=t.id GROUP BY t.id ORDER BY score DESC""").fetchall()
    return page("<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>"+
                "".join(f"<tr><td>{r['name']}</td><td>{r['score']}</td></tr>" for r in rows)+"</table>")

@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t: abort(404)
    members=db().execute("SELECT users.username,members.member_role FROM members JOIN users ON users.id=members.user_id WHERE members.team_id=?",(team_id,)).fetchall()
    return page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" for m in members)+"</ul><a href=/api/team/"+str(team_id)+"/activity>Activity API</a>")

@app.route("/team/join",methods=["POST"])
@login_required
def join_team():
    team_id=request.form.get("team_id",type=int); code=request.form.get("invite_code","")
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t or t["invite_code"]!=code: flash("Invalid invite."); return redirect("/dashboard")
    db().execute("INSERT OR IGNORE INTO members(team_id,user_id) VALUES(?,?)",(team_id,session["user_id"]))
    db().commit(); return redirect(f"/team/{team_id}")

@app.route("/profile",methods=["GET","POST"])
@login_required
def profile():
    if request.method=="POST":
        role=request.form.get("role"); email=request.form.get("email","")
        if role: db().execute("UPDATE users SET role=? WHERE id=?",(role,session["user_id"]))
        db().execute("UPDATE users SET email=? WHERE id=?",(email,session["user_id"]))
        db().commit(); flash("Profile updated."); return redirect("/profile")
    u=db().execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return page("""<h1>Profile</h1><form method=post><label>Email</label><input name=email value="{{u.email}}">
      <label>Role preference</label><input name=role value="{{u.role}}"><button>Save</button></form>""",u=u)

@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    path=os.path.join(app.config["UPLOAD_FOLDER"],filename)
    if not os.path.exists(path): abort(404)
    return send_file(path,as_attachment=True)

@app.route("/search")
@login_required
def search():
    q=request.args.get("q","")
    sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
    rows=db().execute(sql).fetchall()
    return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+
                "".join(f"<li><a href=/challenge/{r['id']}>{r['title']}</a></li>" for r in rows)+"</ul>")

@app.route("/manage")
@role_required("admin","author")
def manage():
    rows=db().execute("SELECT * FROM challenges").fetchall()
    return page("<h1>Challenge Management</h1><a href=/manage/new>New challenge</a><ul>"+
                "".join(f"<li>{r['title']} · {r['points']} points</li>" for r in rows)+"</ul>")

@app.route("/manage/new",methods=["GET","POST"])
@role_required("admin","author")
def new_challenge():
    if request.method=="POST":
        f=request.files.get("file"); filename=None
        if f and f.filename:
            filename=f.filename
            f.save(os.path.join(app.config["UPLOAD_FOLDER"],filename))
        db().execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,file_name,is_published)
          VALUES(1,?,?,?,?,?,?,?,1)""",
          (request.form.get("title"),request.form.get("category"),request.form.get("description"),
           request.form.get("points",100,type=int),generate_password_hash(request.form.get("flag","")),
           request.form.get("hint"),filename))
        db().commit(); return redirect("/manage")
    return page("""<h1>New challenge</h1><form method=post enctype=multipart/form-data>
      <label>Title</label><input name=title><label>Category</label><input name=category>
      <label>Description</label><textarea name=description></textarea><label>Points</label><input name=points type=number>
      <label>Flag</label><input name=flag><label>Hint</label><textarea name=hint></textarea>
      <label>Challenge file</label><input name=file type=file><button>Create</button></form>""")

@app.route("/manage/announcement",methods=["POST"])
@role_required("admin","author")
def announcement():
    db().execute("INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
                 (session["user_id"],request.form.get("title",""),request.form.get("body","")))
    db().commit(); return redirect("/dashboard")

@app.route("/api/me")
@login_required
def api_me():
    u=db().execute("SELECT id,username,email,role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return jsonify(dict(u))

@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    c=db().execute("SELECT * FROM challenges WHERE id=?",(cid,)).fetchone()
    if not c: abort(404)
    return jsonify(dict(c))

@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    rows=db().execute("""SELECT submissions.id,users.username,submissions.submitted_flag,
      submissions.is_correct,submissions.submitted_at FROM submissions JOIN users
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",(tid,)).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__=="__main__":
    with app.app_context(): setup()
    app.run(host="127.0.0.1",port=5000,debug=True)
