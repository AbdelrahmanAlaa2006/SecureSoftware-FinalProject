import os, sqlite3, time, logging
from collections import defaultdict
from functools import wraps
from markupsafe import escape
from flask import Flask, g, request, session, redirect, url_for, flash, jsonify, abort, send_file, render_template_string, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename, safe_join

app = Flask(__name__)
# F-11: no hardcoded secret. Use SECRET_KEY from the environment; if it is not
# set, generate a random ephemeral key for local dev (sessions reset on restart).
# A fixed, shared default would let anyone forge session cookies.
_secret = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
app.config["SECRET_KEY"] = _secret
app.config["DATABASE"] = os.path.join(app.root_path, "instance", "cyberrange.sqlite")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # F-07/F-13: cap upload size at 5 MB
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# F-12: configure a security logger so auth/authorisation events are traceable.
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
security_log = logging.getLogger("cyberrange.security")

# F-13: lightweight per-IP rate limiting on sensitive POST endpoints. Keeps a
# sliding window of recent timestamps in memory. Off under TESTING unless a
# test turns it on with RATE_LIMIT=True.
_RATE = defaultdict(list)
RATE_RULES = {"login": (10, 60), "submit": (20, 60)}  # endpoint: (max_calls, seconds)

@app.before_request
def _rate_limit():
    if not app.config.get("RATE_LIMIT", not app.config.get("TESTING")): return
    if request.method != "POST": return
    rule = RATE_RULES.get(request.endpoint or "")
    if not rule: return
    max_calls, per = rule
    key = f"{request.endpoint}:{request.remote_addr}"
    now = time.time()
    _RATE[key] = [t for t in _RATE[key] if now - t < per]
    if len(_RATE[key]) >= max_calls:
        security_log.warning("rate limit exceeded for %s", key)
        abort(429)
    _RATE[key].append(now)

@app.errorhandler(403)
def _log_forbidden(e):
    security_log.warning("403 forbidden: user=%s path=%s", session.get("user_id"), request.path)
    return ("Forbidden", 403)

# F-12: an audit line for every security-relevant action: sign-ins (with the
# outcome), flag submissions, team joins, profile changes and content changes.
# Passwords are never logged; %r keeps user text on one line (no log forging).
_AUDITED = {"login", "submit", "join_team", "profile", "new_challenge", "announcement"}

@app.after_request
def _audit(resp):
    if request.method == "POST" and request.endpoint in _AUDITED:
        if request.endpoint == "login":
            ok = resp.status_code in (301, 302) and resp.headers.get("Location", "").endswith("/dashboard")
            security_log.info("login %s: identity=%r ip=%s", "ok" if ok else "failed",
                              request.form.get("identity", "")[:80], request.remote_addr)
        else:
            security_log.info("%s: user=%s status=%s path=%s", request.endpoint,
                              session.get("user_id"), resp.status_code, request.path)
    return resp

LAYOUT = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>CyberRange CTF</title>
<script>(function(){var t=localStorage.getItem('cr-theme');if(t!=='dark'&&t!=='light'){t=matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'}document.documentElement.setAttribute('data-theme',t)})();
function crTheme(){var r=document.documentElement,n=r.getAttribute('data-theme')==='dark'?'light':'dark';r.setAttribute('data-theme',n);localStorage.setItem('cr-theme',n)}</script>
<style>
@font-face{font-family:'Outfit';font-weight:500;src:url(/static/fonts/Outfit-500.ttf)}
@font-face{font-family:'Outfit';font-weight:600;src:url(/static/fonts/Outfit-600.ttf)}
@font-face{font-family:'Outfit';font-weight:700;src:url(/static/fonts/Outfit-700.ttf)}
@font-face{font-family:'Outfit';font-weight:800;src:url(/static/fonts/Outfit-800.ttf)}
:root{color-scheme:light;--paper:#f5f3ee;--ink:#191714;--soft:#3f3a32;--muted:#736c60;--line:#dcd7cc;
 --accent:#175e54;--accent-2:#9fd0c7;--gold:#a8841f;--gold-b:#f5c84c;--panel:#142a25;
 --surface:#ffffff;--field:#fbfaf7;--zebra:#faf8f3;--pill:#e6f1ee;--th:#175e54;--th-ink:#eafaf5;
 --btn:#175e54;--btn-h:#0f463e;--flash-bg:#fbf3dc;--flash-line:#ecd9a0;--flash-ink:#5c4610;
 --shadow:rgba(25,23,20,.05);--ring:rgba(23,94,84,.15);--grid-op:.07;--deco-op:.09}
[data-theme=dark]{color-scheme:dark;--paper:#0e1a17;--ink:#e6eeeb;--soft:#c2cec9;--muted:#8ea29b;--line:#27413b;
 --accent:#6cc2af;--panel:#0b1613;--surface:#142521;--field:#0f1d1a;--zebra:#11201c;--pill:#1c3530;
 --th:#1d3c35;--th-ink:#d9ece6;--btn:#1f7a6c;--btn-h:#25907f;--flash-bg:#2a2311;--flash-line:#5a4818;--flash-ink:#f1d98c;
 --shadow:rgba(0,0,0,.35);--ring:rgba(108,194,175,.25);--grid-op:.10;--deco-op:.13}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:500 16px/1.6 'Outfit','Segoe UI',system-ui,sans-serif;
 transition:background-color .2s,color .2s}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.topbar{position:relative;overflow:hidden;background:var(--panel);border-bottom:3px solid var(--gold-b)}
.topbar::before{content:"";position:absolute;inset:0;opacity:.16;background-size:60px 104px;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='60' height='104'%3E%3Cpath d='M0 0V104M60 0V104M0 0L60 34.6M0 34.6L60 69.2M0 69.2L60 103.8M60 0L0 34.6M60 52L0 86.6' fill='none' stroke='%23d4af37' stroke-width='0.8'/%3E%3C/svg%3E");
 -webkit-mask-image:linear-gradient(to right,#000 0%,transparent 65%);mask-image:linear-gradient(to right,#000 0%,transparent 65%)}
.topbar .in{position:relative;max-width:1040px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;gap:16px}
.lab{font-size:11px;font-weight:700;letter-spacing:.14em;color:var(--accent-2);
 border:1px solid rgba(159,208,199,.35);border-radius:999px;padding:3px 11px}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;opacity:var(--grid-op);background-size:60px 104px;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='60' height='104'%3E%3Cpath d='M0 0V104M60 0V104M0 0L60 34.6M0 34.6L60 69.2M0 69.2L60 103.8M60 0L0 34.6M60 52L0 86.6' fill='none' stroke='%23175e54' stroke-width='0.8'/%3E%3C/svg%3E");
 -webkit-mask-image:radial-gradient(circle at 0% 100%,#000 0%,transparent 55%);mask-image:radial-gradient(circle at 0% 100%,#000 0%,transparent 55%)}
.deco{position:fixed;right:-70px;bottom:-60px;width:520px;height:520px;color:var(--accent);opacity:var(--deco-op);pointer-events:none;z-index:0}
[data-theme=dark] body::before{background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='60' height='104'%3E%3Cpath d='M0 0V104M60 0V104M0 0L60 34.6M0 34.6L60 69.2M0 69.2L60 103.8M60 0L0 34.6M60 52L0 86.6' fill='none' stroke='%239fd0c7' stroke-width='0.8'/%3E%3C/svg%3E")}
.theme{display:flex;align-items:center;justify-content:center;width:36px;height:36px;padding:0;margin-left:4px;
 border-radius:9px;background:transparent;border:1px solid rgba(159,208,199,.3);color:var(--accent-2)}
.theme:hover{background:rgba(159,208,199,.14)}
.theme .sun,[data-theme=dark] .theme .moon{display:none}
[data-theme=dark] .theme .sun{display:block}
.brand{display:flex;align-items:center;gap:9px;color:#fff;font-weight:800;font-size:20px}
.brand b{color:var(--gold-b)}.brand:hover{text-decoration:none}
.links{display:flex;gap:4px;margin-left:auto;flex-wrap:wrap}
.links a{color:#d7e7e2;padding:7px 13px;border-radius:8px;font-weight:600;font-size:15px}
.links a:hover{background:rgba(159,208,199,.14);text-decoration:none}
.links a.on{background:rgba(159,208,199,.2);color:#fff}
.links a.out{border:1px solid rgba(245,200,76,.55);color:var(--gold-b)}
main{position:relative;z-index:1;max-width:1040px;margin:34px auto;padding:0 20px}
h1{font-size:30px;font-weight:800;margin:0 0 20px;line-height:1.25}
h1::after{content:"";display:block;width:56px;height:3px;border-radius:2px;background:var(--gold-b);margin-top:10px}
h2,h3{color:var(--accent);font-weight:700;margin:0 0 6px}
p{color:var(--soft);margin:6px 0}
small,.muted{color:var(--muted)}
.card,details,main>form{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:20px 22px;margin:14px 0;
 box-shadow:0 1px 2px var(--shadow)}
main>form{max-width:520px}
.card,main>form{position:relative}
.card::before,main>form::before{content:"";position:absolute;top:-1px;left:-1px;width:20px;height:20px;
 border-top:2px solid var(--gold-b);border-left:2px solid var(--gold-b);border-top-left-radius:14px;pointer-events:none}
.card::after,main>form::after{content:"";position:absolute;right:-1px;bottom:-1px;width:20px;height:20px;
 border-bottom:2px solid var(--accent-2);border-right:2px solid var(--accent-2);border-bottom-right-radius:14px;pointer-events:none}
.card a{display:inline-block;margin:8px 8px 0 0;padding:7px 15px;border-radius:999px;background:var(--pill);font-weight:600;font-size:14px}
.card a:hover{background:var(--btn);color:#fff;text-decoration:none}
summary{cursor:pointer;font-weight:700;color:var(--accent)}
label{display:block;font-weight:600;font-size:14px;color:var(--soft);margin-top:6px}
input,textarea,select{display:block;width:100%;margin:6px 0 14px;padding:11px 13px;font:inherit;color:var(--ink);
 background:var(--field);border:1px solid var(--line);border-radius:10px}
input:focus,textarea:focus,select:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px var(--ring)}
button{font:inherit;font-weight:700;color:#fff;background:var(--btn);border:0;border-radius:10px;padding:11px 22px;cursor:pointer}
button:hover{background:var(--btn-h)}
.flash{background:var(--flash-bg);border:1px solid var(--flash-line);color:var(--flash-ink);padding:12px 16px;border-radius:10px;margin:0 0 16px}
table{width:100%;border-collapse:separate;border-spacing:0;background:var(--surface);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th{background:var(--th);color:var(--th-ink);text-align:left;padding:12px 16px;font-weight:700}
td{padding:12px 16px;border-top:1px solid var(--line)}
tr:nth-child(odd) td{background:var(--zebra)}
ul{list-style:none;padding:0}
li{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:11px 16px;margin:8px 0}
footer{position:relative;z-index:1;text-align:center;color:var(--muted);font-size:13px;padding:10px 0 34px}
.auth{display:flex;flex-direction:column;align-items:center;padding:34px 0 6px}
.shield-wrap{position:relative;width:min(440px,100%)}
.seal{position:absolute;top:-28px;left:50%;transform:translateX(-50%);z-index:3;width:58px;height:58px;border-radius:50%;
 display:grid;place-items:center;background:var(--panel);color:var(--gold-b);border:2px solid var(--gold-b);box-shadow:0 0 0 6px var(--paper)}
.shield,.shield-in{clip-path:polygon(50% 0,100% 7%,100% 64%,50% 100%,0 64%,0 7%)}
.shield{padding:2px;background:linear-gradient(165deg,var(--gold-b),var(--gold) 45%,var(--accent-2))}
.shield-in{position:relative;overflow:hidden;text-align:center;color:#e6f1ee;padding:66px 46px 172px;
 background:radial-gradient(120% 70% at 50% 0%,#1d3d36 0%,#142a25 55%,#0c1c18 100%)}
.shield-in::before{content:"";position:absolute;inset:0;opacity:.12;background-size:60px 104px;pointer-events:none;
 background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='60' height='104'%3E%3Cpath d='M0 0V104M60 0V104M0 0L60 34.6M0 34.6L60 69.2M0 69.2L60 103.8M60 0L0 34.6M60 52L0 86.6' fill='none' stroke='%23d4af37' stroke-width='0.8'/%3E%3C/svg%3E")}
.shield-in>*:not(.tip){position:relative}
.auth .logo{display:inline-flex;align-items:center;gap:8px;font-weight:800;font-size:22px;color:#fff}
.auth .logo b{color:var(--gold-b)}
.auth .tagline{margin:4px 0 18px;font-size:11px;font-weight:700;letter-spacing:.22em;color:var(--accent-2)}
.auth h1{color:#fff;font-size:26px;margin:0 0 22px}
.auth h1::after{margin:10px auto 0}
.fld{position:relative;display:block;margin:0 0 14px}
.fld>svg{position:absolute;left:15px;top:50%;transform:translateY(-50%);color:var(--gold);z-index:1}
.fld input{margin:0;height:52px;padding:0 46px;border-radius:12px;background:#eef4f2;color:#191714;border:1.5px solid transparent}
.fld input::placeholder{color:#6f7f7a}
.fld input:focus{border-color:var(--gold-b);box-shadow:0 0 0 4px rgba(245,200,76,.22)}
.eye{position:absolute;right:8px;top:50%;transform:translateY(-50%);width:36px;height:36px;padding:0;display:grid;place-items:center;
 background:transparent;color:#175e54;border-radius:8px}
.eye:hover{background:rgba(23,94,84,.1)}
.eye .off,.eye.show .on{display:none}.eye.show .off{display:block}
.go{position:relative;overflow:hidden;width:100%;height:54px;margin-top:6px;display:flex;align-items:center;justify-content:center;gap:10px;
 border-radius:12px;color:#241c05;font-size:17px;font-weight:800;background:linear-gradient(180deg,#f7d36a,#d4af37);
 box-shadow:inset 0 1px 0 rgba(255,255,255,.5),0 8px 18px rgba(212,175,55,.25)}
.go:hover{background:linear-gradient(180deg,#f9db7d,#c9a42f)}
.go::after{content:"";position:absolute;top:0;bottom:0;left:-60%;width:40%;transform:skewX(-20deg);
 background:linear-gradient(100deg,transparent,rgba(255,255,255,.45),transparent);transition:left .6s}
.go:hover::after{left:120%}
.auth .hint{margin:-4px 0 10px;font-size:12px;color:#9fb5ae;text-align:left}
.auth .alt{margin:18px 0 0;color:#b9cbc5;font-size:14px}
.auth .alt a{color:var(--gold-b);font-weight:700;border-bottom:1px solid currentColor}
.auth .alt a:hover{text-decoration:none}
.tip{position:absolute;left:50%;bottom:30px;transform:translateX(-50%);color:var(--gold-b);opacity:.75}
.demo{margin-top:26px;text-align:center;font-size:13px;color:var(--muted);max-width:640px}
.demo b{color:var(--ink)}
@media (max-width:560px){.lab{display:none}.shield-in{padding:66px 30px 160px}}
.demo span{display:inline-block;margin:6px 3px 0;padding:3px 11px;border:1px solid var(--line);border-radius:999px;background:var(--surface)}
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
</nav>
<button class="theme" type="button" onclick="crTheme()" aria-label="Switch light or dark mode" title="Light / dark mode">
<svg class="moon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>
<svg class="sun" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
</button></div></header>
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
<footer>CyberRange CTF · local training build</footer>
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
 points_awarded INTEGER, solved_at TEXT DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(team_id, challenge_id));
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
    # F-10: CREATE TABLE IF NOT EXISTS never changes an existing table, so a
    # database made before this fix has no UNIQUE(team_id, challenge_id). Give it
    # the same guarantee with a unique index, after removing any duplicate solves
    # the race already created (the earliest solve is kept).
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='ux_solves_team_challenge'").fetchone():
        conn.execute("DELETE FROM solves WHERE id NOT IN (SELECT MIN(id) FROM solves GROUP BY team_id, challenge_id)")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_solves_team_challenge ON solves(team_id, challenge_id)")
        conn.commit()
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
    return page("""<div class="auth"><div class="shield-wrap">
      <div class="seal"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="10" cy="8" r="4"/><path d="M3 21c1.3-3.6 4-5.5 7-5.5 1.3 0 2.5.3 3.6 1"/><path d="M18 14v6M15 17h6"/></svg></div>
      <div class="shield"><div class="shield-in">
      <div class="logo"><svg width="24" height="28" viewBox="0 0 34 40" fill="none"><path d="M17 1 L32 7 V19 C32 30 25 36 17 39 C9 36 2 30 2 19 V7 Z" stroke="#f5c84c" stroke-width="2.4"/><circle cx="17" cy="17" r="4.3" stroke="#9fd0c7" stroke-width="2.4"/><rect x="15.3" y="19" width="3.4" height="8" rx="1.3" fill="#9fd0c7"/></svg><span>Cyber<b>Range</b></span></div>
      <div class="tagline">CTF LAB · NEW PLAYER</div>
      <h1>Create account</h1>
      <form method=post>
      <label class="fld"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/></svg><input name=username placeholder="Username" aria-label="Username" autocomplete="username"></label>
      <label class="fld"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg><input name=email placeholder="Email" aria-label="Email" autocomplete="email"></label>
      <label class="fld"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/></svg><input name=password type=password placeholder="Password" aria-label="Password" autocomplete="new-password"><button type="button" class="eye" aria-label="Show or hide password" onclick="var i=this.previousElementSibling;i.type=i.type==='password'?'text':'password';this.classList.toggle('show')"><svg class="on" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg><svg class="off" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3l18 18"/><path d="M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1"/><path d="M6.6 6.6C4 8.3 2 12 2 12s3.5 7 10 7c1.6 0 3.1-.4 4.4-1"/></svg></button></label>
      <p class="hint">Username: 3+ characters · Password: 8+ characters</p>
      <button class="go">Create account <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
      </form>
      <p class="alt">Already a player? <a href=/login>Sign in</a></p>
      <svg class="tip" width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M12 11v4"/><path d="M8.5 16c.3-1.2.5-2.6.5-4a3 3 0 0 1 6 0c0 1.8-.2 3.5-.6 5"/><path d="M6 13.5V12a6 6 0 0 1 11.6-2.2"/><path d="M18 12c0 2.4-.3 4.6-.9 6.5"/><path d="M4.5 9A8 8 0 0 1 16 4.6"/></svg>
      </div></div></div></div>""")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        identity=request.form.get("identity","").strip()
        password=request.form.get("password","")
        # Search by username or email, using a parameterised query so the
        # identity value is always treated as data and never as SQL (F-01).
        user=db().execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identity, identity),
        ).fetchone()
        if user and check_password_hash(user["password_hash"],password):
            session["user_id"]=user["id"]; session["role"]=user["role"]
            return redirect("/dashboard")
        flash("Invalid credentials.")
    return page("""<div class="auth"><div class="shield-wrap">
      <div class="seal"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/><circle cx="12" cy="16" r="1.4" fill="currentColor"/></svg></div>
      <div class="shield"><div class="shield-in">
      <div class="logo"><svg width="24" height="28" viewBox="0 0 34 40" fill="none"><path d="M17 1 L32 7 V19 C32 30 25 36 17 39 C9 36 2 30 2 19 V7 Z" stroke="#f5c84c" stroke-width="2.4"/><circle cx="17" cy="17" r="4.3" stroke="#9fd0c7" stroke-width="2.4"/><rect x="15.3" y="19" width="3.4" height="8" rx="1.3" fill="#9fd0c7"/></svg><span>Cyber<b>Range</b></span></div>
      <div class="tagline">CTF LAB · PLAYER LOGIN</div>
      <h1>Sign in</h1>
      <form method=post>
      <label class="fld"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/></svg><input name=identity placeholder="Username or email" aria-label="Username or email" autocomplete="username"></label>
      <label class="fld"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/></svg><input name=password type=password placeholder="Password" aria-label="Password" autocomplete="current-password"><button type="button" class="eye" aria-label="Show or hide password" onclick="var i=this.previousElementSibling;i.type=i.type==='password'?'text':'password';this.classList.toggle('show')"><svg class="on" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg><svg class="off" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 3l18 18"/><path d="M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1"/><path d="M6.6 6.6C4 8.3 2 12 2 12s3.5 7 10 7c1.6 0 3.1-.4 4.4-1"/></svg></button></label>
      <button class="go">Sign in <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
      </form>
      <p class="alt">No account? <a href=/register>Register now</a></p>
      <svg class="tip" width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><path d="M12 11v4"/><path d="M8.5 16c.3-1.2.5-2.6.5-4a3 3 0 0 1 6 0c0 1.8-.2 3.5-.6 5"/><path d="M6 13.5V12a6 6 0 0 1 11.6-2.2"/><path d="M18 12c0 2.4-.3 4.6-.9 6.5"/><path d="M4.5 9A8 8 0 0 1 16 4.6"/></svg>
      </div></div></div>
      <div class="demo"><b>Demo accounts</b><br><span>admin / AdminPass!2026</span><span>maya / MayaPass!2026</span><span>omar / OmarPass!2026</span><span>sara / SaraPass!2026</span></div>
      </div>""")

@app.route("/logout")
def logout():
    session.pop("user_id",None)
    return redirect("/login")

@app.route("/dashboard")
@login_required
def dashboard():
    comps=db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns=db().execute("SELECT announcements.*,users.username author FROM announcements JOIN users ON users.id=announcements.author_id ORDER BY id DESC").fetchall()
    # F-08 / F-15: the template is a constant and every database value is passed
    # as context. Jinja auto-escapes it (no stored <script>) and never evaluates
    # it (an announcement containing {{7*7}} is shown as text, not as 49).
    return page("""<h1>CyberRange Operations Hub</h1><p>Welcome, {{ uid }}</p>
      {% for c in comps %}<div class=card><h2>{{ c.name }}</h2><p>{{ c.description }}</p>
        <a href=/competition/{{ c.id }}>Open competition</a> <a href=/leaderboard/{{ c.id }}>Leaderboard</a></div>{% endfor %}
      {% for a in anns %}<div class=card><h3>{{ a.title }}</h3><div>{{ a.body }}</div><small>By {{ a.author }}</small></div>{% endfor %}""",
      uid=session.get("user_id"), comps=comps, anns=anns)

@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp=db().execute("SELECT * FROM competitions WHERE id=?",(cid,)).fetchone()
    if not comp: abort(404)
    rows=db().execute("SELECT * FROM challenges WHERE competition_id=?",(cid,)).fetchall()
    # F-15: constant template, challenge text passed as context (escaped, never
    # evaluated). Players only see published challenges here (F-09).
    viewer=db().execute("SELECT role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    staff=bool(viewer) and viewer["role"] in ("admin","author")
    return page("""<h1>{{ comp.name }}</h1><p>{{ comp.description }}</p>
      {% for c in rows if staff or c.is_published %}<div class=card><h3>{{ c.title }}</h3>
        <p>{{ c.category }} · {{ c.points }} points</p><p>{{ c.description }}</p>
        <a href=/challenge/{{ c.id }}>Open challenge</a></div>{% endfor %}""",
      comp=comp, rows=rows, staff=staff)

@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    c=db().execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c or not (c["is_published"] or _is_staff()): abort(404)  # F-09: players never see unpublished
    return page("""<h1>{{c.title}}</h1><p>{{c.category}} · {{c.points}} points</p>
      <div class=card>{{c.description}}</div>
      <details><summary>Hint</summary><p>{{c.hint}}</p></details>
      {% if c.file_name %}<a href="/challenge-file/{{c.file_name}}">Download challenge file</a>{% endif %}
      <form method=post action="/submit/{{c.id}}"><label>Flag</label><input name=flag><button>Submit flag</button></form>""", c=c)

@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    conn=db(); c=conn.execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c or not (c["is_published"] or _is_staff()): abort(404)  # F-09: no flags for unpublished
    team=conn.execute("SELECT t.* FROM teams t JOIN members m ON m.team_id=t.id WHERE m.user_id=? LIMIT 1",(session["user_id"],)).fetchone()
    if not team: flash("Join a team first."); return redirect(f"/challenge/{challenge_id}")
    flag=request.form.get("flag","").strip()
    correct=check_password_hash(c["flag_hash"],flag)
    conn.execute("INSERT INTO submissions(user_id,team_id,challenge_id,submitted_flag,is_correct) VALUES(?,?,?,?,?)",
                 (session["user_id"],team["id"],challenge_id,flag[:250],int(correct)))
    if correct:
        # F-10: the UNIQUE(team_id,challenge_id) constraint plus INSERT OR IGNORE
        # makes scoring idempotent. Concurrent correct submissions collapse to a
        # single solve row, so points are awarded exactly once per team.
        cur=conn.execute("INSERT OR IGNORE INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
                         (team["id"],challenge_id,c["points"]))
        flash("Correct flag! Points added." if cur.rowcount else "Already solved by your team.")
    else: flash("Incorrect flag.")
    conn.commit()
    return redirect(f"/challenge/{challenge_id}")

@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    rows=db().execute("""SELECT t.name,COALESCE(SUM(s.points_awarded),0) score FROM teams t
      LEFT JOIN solves s ON s.team_id=t.id GROUP BY t.id ORDER BY score DESC""").fetchall()
    return page("""<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>
      {%- for r in rows %}<tr><td>{{ r.name }}</td><td>{{ r.score }}</td></tr>{% endfor %}</table>""", rows=rows)

@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t: abort(404)
    members=db().execute("SELECT users.username,members.member_role FROM members JOIN users ON users.id=members.user_id WHERE members.team_id=?",(team_id,)).fetchall()
    return page("""<h1>Team: {{ t.name }}</h1><ul>{% for m in members %}<li>{{ m.username }} — {{ m.member_role }}</li>{% endfor %}</ul>
      <a href=/api/team/{{ t.id }}/activity>Activity API</a>""", t=t, members=members)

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
        # F-04: never read role from the form. role is a privileged attribute and
        # is not user-editable; only the email is updated here.
        email=request.form.get("email","")
        db().execute("UPDATE users SET email=? WHERE id=?",(email,session["user_id"]))
        db().commit(); flash("Profile updated."); return redirect("/profile")
    u=db().execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return page("""<h1>Profile</h1><form method=post><label>Email</label><input name=email value="{{u.email}}">
      <label>Role</label><input value="{{u.role}}" disabled><button>Save</button></form>""",u=u)

@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    # F-06: safe_join confines the path to the upload folder and returns None
    # if the filename tries to escape it (e.g. ../../app.py).
    path=safe_join(app.config["UPLOAD_FOLDER"],filename)
    if path is None or not os.path.isfile(path): abort(404)
    return send_file(path,as_attachment=True)

@app.route("/search")
@login_required
def search():
    q=request.args.get("q","")
    # Parameterised query (F-02): keep the % wildcards inside the bound value so
    # the user input can never alter the SQL structure.
    like=f"%{q}%"
    rows=db().execute(
        "SELECT id,title,category,points FROM challenges WHERE title LIKE ? OR category LIKE ?",
        (like, like),
    ).fetchall()
    # Pass q and rows as bound template context instead of concatenating them
    # into the template source. Jinja auto-escapes them, which closes the SSTI
    # (F-03) and the reflected XSS (F-08): {{q}} is rendered as text, not code.
    return page(
        "<h1>Search</h1><form><input name=q value='{{ q }}'><button>Search</button></form>"
        "<ul>{% for r in rows %}<li><a href='/challenge/{{ r['id'] }}'>{{ r['title'] }}</a></li>{% endfor %}</ul>",
        q=q, rows=rows,
    )

@app.route("/manage")
@role_required("admin","author")
def manage():
    rows=db().execute("SELECT * FROM challenges").fetchall()
    return page("""<h1>Challenge Management</h1><a href=/manage/new>New challenge</a>
      <ul>{% for r in rows %}<li>{{ r.title }} · {{ r.points }} points</li>{% endfor %}</ul>""", rows=rows)

@app.route("/manage/new",methods=["GET","POST"])
@role_required("admin","author")
def new_challenge():
    if request.method=="POST":
        f=request.files.get("file"); filename=None
        if f and f.filename:
            # F-07: sanitise the client filename and allow-list extensions so a
            # user cannot choose the stored path or upload dangerous file types.
            allowed={"txt","pdf","zip","png","jpg","jpeg","gif","csv","json","bin"}
            safe=secure_filename(f.filename)
            ext=safe.rsplit(".",1)[-1].lower() if "." in safe else ""
            if not safe or ext not in allowed:
                flash("Unsupported or invalid file name."); return redirect("/manage/new")
            filename=safe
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

def _is_staff():
    """True for admins and authors (read from the database, not the session)."""
    row=db().execute("SELECT role FROM users WHERE id=?",(session.get("user_id"),)).fetchone()
    return bool(row) and row["role"] in ("admin","author")

@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    # F-09: never expose flag_hash, and hide unpublished challenges from
    # non-authors. Select an explicit safe column list.
    role=db().execute("SELECT role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    privileged = role and role["role"] in ("admin","author")
    sql=("SELECT id,competition_id,title,category,description,points,hint,file_name,is_published "
         "FROM challenges WHERE id=?")
    params=[cid]
    if not privileged:
        sql+=" AND is_published=1"
    c=db().execute(sql,params).fetchone()
    if not c: abort(404)
    return jsonify(dict(c))

@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    # F-05: only members of the team may read its activity feed.
    member=db().execute("SELECT 1 FROM members WHERE team_id=? AND user_id=?",
                        (tid,session["user_id"])).fetchone()
    if not member: abort(403)
    rows=db().execute("""SELECT submissions.id,users.username,submissions.submitted_flag,
      submissions.is_correct,submissions.submitted_at FROM submissions JOIN users
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",(tid,)).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__=="__main__":
    with app.app_context(): setup()
    # F-14: debug is off by default. Enable only for local dev via FLASK_DEBUG=1;
    # never run the interactive debugger on an exposed instance.
    debug = os.environ.get("FLASK_DEBUG","").lower() in ("1","true","yes")
    app.run(host="127.0.0.1",port=5000,debug=debug)
