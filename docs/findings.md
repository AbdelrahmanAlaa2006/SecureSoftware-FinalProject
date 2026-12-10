# CyberRange — Security Findings

Product security review of the CyberRange CTF platform (`app.py`). Findings were
found by **manual code review**, then **validated on a local instance** with the
reproducible script [`evidence/prove_findings.py`](evidence/prove_findings.py)
(raw output in [`evidence/validation_before_fixes.txt`](evidence/validation_before_fixes.txt)).
Scanners (Bandit, Semgrep, pip-audit) were used only to support the manual work,
not as the source of truth.

**15 findings total** — 11 manually reviewed core findings (≥8 required) plus 4
hardening issues. F-15 was found while reviewing the fix PRs, by following up
the HTML sinks Semgrep reported. Findings marked ★ go beyond what was covered in class.

| ID | Title | Route / function | STRIDE | Severity | Validated |
|----|-------|------------------|--------|----------|-----------|
| F-01 | SQL injection in login | `login` | S / E | Critical | ✅ script |
| F-02 | SQL injection in search → hash exfiltration | `search` | I | Critical | ✅ script |
| F-03 ★ | Server-Side Template Injection → RCE | `page` / `search` | E | Critical | ✅ script |
| F-04 ★ | Mass assignment → privilege escalation | `profile` | E | Critical | ✅ script |
| F-05 ★ | IDOR on team activity API | `api_team_activity` | I | High | ✅ script |
| F-06 | Path traversal in file download | `challenge_file` | I | High | ✅ script |
| F-07 | Unrestricted file upload | `new_challenge` | T | High | ✅ test |
| F-08 | Stored/reflected XSS | `search`, `dashboard`, `challenge` | T | High | ✅ test |
| F-09 | API leaks flag_hash & unpublished challenges | `api_challenge` | I | High | ✅ script |
| F-10 ★ | Race condition → duplicate scoring | `submit` | T | Medium | ✅ test |
| F-11 | Hardcoded/weak SECRET_KEY | app config | S | High | reasoned |
| F-12 | No audit logging | app-wide | R | Low | reasoned |
| F-13 | No rate limiting on login/submit | `login`, `submit` | D | Medium | ✅ test |
| F-14 | `debug=True` in production run | `__main__` | I / E | High | ✅ observed |
| F-15 ★ | Stored template injection via author content | `page` (`dashboard`, `competition`, `manage`) | E / T | High | ✅ test |

**Validated:** *✅ script* = reproduced on the running app by `evidence/prove_findings.py` (output in `evidence/validation_before_fixes.txt`); *✅ test* = the regression test reproduces the attack and fails on the original `app.py`, passes on the fix; *✅ observed* = seen when running the original app; *reasoned* = confirmed from the code.

Every regression test was also run against the original `app.py`: for every finding at least one of its tests fails on the original code and passes on the fix (a few extra tests only check that normal use still works).

Severity uses a CVSS-style mindset: *impact × ease of exploitation × privilege required*.

---

## F-01 — SQL injection in `/login` (authentication logic)

- **Affected:** `login()`, `app.py` ~line 142
- **STRIDE:** Spoofing, Elevation of Privilege
- **Severity:** Critical — **Attacker:** anonymous (no account). **Preconditions:** none. **Impact:** authentication logic manipulation, full DB read. **Assets:** A1, A2.

**Vulnerable code**
```python
sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
user = db().execute(sql).fetchone()
```

**Reproduction**
1. Go to `/login`.
2. Username/email field: `admin' -- `, any password.
3. The query becomes `... WHERE username = 'admin' -- ' OR email = ...`; the comment removes the rest. The `admin` row is selected (password is still checked, so this proves injection; combined with F-11 secret forgery it becomes full takeover). A `UNION SELECT` payload returns arbitrary table data.

**Expected vs actual:** Expected — identity treated as a literal value. Actual — identity is concatenated into SQL and executed.

**Remediation:** Parameterised query:
```python
user = db().execute(
    "SELECT * FROM users WHERE username = ? OR email = ?",
    (identity, identity),
).fetchone()
```

**Evidence:** `prove_findings.py` F-01 — injected `admin' -- ` is executed by the login query with no SQL error (the password is still checked, so this proves the injection, not a login).
**Regression tests** (`tests/test_sqli_login.py`, PR #2): `test_login_sqli_blocked`, `test_login_union_injection_blocked`, `test_login_injection_cannot_choose_the_account`.

---

## F-02 — SQL injection in `/search` → password-hash exfiltration

- **Affected:** `search()`, `app.py` ~line 258
- **STRIDE:** Information Disclosure
- **Severity:** Critical — **Attacker:** any logged-in player. **Preconditions:** a normal account. **Impact:** dump every table, including `password_hash`. **Assets:** A1, A3.

**Vulnerable code**
```python
sql = f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
```

**Reproduction**
1. Log in as `maya`.
2. `GET /search?q=zzz%' UNION SELECT username, password_hash, role, 1 FROM users -- `
3. Results render user password hashes.

**Expected vs actual:** Expected — search only matches challenge titles. Actual — four-column `UNION` returns user data into the results list.

**Remediation:** Parameterise and keep the `%` wildcards in the parameter:
```python
like = f"%{q}%"
rows = db().execute(
    "SELECT id,title,category,points FROM challenges WHERE title LIKE ? OR category LIKE ?",
    (like, like),
).fetchall()
```

**Evidence:** F-02 — `scrypt:...` hash rendered in the page.
**Regression test** (`tests/test_search_injection.py`, PR #4): `test_search_sqli_blocked`.

---

## F-03 ★ — Server-Side Template Injection in `/search` → RCE

- **Affected:** `page()`/`search()`, `app.py` ~lines 28-29, 260
- **STRIDE:** Elevation of Privilege (code execution)
- **Severity:** Critical — **Attacker:** any logged-in player. **Preconditions:** account. **Impact:** arbitrary expression evaluation in the Jinja sandbox → secret disclosure and, via Python object traversal, OS command execution. **Assets:** A7, A8, whole host.

**Root cause:** `page()` calls `render_template_string` on a body string that is
built by concatenating user input (the search box echoes `q` into the HTML, then
that HTML is rendered as a template). User input reaches the template engine as
template *source*, not as data.

```python
def page(body, **kwargs):
    return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))
...
return page("<h1>Search</h1><form><input name=q value='"+q+"'>...")
```

**Reproduction**
1. Log in. `GET /search?q={{7*7}}` → page shows `49`.
2. `GET /search?q={{config['SECRET_KEY']}}` → the secret is rendered.
   (Full RCE via `{{ cycler.__init__.__globals__.os.popen('id').read() }}` is
   possible; we stop at the arithmetic/secret probe on a shared machine.)

**Expected vs actual:** Expected — `q` shown as literal text. Actual — `q` is evaluated by Jinja.

**Remediation:** Never render user data as template source. Build pages with a
static template and pass user values as **context variables** that Jinja
auto-escapes, or escape before insertion. The fix refactors `page()` so bodies
are not double-rendered and search output uses `render_template_string` with
`q` passed as a bound variable, not concatenated.

**Evidence:** F-03 — `{{7*7}}` → `49`.
**Regression tests** (`tests/test_search_injection.py`, PR #4): `test_search_ssti_blocked`, `test_search_secret_not_leaked_via_ssti`.

---

## F-04 ★ — Mass assignment on `/profile` → privilege escalation

- **Affected:** `profile()`, `app.py` ~lines 239-240
- **STRIDE:** Elevation of Privilege
- **Severity:** Critical — **Attacker:** any logged-in player. **Preconditions:** account. **Impact:** self-promote to `admin`/`author`, unlocking content management. **Assets:** A2, A3, A5.

**Vulnerable code**
```python
role = request.form.get("role")
if role: db().execute("UPDATE users SET role=? WHERE id=?", (role, session["user_id"]))
```

The profile form exposes `role` as an editable field and writes it straight to
the DB — a privileged attribute the user should never control.

**Reproduction**
1. Log in as `maya` (player). `POST /profile` with `role=admin`.
2. `GET /api/me` → `"role":"admin"`. `GET /manage` → 200 (admin-only page).

**Expected vs actual:** Expected — users edit only their email. Actual — users set their own role.

**Remediation:** Remove `role` from the editable set; never read `role` from the
form. Only update `email` (and validate it). Role changes must be an
admin-only action.

**Evidence:** F-04 — role `player → admin`, `/manage` reachable.
**Regression test** (`tests/test_access_control.py`, PR #6): `test_profile_mass_assignment_blocked`.

---

## F-05 ★ — IDOR on `/api/team/<id>/activity`

- **Affected:** `api_team_activity()`, `app.py` ~line 310
- **STRIDE:** Information Disclosure
- **Severity:** High — **Attacker:** any logged-in player. **Preconditions:** account. **Impact:** read any team's submissions, including submitted flag strings. **Assets:** A6, A3.

**Vulnerable code:** the handler trusts `tid` from the URL and never checks that
the caller belongs to that team.

**Reproduction**
1. Log in as `maya` (team 1). `GET /api/team/2/activity` → 200 with team 2's submissions.

**Expected vs actual:** Expected — only members read their team's feed. Actual — any id works.

**Remediation:** Verify membership before returning data:
```python
member = db().execute(
    "SELECT 1 FROM members WHERE team_id=? AND user_id=?",
    (tid, session["user_id"]),
).fetchone()
if not member: abort(403)
```

**Evidence:** F-05 — cross-team access returned 200.
**Regression tests** (`tests/test_access_control.py`, PR #6): `test_team_activity_idor_blocked`, `test_team_activity_allowed_for_own_team`.

---

## F-06 — Path traversal in `/challenge-file/<path:filename>`

- **Affected:** `challenge_file()`, `app.py` ~line 250
- **STRIDE:** Information Disclosure
- **Severity:** High — **Attacker:** any logged-in player. **Preconditions:** account. **Impact:** read files outside the upload folder (source, SQLite DB, secrets). **Assets:** A7, A1, A8.

**Vulnerable code**
```python
path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
return send_file(path, as_attachment=True)
```

`<path:filename>` allows slashes; `os.path.join` with `../` escapes the folder.

**Reproduction:** `GET /challenge-file/..%2f..%2fapp.py` returns the app source.

**Expected vs actual:** Expected — only files inside `instance/uploads` can be downloaded. Actual — any file the server can read is returned.

**Remediation:** Resolve and confine to the upload folder, reject traversal:
```python
from werkzeug.utils import safe_join
path = safe_join(app.config["UPLOAD_FOLDER"], filename)
if path is None or not os.path.isfile(path): abort(404)
```

**Evidence:** before — `prove_findings.py` F-06: `../../app.py` returned source (status 200); after — the same request returns 404.
**Regression tests** (`tests/test_file_security.py`, PR #8): `test_path_traversal_blocked`, `test_path_traversal_encoded_blocked`.

---

## F-07 — Unrestricted file upload

- **Affected:** `new_challenge()`, `app.py` ~lines 276-277
- **STRIDE:** Tampering
- **Severity:** High — **Attacker:** author/admin (or a player who used F-04). **Preconditions:** elevated role. **Impact:** write arbitrary filename (combined with traversal, overwrite files), store dangerous content. **Assets:** A7.

**Vulnerable code**
```python
filename = f.filename
f.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
```

Raw client filename, no `secure_filename`, no extension allow-list, no size limit.

**Reproduction:** As `sara` (author), open `/manage/new` and upload a file named
`../escape.txt`; it is written one level above the upload folder. A file named
`evil.py` is accepted as well.

**Expected vs actual:** Expected — uploads keep a sanitised name inside the upload folder and only allowed types are accepted. Actual — the client's filename is used as a path and any type is saved.

**Remediation:** `secure_filename`, an extension allow-list (PR #8) and `MAX_CONTENT_LENGTH` of 5 MB (PR #12).

**Evidence:** before — on the original code the upload of `../escape.txt` lands outside the folder and `evil.py` is saved (both tests below fail); after — `escape.txt` is saved inside the folder and `evil.py` is rejected.
**Regression tests** (`tests/test_file_security.py`, PR #8): `test_upload_sanitises_filename`, `test_upload_rejects_bad_extension`; size cap: `test_upload_size_cap_set` (PR #12).

---

## F-08 — Stored / reflected XSS

- **Affected:** `dashboard()` (announcements, ~line 166), `challenge()` (`description|safe`, ~line 186), `search()` reflected `q` (~line 260)
- **STRIDE:** Tampering (session/DOM)
- **Severity:** High — **Attacker:** author (stored via announcement/description) or anyone (reflected). **Impact:** run JS in victims' browsers, steal session, act as admin. **Assets:** A2.

**Root cause:** announcement bodies and challenge descriptions are inserted with
`|safe` / f-string concatenation and never escaped; `search` reflects `q`.

**Reproduction:**
- (stored, visible in the browser) as `sara` (author), open `/manage/new` and create a challenge whose description is `<b>hello</b>`, then open `/challenge/<id>`: the word is bold, so the description is rendered as HTML. A description of `<script>alert('xss')</script>` runs for every visitor of that page. An announcement posted to `POST /manage/announcement` (no form in the UI) reaches every visitor of `/dashboard` unescaped in the same way.
- (reflected) as any player, search for `<b>hello</b>` and view the page source: the text is inserted unescaped inside the single-quoted `value` attribute of the search box. The browser shows it there as plain text, so a plain `<script>` typed into the search box does **not** run; but the value is not escaped, so a search value containing a single quote closes the attribute and adds its own markup to the page (a link to such a search is enough).

**Expected vs actual:** Expected — user text is shown as text (`&lt;script&gt;`). Actual — it is inserted as HTML and runs in the victim's browser.

**Remediation:** Remove `|safe`, render through Jinja auto-escaping (ties into
the F-03 refactor). Only trusted, sanitised HTML may bypass escaping.

**Evidence:** before — the three tests below fail on the original code (raw `<script>` in the page); after — the page contains `&lt;script&gt;`.
**Regression tests:** `test_search_reflected_xss_escaped` (PR #4); `test_announcement_body_escaped_on_dashboard`, `test_challenge_description_escaped` (PR #14). See also F-15.

---

## F-09 — API discloses `flag_hash` and unpublished challenges

- **Affected:** `api_challenge()` ~line 303 (also `competition`/`challenge` show unpublished)
- **STRIDE:** Information Disclosure
- **Severity:** High — **Attacker:** any player. **Impact:** obtain `flag_hash` (offline crack) and read challenges with `is_published=0`. **Assets:** A3, A5.

**Vulnerable code:** `return jsonify(dict(c))` serialises the whole row,
`flag_hash` included, with no publish check.

**Reproduction:** as `maya` (player), `GET /api/challenge/1` — the JSON contains `flag_hash`; `GET /api/challenge/3` (seeded with `is_published=0`) returns the unpublished challenge. `/challenge/3` also shows it, and `/submit/3` accepts its flag.

**Expected vs actual:** Expected — players see published challenges only, never `flag_hash`. Actual — the whole row of any challenge is returned.

**Remediation:** Select only safe columns; filter `is_published=1` for non-authors:
```python
c = db().execute(
    "SELECT id,competition_id,title,category,description,points,hint,file_name,is_published "
    "FROM challenges WHERE id=? AND is_published=1", (cid,)).fetchone()
```

**Evidence:** before — `prove_findings.py` F-09: the response contained `flag_hash` and an unpublished row; after — `flag_hash` is gone and unpublished challenges return 404 to players.
**Regression tests** (`tests/test_access_control.py`, PR #6): `test_api_challenge_hides_flag_hash`, `test_api_challenge_hides_unpublished`, `test_challenge_page_hides_unpublished`, `test_unpublished_challenge_rejects_flags`, `test_author_still_sees_unpublished`; competition page: `test_competition_page_hides_unpublished_from_players` (PR #14).

---

## F-10 ★ — Race condition in `/submit` → duplicate scoring

- **Affected:** `submit()`, `app.py` ~lines 199-205
- **STRIDE:** Tampering (score integrity)
- **Severity:** Medium — **Attacker:** any player on a team. **Preconditions:** account + team. **Impact:** submit the same correct flag concurrently; each inserts a `solves` row, multiplying points. **Assets:** A4.

**Root cause:** no uniqueness on `(team_id, challenge_id)` in `solves` and no
check-then-insert guard; concurrent requests all pass the "is it correct" check
before any writes a solve.

**Remediation:** `UNIQUE(team_id, challenge_id)` on `solves` + `INSERT OR IGNORE`,
and skip scoring if a solve already exists.

**Reproduction:** as `maya` (team NullPointers), submit the correct flag of challenge 1 (`flag{cookie_crumbs}`) to `/submit/1` several times, or from parallel requests. The leaderboard shows 100 points per submission instead of 100 once.

**Expected vs actual:** Expected — a challenge scores once per team. Actual — every correct submission inserts another `solves` row and adds the points again.

**Evidence:** before — `test_double_solve_scores_once` fails on the original code (score above 100 after repeated submissions); after — the score stays 100 and the response says "Already solved by your team". Databases created before the fix get the same unique index on start-up.
**Regression tests** (`tests/test_scoring_race.py`, PR #10): `test_double_solve_scores_once`, `test_unique_constraint_present`, `test_old_database_gets_the_constraint`.

---

## F-11 — Hardcoded / weak `SECRET_KEY`

- **Affected:** `app.config["SECRET_KEY"]`, ~line 7
- **STRIDE:** Spoofing
- **Severity:** High — **Attacker:** anyone who knows the default. **Impact:** forge session cookies → impersonate admin. **Assets:** A2, A8.

**Reproduction:** the key `cyberrange-dev-secret-change-me` is in the public source (line 7). Flask signs the session cookie (`user_id`, `role`) with it, so anyone who reads the repository can sign a cookie for any user or role.

**Expected vs actual:** Expected — a secret only the server knows. Actual — a fixed value published with the code.

**Remediation:** take `SECRET_KEY` from the environment; if it is not set, generate a random key at start-up (PR #12). Never commit real secrets.

**Evidence:** before — the default string is in `app.py`; after — it is gone, and two starts without `SECRET_KEY` get two different keys.
**Regression tests** (`tests/test_config_hardening.py`, PR #12): `test_secret_key_not_hardcoded_default`, `test_secret_key_comes_from_env_or_is_random`.

---

## F-12 — No audit logging (Repudiation)

- **Affected:** app-wide. **STRIDE:** Repudiation.
- **Severity:** Low — **Attacker:** any user who abuses the platform. **Impact:** sign-ins, failed logins, role changes, flag submissions and content changes leave no trace, so abuse cannot be investigated or proven. **Assets:** A2, A4.

**Reproduction:** start the original app, fail a login, log in, submit flags, post an announcement:
nothing about these actions is written anywhere.

**Expected vs actual:** Expected — security-relevant events are logged with who, what and when.
Actual — only the web server's request lines.

**Remediation:** a `cyberrange.security` logger records every sign-in with its outcome (never the
password), flag submissions, team joins, profile and content changes, 403 responses and rate-limit
hits; user text is logged with `%r` so it cannot forge log lines (PR #12).

**Evidence:** before — no security log exists; after — `test_login_attempts_are_logged` sees
`login failed: identity='maya'` and `login ok: identity='maya'`, and no password.
**Regression tests** (`tests/test_config_hardening.py`, PR #12): `test_security_logger_exists`,
`test_login_attempts_are_logged`.

## F-13 — No rate limiting (DoS / brute force)

- **Affected:** `login`, `submit`. **STRIDE:** Denial of Service.
- **Severity:** Medium — **Attacker:** anyone (login) or any player (submit). **Impact:** unlimited
  password guessing, flag brute-forcing, and the repeated submissions behind F-10. **Assets:** A1, A3, A4.

**Reproduction:** send 50 `POST /login` requests with wrong passwords in a loop: every one is
processed and none is slowed down or refused.

**Expected vs actual:** Expected — repeated attempts from one client are throttled. Actual — no limit.

**Remediation:** per-IP sliding window: 10 logins and 20 flag submissions per minute, then HTTP 429
(PR #12); uploads are capped at 5 MB.

**Evidence:** before — `test_rate_limit_returns_429_after_ten_logins` fails on the original code
(no 429 ever); after — the 11th login in a minute gets 429.
**Regression tests** (`tests/test_config_hardening.py`, PR #12): `test_rate_limit_returns_429_after_ten_logins`,
`test_rate_limiter_registered`.

## F-14 — `debug=True` exposes the Werkzeug debugger

- **Affected:** `app.run(..., debug=True)`, ~line 320. **STRIDE:** Information Disclosure / Elevation of Privilege.
- **Severity:** High — **Attacker:** anyone who can reach the server. **Impact:** the interactive
  debugger runs Python in the server process once its PIN is known or bypassed, and every error page
  shows a stack trace with code and paths. **Assets:** A7, A8.

**Reproduction:** start the original app with `python app.py`; the console prints
`Debug mode: on` and `Debugger is active!`. Any request that raises an error (for example the
malformed `UNION` in F-01, which returns 500) shows the Werkzeug traceback page.

**Expected vs actual:** Expected — debug off in anything that can be reached; errors return a plain
500. Actual — debugger and tracebacks on by default.

**Remediation:** `debug` is off unless `FLASK_DEBUG=1` is set for local development (PR #12).

**Evidence:** before — observed `Debugger is active!` when running the original app; after —
`app.py` no longer contains `debug=True` and reads `FLASK_DEBUG`.
**Regression test** (`tests/test_config_hardening.py`, PR #12): `test_debug_not_forced_on`.

---

## F-15 ★ — Stored template injection through author-controlled content

- **Affected:** `page()` callers that build the body from database text:
  `dashboard()` (announcements, competitions), `competition()` (challenge
  titles/descriptions), `manage()`, `leaderboard()`, `team_detail()`.
- **STRIDE:** Elevation of Privilege (server-side code execution), Tampering (stored XSS)
- **Severity:** High — **Attacker:** an author (or anyone who becomes one). **Preconditions:** author role. **Impact:** the author's text is rendered by Jinja as template *source*, so an announcement containing `{{7*7}}` shows `49` to every visitor; the same path reaches server-side code execution (as F-03). Raw HTML in a challenge description also runs as script on `/competition/<id>`. **Assets:** A7, A8, A2.

**Root cause:** the same as F-03. `page()` renders its `body` argument as a
template, and these routes build `body` by concatenating database values.
Escaping the HTML (`markupsafe.escape`) does not help: `{{ }}` contains no HTML
characters, so it survives escaping and is still evaluated.

**Reproduction (local, test client):** as `sara` (author), post an announcement
with body `{{7*7}}`; `/dashboard` renders `49`. Create a challenge whose
description is `<b id=zz>x</b>`; `/competition/1` renders the tag unescaped.

**Expected vs actual:** Expected — author text is shown exactly as typed. Actual — it is evaluated
as a template (`{{7*7}}` becomes `49`) and, on the competition page, inserted as raw HTML.

**Remediation:** keep every template body a constant and pass database values as
context variables, so Jinja auto-escapes them and never evaluates them (the
pattern F-03's fix already uses for `search`).

**Evidence:** before — both tests below fail on the original code and on the first version of PR #14
(`49` on the dashboard, raw tag on `/competition/1`); after — the text is shown as typed and escaped.
**Regression tests** (`tests/test_stored_xss.py`, PR #14): `test_announcement_template_syntax_not_evaluated`,
`test_competition_page_escapes_challenge_text`, `test_pages_still_render`.

---

### Notes on scanner correlation
On the vulnerable baseline (`security_reports/sample-security-review.md`):
Bandit flags the string-built SQL in `login` and `search` (F-01/F-02, rule B608)
and `debug=True` (F-14, rule B201). Semgrep (`p/python`) reports the same three
and adds HTML built by string concatenation in `search`, the competition page
and the team page (the same pattern as F-08). The agent merges the overlapping
Bandit/Semgrep results and raises their confidence. pip-audit reports
known advisories for the pinned `flask`, `werkzeug` and `pytest` versions
(dependency upgrades, kept separate from the 14 code findings).

The scanners did **not** catch SSTI (F-03), mass assignment (F-04), IDOR (F-05),
path traversal (F-06), the API leak (F-09), the race (F-10) or the hardcoded
secret (F-11): those came from manual review. Scanner output is **supporting
evidence**; every finding above was confirmed by manual review and, where
marked ✅, by reproduction on the running app.
