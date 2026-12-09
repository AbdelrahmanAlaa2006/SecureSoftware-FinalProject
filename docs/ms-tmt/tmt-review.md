# MS Threat Modeling Tool — threat review

The tool auto-generates STRIDE threats per interaction. Below we **accept** the
relevant ones (linking to our findings), **reject** the irrelevant ones with
justification, and list real threats the tool **missed**.

## Accepted generated threats (mapped to findings)

| Generated threat (TMT) | Interaction | Our finding |
|---|---|---|
| *Spoofing of the Player external destination* (weak/forgeable auth) | Player → Auth | F-01, F-11 |
| *SQL injection* / *Persistence tampering* on the DB | Auth/Gameplay ↔ SQLite | F-01, F-02 |
| *Elevation via data tampering* (process trusts input) | Profile → DB | F-04 |
| *Information disclosure of data store* | API ↔ SQLite | F-05, F-09 |
| *Potential data repudiation* (no logging) | all processes | F-12 |
| *Cross-site scripting* | Gameplay → Player (browser) | F-03, F-08 |
| *Weak access control on data store* | File service ↔ Upload folder | F-06, F-07 |
| *Potential process crash or stop (DoS)* | Auth/Gameplay | F-13 |

## Rejected generated threats (with justification)

| Generated threat | Why rejected |
|---|---|
| *Spoofing of the SQLite data store* | SQLite is a local file opened by the app, not a network endpoint that can be impersonated in this single-host deployment. |
| *Elevation using impersonation between two processes* | The app is one process; there is no inter-process boundary to impersonate in this architecture. |
| *Replay attacks on the data flow* | Flows are local HTTP to a localhost dev server; replay is not a meaningful threat for the teaching deployment (would matter behind a real network — noted as future work). |
| *Weak credential storage* (generic) | Passwords use Werkzeug `generate_password_hash` (scrypt) with per-user salts; storage is adequate, so this generated threat does not apply. |
| *Data store inaccessible (DoS)* | SQLite file availability is an ops concern, not an application vulnerability in scope for this review. |

## Threats the tool missed (found by manual review)

The TMT templates are generic and did **not** surface these app-specific logic
and framework issues — they came from manual code review:

- **F-03 Server-Side Template Injection → RCE** (`render_template_string` on
  user input). TMT flags generic XSS but not the template-engine code-execution path.
- **F-04 Mass assignment** of the `role` field — a business-logic authorization
  flaw the generic model does not express.
- **F-05 IDOR** on `/api/team/<id>/activity` — object-level authorization, not
  modelled by element-level STRIDE.
- **F-10 Race condition** in scoring (missing uniqueness) — a concurrency logic
  flaw outside STRIDE's element templates.
- **F-14 `debug=True`** exposing the Werkzeug debugger — a deployment/config
  issue the DFD does not capture.

**Conclusion:** the tool is good for breadth (it reminded us of repudiation/DoS
categories) but weak on app-specific logic and framework-specific code execution;
manual review remains essential.
