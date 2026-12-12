# CyberRange — Threat Model

**System:** CyberRange CTF competition platform (Flask + SQLite, single-file `app.py`)
**Scope:** Pre-production security review by the product security team.
**Method:** Data Flow Diagram (Level 1) + STRIDE per element, validated against the running app.

---

## 1. Assets

| ID | Asset | Why it matters |
|----|-------|----------------|
| A1 | User credentials (password hashes) | Account takeover; reused passwords |
| A2 | Session identity & role (`user_id`, `role`) | Access control decisions depend on it |
| A3 | Challenge flags / `flag_hash` | Leaking them lets teams score without solving |
| A4 | Scores, solves, leaderboard | Integrity of the competition result |
| A5 | Unpublished challenges | Early disclosure gives unfair advantage |
| A6 | Team submissions & activity | Private to the team; reveals strategy/flags |
| A7 | Uploaded challenge files & server filesystem | Source code, DB, secrets on disk |
| A8 | `SECRET_KEY` | Signs sessions; leak = session forgery |

## 2. Entry points (attack surface)

| ID | Entry point | Auth required | Notes |
|----|-------------|---------------|-------|
| E1 | `/register`, `/login` | No | Unauthenticated |
| E2 | `/search?q=` | Player | Reflects input |
| E3 | `/profile` (POST) | Player | Accepts `role` field |
| E4 | `/submit/<id>` (POST) | Player | Scoring |
| E5 | `/challenge-file/<path>` | Player | Serves files from disk |
| E6 | `/manage/new` upload | admin/author | Saves files |
| E7 | `/api/me`, `/api/challenge/<id>`, `/api/team/<id>/activity` | Player | JSON APIs |
| E8 | `/team/join`, `/team/<id>` | Player | Team membership |

## 3. Trust boundaries

- **TB1 — Internet ↔ Flask app:** anonymous and authenticated HTTP requests. All form/query/path input is untrusted here.
- **TB2 — Role boundary (player ↔ author ↔ admin):** enforced only by `role_required` and session `role`; crossing it is privilege escalation.
- **TB3 — Team boundary:** a user should only read their own team's private data.
- **TB4 — App ↔ SQLite / filesystem:** queries and file paths cross into the data store; injection and traversal live here.

## 4. Level 1 Data Flow Diagram

> Rendered as Mermaid (GitHub shows it inline). The Microsoft Threat Modeling
> Tool model in `docs/ms-tmt/` reproduces the same elements and boundaries.

```mermaid
flowchart LR
    subgraph Internet [" "]
        A([Anonymous user]):::ext
        P([Player]):::ext
        AU([Author]):::ext
        AD([Admin]):::ext
    end

    subgraph AppZone ["Flask application  (trust boundary TB1 at the edge)"]
        AUTH[[Auth / session<br/>login, register, profile]]:::proc
        PLAY[[Gameplay<br/>challenges, submit, search]]:::proc
        TEAM[[Team mgmt<br/>join, team view, activity API]]:::proc
        MANAGE[[Content mgmt<br/>manage, new challenge, upload]]:::proc
        FILE[[File service<br/>challenge-file]]:::proc
    end

    subgraph DataZone ["Server data stores  (TB4)"]
        DB[(SQLite DB<br/>users, teams, challenges,<br/>submissions, solves)]:::store
        FS[(Upload folder /<br/>filesystem)]:::store
    end

    A -- "register / login creds (A1,A2)" --> AUTH
    P -- "search q, profile role (A2)" --> AUTH
    P -- "flag submit (A3,A4)" --> PLAY
    P -- "team id, invite (A6)" --> TEAM
    P -- "file name (A7)" --> FILE
    AU -- "new challenge + file (A3,A5,A7)" --> MANAGE
    AD -- "manage content" --> MANAGE

    AUTH <-- "SQL (A1,A2)" --> DB
    PLAY <-- "SQL (A3,A4,A5)" --> DB
    TEAM <-- "SQL (A6)" --> DB
    MANAGE <-- "SQL + write file" --> DB
    MANAGE -- "save upload" --> FS
    FILE <-- "read file path (A7)" --> FS

    classDef ext fill:#2d3b52,stroke:#65d6c5,color:#e8eef7;
    classDef proc fill:#1b293a,stroke:#55cdbb,color:#e8eef7;
    classDef store fill:#3a2d1b,stroke:#d6a765,color:#e8eef7;
```

**Trust boundaries on the diagram:**
- TB1 crosses every arrow entering *Flask application* from *Internet*.
- TB2 (role) sits inside the app between `MANAGE` and the player-reachable processes.
- TB3 (team) sits on the `TEAM` activity-API flow.
- TB4 crosses every arrow between *Flask application* and *Server data stores*.

## 5. STRIDE per element (summary)

| Element | S | T | R | I | D | E |
|---------|---|---|---|---|---|---|
| Login/Auth flow | F-01 SQLi auth, F-11 weak secret | — | F-12 no logging | F-02 hash leak | F-13 no rate limit | F-01 |
| Search process | — | F-08 XSS | — | F-02 SQLi, F-03 SSTI | — | F-03 |
| Profile process | — | — | — | — | — | **F-04 mass assignment** |
| Team activity API | — | — | — | **F-05 IDOR** | — | — |
| File service | — | — | — | **F-06 path traversal** | — | — |
| Upload (new challenge) | — | F-07 unrestricted upload | — | — | — | — |
| Challenge API | — | — | — | F-09 flag_hash + unpublished leak | — | — |
| Submit/scoring | — | F-10 race → double score | — | — | — | — |
| App config | F-11 hardcoded SECRET_KEY | — | — | F-14 debug=True (debugger/RCE) | — | — |
| Page rendering (author content) | — | F-15 stored XSS | — | — | — | F-15 template injection |

Full details, reproduction and remediation are in [`findings.md`](findings.md).

## 6. Microsoft Threat Modeling Tool — how this maps

Build the same four-zone model in MS TMT (`docs/ms-tmt/`):
- External interactors: Anonymous, Player, Author, Admin.
- Processes: the five app processes above.
- Data stores: SQLite DB, Upload folder.
- Trust boundary lines: TB1 (Internet border), TB4 (data-store border), plus
  dotted boundaries for TB2 (role) and TB3 (team).

MS TMT auto-generates STRIDE threats per interaction. Review notes (which
generated threats we **accept**, **reject with justification**, and which real
threats the tool **missed**) go in [`ms-tmt/tmt-review.md`](ms-tmt/tmt-review.md).
