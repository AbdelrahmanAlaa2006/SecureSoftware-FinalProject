# MS Threat Modeling Tool — threat review

**Model:** [`CyberRange.tm7`](CyberRange.tm7) (Microsoft Threat Modeling Tool 7.3,
template *SDL TM Knowledge Base (Core)*). It reproduces the Level 1 DFD of
[`../threat-model.md`](../threat-model.md): 4 external interactors, 5 processes,
2 data stores, 19 data flows, and trust boundaries TB1–TB4.
**Full report from the tool:** [`CyberRange-threat-report.htm`](CyberRange-threat-report.htm)
(diagram, every threat, its state and justification).
**Threat list:** [`threats-reviewed.csv`](threats-reviewed.csv).

## Summary

The tool generated **174 threats** in Analysis View. Each one was reviewed and
given a state and a justification inside the model:

| State in the tool | Count | Meaning |
|---|---|---|
| Mitigation Implemented | 79 | Real threat, fixed by one of our PRs (finding and PR named in the justification) |
| Not Applicable | 84 | Rejected: does not apply to this application or deployment (reason given) |
| Needs Investigation | 11 | Real but accepted for the local teaching deployment (plain HTTP); future work |

## Accepted generated threats (mapped to findings)

| Tool rule | Generated threat | Count | Our finding / fix |
|---|---|---|---|
| T1 | Potential lack of input validation (per process) | 7 | F-01, F-04 (Auth); F-02, F-03, F-10 (Gameplay); F-05 (Team); F-06 (File service); F-07, F-08, F-15 (Content) |
| T7 | Potential SQL injection on the SQLite store | 4 | F-01 (PR #2), F-02 (PR #4) |
| T13.1 / T13.2 | Cross-site scripting, persistent XSS | 15 | F-08 (PRs #4, #14), F-15 (PR #14) |
| T18 | SQLite / upload folder could be corrupted | 5 | F-01/F-02 parameterised writes, F-10 unique solves (PR #10), F-07 upload checks (PR #8) |
| S3 | Spoofing of the user external entities | 7 | F-11 secret key (PR #12), F-01 (PR #2), F-13 rate limiting (PR #12) |
| R6 | Potential data repudiation by a process | 11 | F-12 audit log (PR #12) |
| I23 | Weak access control for a resource | 4 | F-05, F-09 (PR #6), F-06 (PR #8) |
| E6 | Elevation using remote code execution | 11 | F-03 (PR #4), F-15 (PR #14), F-14 debugger (PR #12) |
| E7 | Elevation by changing the execution flow | 11 | F-03, F-15, F-04 role field (PR #6) |
| D2 | Excessive resource consumption | 4 (+1 open) | F-13 rate limiting and upload cap (PR #12); routes without a limit stay *Needs Investigation* |
| I6, S8 | Sniffing / spoofing on browser ↔ app HTTP flows | 10 | *Needs Investigation*: plain HTTP on localhost; HTTPS and Secure cookies are future work |

## Rejected generated threats (with justification)

| Tool rule | Generated threat | Count | Why rejected |
|---|---|---|---|
| S1, S2 | Spoofing of a process | 16 | All five processes run inside one Flask process on one host; there is no separate process or endpoint to stand in for. |
| S7, S7.1 | Spoofing of the source / destination data store | 9 | SQLite and the upload folder are local files opened by the app, not network endpoints. |
| E5 | Elevation using impersonation | 7 | The application is a single process; no inter-process boundary to impersonate across. |
| D3 | Potential process crash or stop | 11 | Flask handles each request on its own; an exception returns HTTP 500 and the server keeps running. Stack traces no longer shown (F-14). |
| D4 | Data flow potentially interrupted | 19 | Network interruption is an operations concern outside this application review (single host). |
| D5 | Data store inaccessible | 9 | Availability of the SQLite file and upload folder is an operations concern, not an application vulnerability in scope. |
| I6 (store flows) | Data flow sniffing on app ↔ store flows | 5 | In-process SQLite and filesystem calls; the data never crosses a network. |
| R7 | External entity denies receiving data | 3 | No non-repudiation requirement on pages sent to users. |
| R8 | Data store denies writing data | 5 | SQLite is inside the trusted server boundary; the application logs security-relevant writes (F-12). |

## Threats the tool missed (found by manual review)

The SDL templates are generic. They raise *categories* on every element ("lack of
input validation", "elevation using remote code execution", "weak access
control"), but none of them names these application-specific flaws, which came
from manual code review:

- **F-03 Server-Side Template Injection → RCE** (`render_template_string` on user
  input) and **F-15 stored template injection** through author content. The
  tool reports generic XSS and RCE, not the template-engine path.
- **F-04 Mass assignment** of the `role` field: a business-logic authorization flaw.
- **F-05 IDOR** on `/api/team/<id>/activity`: object-level authorization is not
  modelled by element-level STRIDE.
- **F-10 Race condition** in scoring (missing uniqueness): a concurrency flaw
  outside STRIDE's element templates.
- **F-14 `debug=True`** exposing the Werkzeug debugger: a deployment setting the
  DFD does not capture.

**Conclusion:** the tool is good for breadth (it made us cover repudiation and
denial of service on every element) but weak on application logic and
framework-specific code execution; manual review remains essential.
