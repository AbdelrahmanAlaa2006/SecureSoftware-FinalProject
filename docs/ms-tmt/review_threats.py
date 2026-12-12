"""Record the team's review of the threats the Threat Modeling Tool generated.

Every generated threat gets a state and a justification, saved back into the
.tm7 so the tool shows them (Threat List, Threat Properties, Full Report):

- Mitigated        : a real threat, fixed by one of our PRs (finding + PR named)
- NeedsInvestigation: a real threat we accept for the local teaching deployment
- NotApplicable    : rejected, with the reason it does not apply here

    python docs/ms-tmt/review_threats.py docs/ms-tmt/CyberRange.tm7
"""
import re
import sys
from collections import Counter
from datetime import datetime
from xml.sax.saxutils import escape

PATH = sys.argv[1]
s = open(PATH, encoding="utf-8").read()

# element guid -> name
names = {}
for b in re.findall(r"<a:KeyValueOfguidanyType>.*?</a:KeyValueOfguidanyType>", s[: s.index("<KnowledgeBase")], re.S):
    g = re.search(r"<a:Key>([^<]*)</a:Key>", b).group(1)
    n = re.search(r"<b:DisplayName>Name</b:DisplayName><b:Name/><b:Value[^>]*>([^<]*)</b:Value>", b)
    names[g] = n.group(1) if n else ""


def short(n):
    return n.split(" (")[0]


# findings fixed per process (by PR)
PROC_FIXES = {
    "Auth / Session": "F-01 SQL injection in login (PR #2), F-04 role mass assignment (PR #6)",
    "Gameplay": "F-02 SQL injection and F-03 SSTI in search (PR #4), F-10 duplicate scoring (PR #10)",
    "Team management": "F-05 IDOR on the team activity API (PR #6)",
    "File service": "F-06 path traversal (PR #8)",
    "Content management": "F-07 unrestricted upload (PR #8), F-08/F-15 stored XSS and template injection (PR #14)",
}

M, N, X = "Mitigated", "NeedsInvestigation", "NotApplicable"


def decide(tid, src, dst):
    procs = [p for p in (src, dst) if p in PROC_FIXES]
    proc = procs[0] if procs else None
    ext = {src, dst} & {"Anonymous user", "Player", "Author", "Admin"}
    store = {src, dst} & {"SQLite DB", "Upload folder"}
    fix = PROC_FIXES.get(proc, "")

    if tid in ("S1", "S2"):
        return X, ("All five processes run inside one Flask process on one host; there is no separate "
                   "process or endpoint an attacker can stand in for in this deployment.")
    if tid == "S3":
        return M, ("Users are identified by a session cookie signed with SECRET_KEY: the hardcoded key is gone "
                   "(F-11, PR #12), login is no longer injectable (F-01, PR #2) and brute force is rate-limited "
                   "(F-13, PR #12).")
    if tid == "S8":
        return N, ("Responses travel over plain HTTP on localhost in the teaching deployment. A real deployment "
                   "needs HTTPS and Secure cookies (future work).")
    if tid in ("S7", "S7.1"):
        return X, ("SQLite and the upload folder are local files opened by the app, not network endpoints, so "
                   "they cannot be impersonated on a single host.")
    if tid == "T1":
        return (M, f"Input to {proc} was not validated; fixed: {fix}.") if fix else None
    if tid == "T7":
        return M, ("Every query is parameterised: login (F-01, PR #2) and search (F-02, PR #4) were the "
                   "string-built ones; the other routes already used bound parameters.")
    if tid in ("T13.1", "T13.2"):
        return M, ("Reflected XSS in search fixed by passing q as template context (F-08, PR #4); stored XSS and "
                   "template injection in announcements and challenge text fixed with constant templates "
                   "(F-08/F-15, PR #14).")
    if tid == "T18":
        if "Upload folder" in store:
            return M, "Uploads use secure_filename and an extension allow-list, capped at 5 MB (F-07, PRs #8 and #12)."
        return M, ("Writes only through parameterised queries (F-01/F-02); duplicate solves are blocked by "
                   "UNIQUE(team_id, challenge_id), also on older databases (F-10, PR #10).")
    if tid == "R6":
        return M, ("Security audit log added: sign-ins with outcome, flag submissions, team joins, profile and "
                   "content changes, 403s and rate-limit hits (F-12, PR #12).")
    if tid == "R7":
        return X, "No non-repudiation requirement on pages sent to users; receipt of a page is not a security event here."
    if tid == "R8":
        return X, ("SQLite is a local file inside the trusted server boundary; the application, not the store, "
                   "logs security-relevant writes (F-12, PR #12).")
    if tid == "D2":
        if proc in ("Auth / Session", "Gameplay", "Content management"):
            return M, "Login and flag submission are rate-limited per IP and uploads are capped at 5 MB (F-13, PR #12)."
        return N, "No per-route limit here; acceptable for the local teaching deployment, a reverse proxy limit is future work."
    if tid == "D3":
        return X, ("Flask handles each request on its own; an exception returns HTTP 500 and the server keeps "
                   "running. Stack traces are no longer shown (F-14, PR #12).")
    if tid == "D4":
        return X, "Network interruption is an operations concern outside this application review (single-host localhost deployment)."
    if tid == "D5":
        return X, "Availability of the SQLite file and upload folder is an operations concern, not an application vulnerability in scope."
    if tid == "I6":
        if store:
            return X, "In-process SQLite and filesystem calls; this data never crosses a network."
        return N, "Plain HTTP on the local teaching deployment. A real deployment needs HTTPS and Secure cookies (future work)."
    if tid == "I23":
        return M, ("Access to stored data is now checked: team activity requires membership (F-05), the challenge "
                   "API hides flag_hash and unpublished rows (F-09, PR #6), file reads stay inside the upload "
                   "folder (F-06, PR #8).")
    if tid == "E5":
        return X, "The application is a single process; there is no inter-process boundary to impersonate across."
    if tid == "E6":
        return M, ("Remote code execution paths closed: SSTI in search (F-03, PR #4), template injection through "
                   "author content (F-15, PR #14), Werkzeug debugger off by default (F-14, PR #12).")
    if tid == "E7":
        return M, ("Execution flow could be changed through template injection (F-03 PR #4, F-15 PR #14) and the "
                   "role field (F-04, PR #6); both fixed.")
    return None


now = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
counts, unknown = Counter(), Counter()


def review(m):
    r = m.group(0)
    tid = re.search(r"<b:TypeId>([^<]*)</b:TypeId>", r).group(1)
    src = short(names.get(re.search(r"<b:SourceGuid>([^<]*)</b:SourceGuid>", r).group(1), ""))
    dst = short(names.get(re.search(r"<b:TargetGuid>([^<]*)</b:TargetGuid>", r).group(1), ""))
    d = decide(tid, src, dst)
    if not d or not d[1]:
        unknown[tid] += 1
        return r
    state, why = d
    counts[state] += 1
    r = re.sub(r"<b:ChangedBy[^>]*/>|<b:ChangedBy>[^<]*</b:ChangedBy>", "<b:ChangedBy>Product security team</b:ChangedBy>", r, count=1)
    r = re.sub(r"<b:ModifiedAt>[^<]*</b:ModifiedAt>", f"<b:ModifiedAt>{now}</b:ModifiedAt>", r, count=1)
    r = re.sub(r"<b:State>[^<]*</b:State>", f"<b:State>{state}</b:State>", r, count=1)
    r = re.sub(r"<b:StateInformation[^>]*/>|<b:StateInformation>[^<]*</b:StateInformation>",
               f"<b:StateInformation>{escape(why)}</b:StateInformation>", r, count=1)
    # the tool shows the "Justification" column from the StateInformation property
    r = re.sub(r"<a:KeyValueOfstringstring><a:Key>StateInformation</a:Key><a:Value>[^<]*</a:Value></a:KeyValueOfstringstring>", "", r)
    r = r.replace("</b:Properties>", "<a:KeyValueOfstringstring><a:Key>StateInformation</a:Key>"
                  f"<a:Value>{escape(why)}</a:Value></a:KeyValueOfstringstring></b:Properties>", 1)
    return r


s = re.sub(r"<a:KeyValueOfstringThreatpc_P0_PhOB>.*?</a:KeyValueOfstringThreatpc_P0_PhOB>", review, s, flags=re.S)
open(PATH, "w", encoding="utf-8", newline="").write(s)
print(dict(counts), "unreviewed:", dict(unknown))
