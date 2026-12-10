"""Build docs/ms-tmt/CyberRange.tm7 (Microsoft Threat Modeling Tool 7) from code.

The tool saves models as DataContract XML. This script takes one element of
each stencil type from a small model saved by the tool itself (stencil-samples.tm7,
SDL TM Knowledge Base (Core) template), clones them, and lays out the Level 1
DFD from docs/threat-model.md section 4. Open the result in the tool and switch
to Analysis View to generate the STRIDE threats.

    python docs/ms-tmt/build_model.py docs/ms-tmt/stencil-samples.tm7 docs/ms-tmt/CyberRange.tm7
"""
import re
import sys
import uuid
from xml.sax.saxutils import escape

SRC, OUT = sys.argv[1], sys.argv[2]
s = open(SRC, encoding="utf-8").read()
kb_at = s.index("<KnowledgeBase")
head, kb = s[:kb_at], s[kb_at:]

# ---- templates: one <a:KeyValueOfguidanyType> block per stencil TypeId -------
blocks = re.findall(r"<a:KeyValueOfguidanyType>.*?</a:KeyValueOfguidanyType>", head, re.S)
tmpl = {}
for b in blocks:
    tmpl[re.search(r"<TypeId[^>]*>([^<]*)</TypeId>", b).group(1)] = b
need = ["SE.P.TMCore.WebApp", "SE.EI.TMCore.User", "SE.DS.TMCore.SQL", "SE.DS.TMCore.FS",
        "GE.TB.B", "SE.DF.TMCore.HTTP", "GE.DF", "SE.TB.L.TMCore.Internet"]
missing = [t for t in need if t not in tmpl]
assert not missing, missing

zid = [1]  # i1 is the drawing surface


def clone(type_id, name, **geo):
    b = tmpl[type_id]
    old = re.search(r"<a:Key>([^<]*)</a:Key>", b).group(1)
    new = str(uuid.uuid4())
    b = b.replace(old, new)
    zid[0] += 1
    b = re.sub(r'z:Id="i\d+"', f'z:Id="i{zid[0]}"', b, count=1)
    # the "Name" property value
    b, n = re.subn(r'(<b:DisplayName>Name</b:DisplayName><b:Name/><b:Value i:type="c:string"[^>]*>)[^<]*(</b:Value>)',
                   lambda m: m.group(1) + escape(name) + m.group(2), b, count=1)
    assert n == 1, (type_id, "name")
    for k, v in geo.items():
        b, n = re.subn(rf"(<{k} [^>]*>)[^<]*(</{k}>)", lambda m: m.group(1) + str(v) + m.group(2), b, count=1)
        assert n == 1, (type_id, k)
    return new, b


# ---- shapes ------------------------------------------------------------------
shapes, pos = [], {}


def shape(key, type_id, name, left, top, w=100, h=100):
    g, b = clone(type_id, name, Left=left, Top=top, Width=w, Height=h)
    shapes.append(b)
    pos[key] = (g, left, top, w, h)


# trust border boundaries first, so they sit behind the elements
shape("tb1", "GE.TB.B", "TB1 Internet / Flask application boundary", 330, 10, 260, 990)
shape("tb4", "GE.TB.B", "TB4 Server data stores (SQLite, filesystem)", 790, 250, 200, 620)

shape("anon", "SE.EI.TMCore.User", "Anonymous user", 40, 40)
shape("player", "SE.EI.TMCore.User", "Player", 40, 330)
shape("author", "SE.EI.TMCore.User", "Author", 40, 640)
shape("admin", "SE.EI.TMCore.User", "Admin", 40, 860)

shape("auth", "SE.P.TMCore.WebApp", "Auth / Session (login, register, profile)", 410, 40)
shape("play", "SE.P.TMCore.WebApp", "Gameplay (challenges, submit, search)", 410, 230)
shape("team", "SE.P.TMCore.WebApp", "Team management (join, team, activity API)", 410, 420)
shape("files", "SE.P.TMCore.WebApp", "File service (challenge-file)", 410, 610)
shape("content", "SE.P.TMCore.WebApp", "Content management (manage, new challenge, upload)", 410, 830)

shape("db", "SE.DS.TMCore.SQL", "SQLite DB (users, teams, challenges, submissions, solves)", 840, 300)
shape("fs", "SE.DS.TMCore.FS", "Upload folder (instance/uploads)", 840, 700)


def port(a, b):
    """Point on the side of shape a that faces shape b."""
    _, l, t, w, h = pos[a]
    _, l2, t2, w2, h2 = pos[b]
    cx, cy, cx2, cy2 = l + w / 2, t + h / 2, l2 + w2 / 2, t2 + h2 / 2
    if abs(cx2 - cx) >= abs(cy2 - cy):
        return ("East", l + w, cy) if cx2 > cx else ("West", l, cy)
    return ("South", cx, t + h) if cy2 > cy else ("North", cx, t)


# ---- data flows ----------------------------------------------------------------
lines = []


def flow(src, dst, name, http=True, bend=0):
    ps, sx, sy = port(src, dst)
    pt, tx, ty = port(dst, src)
    hx, hy = (sx + tx) / 2, (sy + ty) / 2 + bend
    g, b = clone("SE.DF.TMCore.HTTP" if http else "GE.DF", name,
                 HandleX=int(hx), HandleY=int(hy), PortSource=ps, PortTarget=pt,
                 SourceGuid=pos[src][0], SourceX=int(sx), SourceY=int(sy),
                 TargetGuid=pos[dst][0], TargetX=int(tx), TargetY=int(ty))
    lines.append(b)


flow("anon", "auth", "Register / login credentials (A1)", bend=-18)
flow("auth", "anon", "Session cookie", bend=18)
flow("player", "auth", "Login, profile update incl. role field (A2)")
flow("player", "play", "Search q, flag submission (A3, A4)", bend=-18)
flow("play", "player", "Challenge pages, search results", bend=18)
flow("player", "team", "Team join, activity API request (A6)")
flow("player", "files", "Challenge file name (A7)", bend=-18)
flow("files", "player", "Challenge file contents", bend=18)
flow("author", "content", "New challenge + file, announcement (A3, A5, A7)")
flow("admin", "content", "Manage content")

flow("auth", "db", "SQL: users (A1, A2)", http=False, bend=-14)
flow("db", "auth", "User row incl. password hash", http=False, bend=14)
flow("play", "db", "SQL: challenges, submissions, solves (A3, A4, A5)", http=False, bend=-14)
flow("db", "play", "Challenge and score rows", http=False, bend=14)
flow("team", "db", "SQL: members, submissions (A6)", http=False, bend=-14)
flow("db", "team", "Team activity rows", http=False, bend=14)
flow("content", "db", "SQL: insert challenge / announcement", http=False)
flow("content", "fs", "Save uploaded file (A7)", http=False)
flow("fs", "files", "Read file by path (A7)", http=False)


def line_boundary(name, x1, y1, x2, y2):
    g, b = clone("SE.TB.L.TMCore.Internet", name,
                 HandleX=int((x1 + x2) / 2), HandleY=int((y1 + y2) / 2),
                 SourceX=x1, SourceY=y1, TargetX=x2, TargetY=y2)
    # a generic line boundary, not the "Internet Boundary" stencil
    b = b.replace(">SE.TB.L.TMCore.Internet<", ">GE.TB.L<")
    b = b.replace("<b:DisplayName>Internet Boundary</b:DisplayName>",
                  "<b:DisplayName>Generic Trust Line Boundary</b:DisplayName>")
    lines.append(b)


line_boundary("TB2 Role boundary (player / author / admin)", 345, 790, 575, 790)
line_boundary("TB3 Team boundary (own team only)", 300, 400, 300, 530)

# ---- assemble -------------------------------------------------------------------
borders = "".join(shapes)
lns = "".join(lines)
head = re.sub(r"(<Borders [^>]*>).*?(</Borders>)", lambda m: m.group(1) + borders + m.group(2), head, flags=re.S)
head = re.sub(r"(<Lines [^>]*>).*?(</Lines>)", lambda m: m.group(1) + lns + m.group(2), head, flags=re.S)
head = head.replace("<Header>Diagram 1</Header>", "<Header>CyberRange Level 1 DFD</Header>")
head = head.replace(">Diagram 1</b:Value>", ">CyberRange Level 1 DFD</b:Value>")
meta = ("<MetaInformation><Assumptions>Single-host teaching deployment (Flask dev server on localhost, "
        "SQLite file on the same machine).</Assumptions><Contributors>Product security team (5 students)</Contributors>"
        "<ExternalDependencies>Flask, Werkzeug, Jinja2, SQLite</ExternalDependencies>"
        "<HighLevelSystemDescription>CyberRange CTF platform: players register, join teams, solve challenges, "
        "submit flags and see leaderboards; authors publish challenges and files; admins manage the competition. "
        "Mirrors the Level 1 DFD in docs/threat-model.md.</HighLevelSystemDescription>"
        "<Owner>Product security team</Owner><Reviewer/><ThreatModelName>CyberRange CTF Platform</ThreatModelName>"
        "</MetaInformation>")
head = re.sub(r"<MetaInformation>.*?</MetaInformation>", meta, head, flags=re.S)
kb = re.sub(r'z:Id="i\d+"', f'z:Id="i{zid[0] + 1}"', kb, count=1)

out = head + kb
assert len(re.findall(r'z:Id="(i\d+)"', out)) == len(set(re.findall(r'z:Id="(i\d+)"', out)))
open(OUT, "w", encoding="utf-8", newline="").write(out)
print(f"{OUT}: {len(shapes)} shapes, {len(lines)} lines, {len(out)//1024} KB")
