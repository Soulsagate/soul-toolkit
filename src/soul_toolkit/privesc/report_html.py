"""Render a PrivescResult as one self-contained HTML page: a route map from your user to root.

Shares recon's page rules (see recon/report_html.py): everything inline, no requests, readable
without JavaScript. The map is drawn here, in Python, from fixed row heights, so it needs no
layout script. JavaScript adds the working parts: picking and filtering routes, tabs, marking what you tried, notes,
and a writeup draft made from them. Marks and notes stay in the reader's browser.
"""

from __future__ import annotations

from dataclasses import dataclass

from soul_toolkit import __version__
from soul_toolkit.core.models import Finding, Lead
from soul_toolkit.privesc.analyze import CHECK_NAMES, PrivescResult, runs_on
from soul_toolkit.recon.report_html import CSS as BASE_CSS
from soul_toolkit.recon.report_html import JS as BASE_JS
from soul_toolkit.recon.report_html import SEV_LABEL, SEV_ORDER, _code, _e, _finding_body, _icon, _md


@dataclass(frozen=True)
class Line:
    """What a route gives you. Routes with the same result share a line on the map."""

    key: str
    label: str
    note: str
    proof: str      # how to tell it worked
    reaches: bool   # True if this normally ends in a root shell


LINES = {x.key: x for x in (
    Line("root", "Runs as root", "Ends in a root shell",
         "Run <code>id</code>. It should say <code>uid=0(root)</code> or <code>euid=0(root)</code>.", True),
    Line("write", "Changes root's files", "Then log in as root",
         "Run <code>id</code> after logging in again. It should say <code>uid=0(root)</code>.", True),
    Line("read", "Reads root's files", "Gives hashes or passwords",
         "You can read a file that is normally root-only, such as <code>/etc/shadow</code>.", False),
    Line("user", "Another account", "Then run privesc again",
         "Run <code>id</code>. It should show the other user. If that isn't root, run privesc again from there.",
         False),
    Line("look", "Needs a look", "May lead nowhere",
         "There is no set answer here. Mark it once you know either way.", False),
)}

_KIND_LINE = {
    "writable-passwd": "write", "writable-sudoers": "write", "writable-ldso": "write",
    "shadow-readable": "read", "shadow-group": "read", "disk-group": "read", "adm-group": "read",
    "suid-owner": "user",
    "sudo-user": "user", "ssh-key": "user", "creds-config": "user", "history": "user",
    "sudo-other": "look", "sudo-password": "look", "suid-unknown": "look", "suid-limited": "look",
    "sgid-gtfo": "look",
}

# Routes that rest on a guess (a version number, a file that might hold a password), not on a
# permission the collector saw. Drawn dashed.
_CHECK_FIRST = frozenset({
    "pwnkit", "mysql-root", "suid-known-bad", "sudo-baron-samedit", "kernel-dirtypipe", "kernel-dirtycow",
    "sudo-other", "sudo-password",
    "suid-unknown", "suid-limited", "sgid-gtfo", "creds-config", "history", "ssh-key", "adm-group", "writable-ldso",
})


def line_for(lead: Lead) -> Line:
    if lead.kind in ("sudo-file", "suid-file"):
        return LINES["write" if "change root" in lead.title else "read"]
    return LINES[_KIND_LINE.get(lead.kind, "root")]


# One plain sentence per technique, for a reader who hasn't met it yet.
_IDEAS = {
    "sudo": "sudo lets an account run chosen programs as root. If one of them can start a shell or open any "
            "file, the limit means nothing.",
    "suid": "A SUID program runs as the account that owns it, whoever starts it. When root owns it and it can "
            "be steered, you act as root.",
    "cron": "cron runs jobs on a timer, often as root. If you can change what a job runs, root runs your version.",
    "files": "Linux trusts a few files completely, such as the lists of users and passwords. Wrong permissions "
             "on one of them are enough.",
    "group": "Some groups come with powers close to root, even though they look harmless.",
    "caps": "Capabilities give a program one slice of root's power. The one that changes user is as good as root.",
    "nfs": "A shared folder normally strips root from visitors. This one doesn't, so files you make as root on "
           "your own machine stay root's here.",
    "creds": "People leave passwords and keys in files, then use the same ones elsewhere.",
    "version": "Old software can have a published flaw. The version number is only a hint, because fixes are often "
               "added without changing it.",
    "service": "A server that runs as root does everything as root. If it can be made to run a command or write a "
               "file, so can you.",
    "unit": "systemd starts services from small text files. Whoever edits one decides what runs, and as whom.",
}
_IDEA_FOR = {
    "cron-writable": "cron", "cron-wildcard": "cron", "mysql-root": "service",
    "nfs-norootsquash": "nfs", "caps-setuid": "caps", "writable-unit": "unit",
    "creds-config": "creds", "ssh-key": "creds", "history": "creds", "pwnkit": "version",
    "kernel-dirtypipe": "version", "kernel-dirtycow": "version", "suid-known-bad": "version",
    "sudo-baron-samedit": "version", "sgid-gtfo": "suid", "shadow-readable": "files",
}


def _idea(lead: Lead) -> str:
    if lead.kind in _IDEA_FOR:
        return _IDEAS[_IDEA_FOR[lead.kind]]
    if lead.kind.endswith("-group"):
        return _IDEAS["group"]
    return _IDEAS.get({"sudo": "sudo", "suid": "suid", "writable": "files"}.get(lead.kind.partition("-")[0], ""), "")


# --------------------------------------------------------------------------- the map

ROW, GAP = 48, 24     # px: height of a route, space between lines. The script redraws with the same numbers.
_W = 64               # px: width of each strip of track


def _curve(y1: float, y2: float, cls: str, attrs: str = "") -> str:
    mid = _W / 2
    return f'<path class="{cls}" d="M0 {y1:g}C{mid:g} {y1:g} {mid:g} {y2:g} {_W} {y2:g}"{attrs}/>'


def _track(name: str, height: int, paths: list[str]) -> str:
    return (f'<svg class="track" data-track="{name}" width="{_W}" height="{height}" aria-hidden="true" '
            f'focusable="false">{"".join(paths)}</svg>')


def _map(r: PrivescResult) -> str:
    groups: dict[str, list[tuple[int, Lead]]] = {}
    for i, lead in enumerate(r.leads, 1):   # already best first, so lines come out best first too
        groups.setdefault(line_for(lead).key, []).append((i, lead))

    height = len(r.leads) * ROW + (len(groups) - 1) * GAP
    middle = height / 2
    y = 0
    left, right, last, branches, hubs = [], [], [], [], []
    for key, items in groups.items():
        line = LINES[key]
        hub_y = y + len(items) * ROW / 2
        stops = []
        for n, (i, lead) in enumerate(items):
            row_y = y + n * ROW + ROW / 2
            check = lead.kind in _CHECK_FIRST
            dash = " maybe" if check else ""
            left.append(_curve(middle, row_y, f"ln l-{key}{dash}", f' data-i="{i}"'))
            right.append(_curve(row_y, hub_y, f"ln l-{key}{dash}", f' data-i="{i}"'))
            tag = '<span class="tag">Check first</span>' if check else ""
            stops.append(f'<li data-i="{i}" data-sure="{int(not check)}"><a class="stop" href="#route-{i}">'
                         f'<span class="disc">{i}</span><span class="name">{_e(lead.title)}</span>{tag}'
                         '<span class="mark"></span></a></li>')
        last.append(_curve(hub_y, middle, f"ln l-{key}{'' if line.reaches else ' maybe'}", f' data-g="{key}"'))
        branches.append(f'<div class="branch l-{key}" data-g="{key}"><h3>{_e(line.label)}</h3>'
                        f'<ul>{"".join(stops)}</ul></div>')
        hubs.append(f'<div class="hub l-{key}" data-g="{key}" style="height:{len(items) * ROW}px">'
                    f"<strong>{_e(line.label)}</strong><span>{_e(line.note)}</span></div>")
        y += len(items) * ROW + GAP

    return ('<div class="map">'
            f'<div class="end"><b title="{_e(r.facts.user)}">{_e(r.facts.user)}</b><span>You are here</span></div>'
            f'{_track("left", height, left)}<div class="col">{"".join(branches)}</div>'
            f'{_track("right", height, right)}<div class="col hubs">{"".join(hubs)}</div>'
            f'{_track("last", height, last)}'
            '<div class="end goal" id="goal"><b>root</b><span>Not reached</span></div></div>')


# --------------------------------------------------------------------------- one route

def _command(r: PrivescResult, lead: Lead) -> str:
    place = runs_on(lead)
    if place == "read":
        return (f'<p>Read the method first: <a class="link" href="{_e(lead.command)}" rel="noreferrer noopener" '
                f'target="_blank">{_e(lead.command)}</a></p>')
    if place == "you":
        label = "Run on your own machine"
    else:
        label = f"Run on the target ({r.facts.hostname or 'target'}), as {r.facts.user}"
    return f'<div class="on-{place}">{_code(lead.command, label, copy=True)}</div>'


def _url(f: Finding) -> str:
    url = f.data.get("url")
    return f'<p><a href="{_e(url)}" rel="noreferrer noopener" target="_blank">{_e(url)}</a></p>' if url else ""


def _because(found: list[Finding]) -> str:
    if not found:
        return ""
    if len(found) > 1:
        items = "".join(f'<li><a href="{_e(x.data["url"])}" rel="noreferrer noopener" target="_blank">{_e(x.title)}</a>'
                        "</li>" if x.data.get("url") else f"<li>{_e(x.title)}</li>" for x in found)
        body = f'<ul class="plain">{items}</ul>'
    else:
        body = f"<p>{_md(found[0].detail)}</p>{_finding_body(found[0].data)}"
    return (f'<details class="seen" open data-fold><summary>{_icon("chev", "chev")}What the tool saw</summary>'
            f"<div>{body}</div></details>")


def _route(r: PrivescResult, i: int, lead: Lead) -> str:
    line = line_for(lead)
    state = "Check first" if lead.kind in _CHECK_FIRST else "Ready to try"
    maybe = ('<p class="caution">Check this one before you rely on it. It rests on a version number or a guess, '
             "not on a permission that was seen on the box.</p>" if lead.kind in _CHECK_FIRST else "")
    idea = _idea(lead)
    step = f"<h4>Do this</h4>{_command(r, lead)}" if lead.command else ""
    return (f'<article class="route l-{line.key}" id="route-{i}" data-i="{i}" data-reaches="{int(line.reaches)}" '
            f'data-id="{_e(lead.kind)}|{_e(lead.title)}" aria-labelledby="route-{i}-h">'
            f'<header><span class="disc">{i}</span><div><h3 id="route-{i}-h">{_e(lead.title)}</h3>'
            f'<p class="kind">{_e(line.label)}. {state}.</p></div></header>'
            f'<div class="cols"><div><h4>Why it works</h4><p class="why">{_md(lead.why)}</p>'
            + (f'<p class="muted">{_e(idea)}</p>' if idea else "")
            + f"{maybe}{_because(r.because(lead))}</div>"
            f"<div>{step}<h4>Check it worked</h4><p>{line.proof}</p>"
            '<div class="notes" hidden><label>Your notes<textarea rows="2" '
            'placeholder="What you ran and what happened"></textarea></label></div></div></div>'
            '<div class="verdict" hidden><button class="btn" type="button" data-mark="worked" aria-pressed="false">'
            'It worked</button><button class="btn" type="button" data-mark="failed" aria-pressed="false">'
            "It didn't work</button>"
            '<button class="btn next" type="button">Next route to try</button></div></article>')


# --------------------------------------------------------------------------- findings and checks

def _all_findings(r: PrivescResult) -> str:
    ordered = sorted(r.findings, key=lambda x: (-x.rank, x.module))
    routes: dict[int, list[int]] = {}
    for i, lead in enumerate(r.leads, 1):
        for x in r.because(lead):
            routes.setdefault(id(x), []).append(i)

    out = []
    for f in ordered:
        links = "".join(f'<a class="btn goto" href="#route-{i}" data-goto="{i}">Show route {i}</a>'
                        for i in routes.get(id(f), []))
        detail = f"<p>{_md(f.detail)}</p>" if f.detail else ""
        out.append(f'<details class="finding card sev-{f.severity}" data-sev="{f.severity}" open data-fold>'
                   f'<summary>{_icon("chev", "chev")}<span class="pill">{SEV_LABEL[f.severity]}</span>'
                   f'<span class="ftitle">{_e(f.title)}</span></summary><div class="fbody">{detail}{_url(f)}'
                   f'{_finding_body(f.data)}{f"<p>{links}</p>" if links else ""}</div></details>')

    counts = {s: sum(1 for f in ordered if f.severity == s) for s in SEV_ORDER}
    buttons = (f'<button class="btn" type="button" data-filter="all" aria-pressed="true">All '
               f'<span class="n">{len(ordered)}</span></button>')
    buttons += "".join(f'<button class="btn" type="button" data-filter="{s}" aria-pressed="false">{SEV_LABEL[s]} '
                       f'<span class="n">{counts[s]}</span></button>' for s in SEV_ORDER if counts[s])
    return (f'<div class="toolbar"><div class="group" role="group" aria-label="Filter by severity">{buttons}</div>'
            '<div class="group"><button class="btn" type="button" data-expand="1">Open all</button>'
            '<button class="btn" type="button" data-expand="0">Close all</button></div></div>'
            f'<div class="findings">{"".join(out)}'
            '<div class="card nomatch" id="nomatch" hidden>No findings at this severity.</div></div>')


def _coverage(r: PrivescResult) -> str:
    blocked = {}
    for text in r.not_checked:
        name, _, reason = text.partition(": ")
        blocked[name] = reason

    def row(name: str, cls: str, text: str) -> str:
        return f'<li class="{cls}"><b>{_e(name[0].upper() + name[1:])}</b><span>{text}</span></li>'

    rows = [row(n, "c-blocked", f"Could not check: {_md(blocked[n])}") for n in CHECK_NAMES if n in blocked]
    rows += [row(n, "c-found", "Found something") for n in CHECK_NAMES
             if n not in blocked and n not in r.checked_clean]
    rows += [row(n, "c-clean", "Nothing found") for n in CHECK_NAMES if n in r.checked_clean]
    return f'<ul class="coverage">{"".join(rows)}</ul>'


# --------------------------------------------------------------------------- styles and script

_COLOURS = {   # line colours: (light, dark). Text on them is always the page colour.
    "root": ("#b3205a", "#ff86b0"), "write": ("#a14a00", "#ffab5e"), "read": ("#1760b0", "#79b6ff"),
    "user": ("#6a3fc4", "#b99cff"), "look": ("#5b6675", "#9aa5b4"), "done": ("#177245", "#5fd394"),
}


def _vars(which: int) -> str:
    return "".join(f"--l-{k}:{v[which]};" for k, v in _COLOURS.items())


CSS = BASE_CSS + f"""
:root{{{_vars(0)}}}
@media screen and (prefers-color-scheme:dark){{:root:not([data-theme=light]){{{_vars(1)}}}}}
@media screen{{:root[data-theme=dark]{{{_vars(1)}}}}}
""" + "".join(f".l-{k}{{--line:var(--l-{k})}}" for k in LINES) + f"""
.page{{max-width:1160px;margin:0 auto;padding:var(--s4) var(--s5) var(--s7)}}
.bar{{display:flex;justify-content:space-between;align-items:center;margin-bottom:var(--s4)}}
.top h1{{font-size:clamp(1.45rem,3.4vw,2rem);font-weight:700;letter-spacing:-.02em;text-wrap:balance;
overflow-wrap:anywhere}}
.top p{{margin:var(--s2) 0 0;max-width:95ch}}
.about{{display:flex;flex-wrap:wrap;gap:var(--s1) var(--s5);margin:var(--s2) 0 0;font-size:.9rem}}
.about div{{display:flex;gap:6px}}.about dt{{color:var(--muted)}}.about dd{{margin:0}}
.view+.view{{margin-top:var(--s7)}}
.view>h2{{font-size:1.2rem;margin-bottom:var(--s4)}}

.tabs{{display:none;gap:var(--s5);margin:var(--s5) 0 0;border-bottom:1px solid var(--border)}}
.tabs button{{font:600 .95rem/1 var(--font);color:var(--muted);background:none;border:0;padding:12px 2px;
margin-bottom:-1px;border-bottom:3px solid transparent;cursor:pointer}}
.tabs button:hover{{color:var(--text)}}
.tabs [aria-selected=true]{{color:var(--text);border-color:var(--text)}}
.tabs .n{{color:var(--muted);font-weight:500;margin-left:4px;font-variant-numeric:tabular-nums}}
@media screen{{
.js .tabs{{display:flex}}
.js .view>h2{{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}}
.js .view{{margin-top:var(--s4)}}
.js .view:not(.open){{display:none}}
}}

.tools{{display:none;flex-wrap:wrap;align-items:center;gap:var(--s2) var(--s4)}}
.js .tools{{display:flex}}
.progress{{margin-left:auto;display:flex;align-items:center;gap:var(--s3);font-size:.875rem;color:var(--muted)}}
.progress i{{display:block;width:96px;height:6px;border-radius:3px;background:var(--border);overflow:hidden}}
.progress i b{{display:block;height:100%;width:0;background:var(--l-done);transition:width .2s}}
.reached-note{{margin:var(--s3) 0 0;padding:var(--s3) var(--s4);border:2px solid var(--l-done);
border-radius:var(--r-sm);display:flex;flex-wrap:wrap;align-items:center;gap:var(--s3)}}

.map{{display:grid;grid-template-columns:96px {_W}px minmax(0,1fr) {_W}px 148px {_W}px 84px;align-items:center;
margin:var(--s4) 0}}
.col{{display:flex;flex-direction:column;gap:{GAP}px;min-width:0}}
.branch ul{{list-style:none;margin:0;padding:0}}
.branch h3{{display:none}}
.track{{display:block;overflow:visible}}
.ln{{fill:none;stroke:var(--line);stroke-width:4;transition:opacity .15s,stroke-width .15s}}
.ln.maybe{{stroke-dasharray:3 7;stroke-linecap:round}}
.picked .ln{{opacity:.28}}
.picked .ln.on{{opacity:1;stroke-width:6}}
.picked .ln.near{{opacity:.8}}
.ln.worked{{stroke:var(--l-done);opacity:1!important;stroke-dasharray:none}}
.ln.failed{{opacity:.12!important}}
.end{{border:4px solid var(--text);border-radius:14px;background:var(--surface);padding:var(--s3) 6px;
text-align:center;min-width:0}}
.end b{{display:block;font:700 1rem/1.3 var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.end span{{display:block;font-size:.72rem;line-height:1.3;color:var(--muted)}}
.goal{{border-style:dashed}}
.goal.reached{{border-style:solid;border-color:var(--l-done);color:var(--l-done)}}
.stop{{display:flex;align-items:center;gap:10px;height:{ROW}px;padding-right:10px;color:var(--text);
text-decoration:none;border-radius:{ROW // 2}px}}
.stop:hover{{background:var(--surface-2)}}
.stop[aria-current=true]{{background:var(--surface);box-shadow:inset 0 0 0 2px var(--line)}}
.disc{{flex:none;width:34px;height:34px;border-radius:50%;display:grid;place-items:center;background:var(--surface);
border:4px solid var(--line);font-weight:700;font-size:.85rem;line-height:1;font-variant-numeric:tabular-nums}}
.stop .disc{{margin-left:7px}}
.name{{flex:1;min-width:0;font-weight:600;font-size:.92rem;line-height:1.25;display:-webkit-box;
-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}}
.tag,.mark{{flex:none;font-size:.75rem;color:var(--muted);white-space:nowrap}}
.mark:empty{{display:none}}
.worked .mark{{color:var(--l-done);font-weight:700}}
.worked .tag,.failed .tag{{display:none}}
.failed .name{{text-decoration:line-through;color:var(--muted);font-weight:400}}
.hub{{display:flex;flex-direction:column;justify-content:center;padding:0 10px;line-height:1.3}}
.hub strong{{color:var(--line);font-size:.92rem}}
.hub span{{font-size:.78rem;color:var(--muted)}}
.key{{font-size:.85rem;color:var(--muted);margin:0 0 var(--s4)}}
.none{{padding:var(--s5) 0;color:var(--muted)}}

.route{{border-top:4px solid var(--line);background:var(--surface);padding:var(--s4) var(--s5) 0;
scroll-margin-top:var(--s4)}}
.route+.route{{margin-top:var(--s5)}}
.route header{{display:flex;align-items:center;gap:var(--s3)}}
.route h3{{font-size:1.1rem}}
.route .kind{{margin:2px 0 0;font-size:.85rem;color:var(--muted)}}
.route h4{{margin:var(--s4) 0 var(--s1);font-size:.875rem;font-weight:650}}
.route .cols p{{margin:0 0 var(--s2);max-width:70ch}}
.route .muted{{font-size:.9rem}}
.route .codebar,.findings .codebar{{text-transform:none;letter-spacing:0;font-size:.8rem}}
.route pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
.link{{overflow-wrap:anywhere}}
.on-target .codebar{{color:var(--text)}}
.on-you .codebar{{background:var(--info-bg);color:var(--info-fg)}}
.route .caution{{color:var(--medium-fg);font-size:.9rem}}
.seen summary{{display:flex;align-items:center;gap:6px;cursor:pointer;list-style:none;font-weight:600;
font-size:.875rem;padding:4px 0}}
.seen summary::-webkit-details-marker{{display:none}}
.plain{{margin:0;padding-left:1.2em}}
.notes{{margin-top:var(--s3)}}
.notes label{{display:block;font-size:.875rem;font-weight:650}}
.notes textarea{{display:block;width:100%;margin-top:var(--s1);padding:var(--s2) var(--s3);resize:vertical;
font:400 .9rem/1.45 var(--font);color:var(--text);background:var(--surface);border:1px solid var(--border-strong);
border-radius:var(--r-sm)}}
.verdict{{display:flex;flex-wrap:wrap;gap:var(--s2);padding:var(--s3) 0 var(--s4);background:var(--surface);
position:sticky;bottom:0}}
.verdict .btn{{padding:10px 14px;font-size:.875rem}}
.verdict .next{{margin-left:auto}}
.verdict [data-mark=worked][aria-pressed=true]{{background:var(--surface);border-color:var(--l-done);
color:var(--l-done);font-weight:700}}
.verdict [data-mark=failed][aria-pressed=true]{{background:var(--surface-2);border-color:var(--text);
color:var(--text);font-weight:700}}

/* The picked route stays in view: docked under the map, or beside it when there is room. */
@media screen and (min-width:901px){{
.js .route:not(.sel){{display:none}}.js .route{{margin-top:0}}
.js .panel{{position:sticky;bottom:0;z-index:5;max-height:min(56vh,520px);overflow:auto;
box-shadow:0 -10px 24px -14px rgba(0,0,0,.45)}}
.js .route .cols{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 var(--s6)}}
}}
@media screen and (min-width:901px) and (max-height:1000px){{.js .panel{{max-height:42vh}}}}
@media screen and (min-width:1280px){{
.js .page{{max-width:1640px}}
.js .work{{display:grid;grid-template-columns:minmax(0,1fr) 380px;gap:0 var(--s5);align-items:start}}
.js .panel{{top:var(--s4);bottom:auto;margin-top:var(--s4);max-height:calc(100vh - 2*var(--s4));box-shadow:none}}
.js .route .cols{{display:block}}
}}
@media screen and (min-width:1280px) and (max-width:1439px){{.tag{{display:none}}}}
@media screen and (min-width:1500px){{.js .work{{grid-template-columns:minmax(0,1fr) 440px;gap:0 var(--s6)}}}}

.coverage{{list-style:none;margin:0;padding:0;max-width:820px}}
.coverage li{{padding:var(--s2) 0;border-bottom:1px solid var(--border);display:flex;gap:var(--s4)}}
.coverage b{{flex:0 0 38%;font-weight:600}}
.coverage span{{color:var(--muted)}}
.c-blocked span{{color:var(--medium-fg)}}
.c-found span{{color:var(--text)}}
.goto{{text-decoration:none;margin-right:var(--s2)}}

@media (max-width:900px){{
.page{{padding:var(--s4) var(--s4) var(--s7)}}
.map{{display:block}}
.track,.hubs,.end{{display:none}}
.branch h3{{display:block;color:var(--line);font-size:.95rem;margin-bottom:var(--s1)}}
.branch ul{{border-left:4px solid var(--line);margin-left:23px}}
.stop{{height:auto;min-height:{ROW}px;padding:6px 8px 6px 0}}
.stop .disc{{margin-left:-19px}}
.route{{padding:var(--s4) var(--s4) 0}}
.verdict{{position:static}}
.js .route{{display:none}}.js .route.sel{{display:block}}
.branch .route{{margin:var(--s1) 0 var(--s4) -23px}}
.branch .route header{{display:none}}
.branch .route .cols>div:first-child>h4{{margin-top:0}}
.tabs{{gap:var(--s4)}}
.verdict .next{{margin-left:0}}
.progress{{margin-left:0;width:100%}}.progress i{{flex:1}}
.coverage li{{display:block}}
}}
@media print{{.verdict,.notes,.tools,.reached-note,.bar .btn,.goto{{display:none!important}}
.map{{break-inside:avoid}}.page{{max-width:none;padding:0}}.route{{break-inside:avoid;padding:var(--s3) 0}}}}
"""

JS = """
(function(){
var d=document,W=__W__,ROW=__ROW__,GAP=__GAP__;
function all(s,r){return Array.prototype.slice.call((r||d).querySelectorAll(s))}
function one(s,r){return (r||d).querySelector(s)}
/* tabs */
var tabs=all('.tabs button'),views=all('.view');
function show(id){tabs.forEach(function(t){var on=t.dataset.view===id;t.setAttribute('aria-selected',String(on));
t.tabIndex=on?0:-1});views.forEach(function(v){v.classList.toggle('open',v.id===id)})}
tabs.forEach(function(t,n){t.onclick=function(){show(t.dataset.view)};
t.onkeydown=function(e){var to=e.key==='ArrowRight'?n+1:e.key==='ArrowLeft'?n-1:-1;
if(tabs[to]){tabs[to].focus();tabs[to].click()}}});
all('[data-open]').forEach(function(a){a.onclick=function(e){e.preventDefault();show(a.dataset.open)}});
if(tabs.length)show(tabs[0].dataset.view);
var map=one('.map');if(!map)return;

var rows=all('.branch li[data-i]'),routes=all('.route'),lines=all('.ln'),panel=one('.panel'),goal=one('#goal');
var byI={},phone=matchMedia('(max-width:900px)'),picked=null,filter='all';
routes.forEach(function(r){byI[r.dataset.i]=r});
/* marks and notes, kept by route name so a second run on the same box still matches */
var key='soul-privesc:'+d.body.dataset.run,saved={};
try{saved=JSON.parse(localStorage.getItem(key))||{}}catch(e){}
function rec(i){var id=byI[i].dataset.id;return saved[id]||(saved[id]={})}
function mark(i){return rec(i).mark}
function save(){try{localStorage.setItem(key,JSON.stringify(saved))}catch(e){}}

function visible(li){var m=mark(li.dataset.i);
return (filter==='all'||li.dataset.sure===(filter==='sure'?'1':'0'))&&!(one('#hide').checked&&m)}
function curve(a,b){return 'M0 '+a+'C'+W/2+' '+a+' '+W/2+' '+b+' '+W+' '+b}
/* redraw the map for the routes that are showing: same sums as the Python that drew it first */
function draw(){var y=0,pos={},hub={},n=0;
rows.forEach(function(li){li.hidden=!visible(li)});
all('.branch').forEach(function(g){var k=g.dataset.g,on=all('li[data-i]',g).filter(function(li){return !li.hidden});
var h=one('.hub[data-g='+k+']');g.hidden=h.hidden=!on.length;if(!on.length)return;
if(n++)y+=GAP;h.style.height=on.length*ROW+'px';hub[k]=y+on.length*ROW/2;
on.forEach(function(li,j){pos[li.dataset.i]={y:y+j*ROW+ROW/2,k:k}});y+=on.length*ROW});
all('.track').forEach(function(t){var kind=t.dataset.track;t.setAttribute('height',y);
all('.ln',t).forEach(function(p){var q=p.dataset.g?hub[p.dataset.g]:pos[p.dataset.i];
if(q===undefined){p.style.display='none';return}p.style.display='';
p.setAttribute('d',kind==='left'?curve(y/2,q.y):kind==='right'?curve(q.y,hub[q.k]):curve(q,y/2))})});
map.hidden=!n;one('#none').hidden=!!n;panel.hidden=!n;
if(!phone.matches&&n&&picked&&!pos[picked])pick(Object.keys(pos).sort(function(a,b){return a-b})[0])}

function group(i){return one('.branch li[data-i="'+i+'"]').closest('.branch').dataset.g}
function light(i,cls){var g=i&&group(i);lines.forEach(function(p){
p.classList.toggle(cls,!!i&&(p.dataset.i===i||p.dataset.g===g))})}
function place(){routes.forEach(function(r){var home=phone.matches?one('.branch li[data-i="'+r.dataset.i+'"]'):panel;
if(r.parentNode!==home)home.appendChild(r)})}
function pick(i,scroll){if(phone.matches&&picked===i&&!scroll)i=null;picked=i;map.classList.toggle('picked',!!i);
rows.forEach(function(li){var a=one('.stop',li);if(li.dataset.i===i)a.setAttribute('aria-current','true');
else a.removeAttribute('aria-current')});
routes.forEach(function(r){r.classList.toggle('sel',r.dataset.i===i)});light(i,'on');panel.scrollTop=0;
if(i&&scroll){show('routes');one('.branch li[data-i="'+i+'"]').scrollIntoView({block:phone.matches?'start':'nearest'})}}

function paint(){var won='',tried=0;
rows.forEach(function(li){var i=li.dataset.i,m=mark(i),r=byI[i];if(m)tried++;
if(m==='worked'&&r.dataset.reaches==='1'&&!won)won=i;
li.classList.toggle('worked',m==='worked');li.classList.toggle('failed',m==='failed');
one('.mark',li).textContent=m==='worked'?'Worked':m==='failed'?"Didn't work":'';
all('[data-mark]',r).forEach(function(b){b.setAttribute('aria-pressed',String(b.dataset.mark===m))})});
lines.forEach(function(p){var ids=p.dataset.i?[p.dataset.i]:rows.filter(function(li){
return group(li.dataset.i)===p.dataset.g}).map(function(li){return li.dataset.i});
var solid=p.dataset.i||!p.classList.contains('maybe');
p.classList.toggle('worked',!!solid&&ids.some(function(i){return mark(i)==='worked'}));
p.classList.toggle('failed',ids.every(function(i){return mark(i)==='failed'}))});
goal.classList.toggle('reached',!!won);one('span',goal).textContent=won?'Reached':'Not reached';
one('#won').hidden=!won;if(won)one('#won span').textContent='You reached root with route '+won+'.';
one('#tried').textContent=tried+' of '+rows.length+' tried';one('#meter').style.width=100*tried/rows.length+'%';
one('#clear').hidden=!tried;
var left=untried();routes.forEach(function(r){one('.next',r).hidden=!left.filter(function(i){
return i!==r.dataset.i}).length})}
function untried(){return routes.map(function(r){return r.dataset.i}).filter(function(i){return !mark(i)})
.sort(function(a,b){return a-b})}

rows.forEach(function(li){var a=one('.stop',li),i=li.dataset.i;
a.onclick=function(e){e.preventDefault();pick(i)};
a.onmouseenter=function(){light(i,'near')};a.onmouseleave=function(){light(null,'near')};
a.onkeydown=function(e){var step=e.key==='ArrowDown'?1:e.key==='ArrowUp'?-1:0;if(!step)return;e.preventDefault();
var on=rows.filter(function(x){return !x.hidden}),to=on[on.indexOf(li)+step];
if(to){one('.stop',to).focus();if(!phone.matches)pick(to.dataset.i)}}});
routes.forEach(function(r){var i=r.dataset.i,t=one('textarea',r);
one('.verdict',r).hidden=one('.notes',r).hidden=false;t.value=rec(i).note||'';
t.oninput=function(){rec(i).note=t.value;save()};
all('[data-mark]',r).forEach(function(b){b.onclick=function(){
rec(i).mark=mark(i)===b.dataset.mark?'':b.dataset.mark;save();paint();draw()}});
one('.next',r).onclick=function(){var left=untried().filter(function(x){return x!==i});
var after=left.filter(function(x){return +x>+i})[0]||left[0];if(!after)return;
if(one('.branch li[data-i="'+after+'"]').hidden)setFilter('all');pick(after,true)}});
function setFilter(f){filter=f;all('[data-show]').forEach(function(b){
b.setAttribute('aria-pressed',String(b.dataset.show===f))});draw()}
all('[data-show]').forEach(function(b){b.onclick=function(){setFilter(b.dataset.show)}});
one('#hide').onchange=draw;
all('[data-goto]').forEach(function(a){a.onclick=function(e){e.preventDefault();one('#hide').checked=false;
setFilter('all');pick(a.dataset.goto,true)}});
one('#clear').onclick=function(){routes.forEach(function(r){rec(r.dataset.i).mark=''});save();paint();draw()};

/* a writeup draft from the marks and notes */
function part(i){var r=byI[i],pre=one('.on-target pre,.on-you pre',r),a=one('.link',r),note=(rec(i).note||'').trim();
var out='### '+one('h3',r).textContent+'\\n\\n'+one('.why',r).textContent+'\\n';
if(pre)out+='\\n```bash\\n'+pre.textContent+'\\n```\\n';if(a)out+='\\nMethod: '+a.href+'\\n';
return out+(note?'\\n'+note+'\\n':'')}
function writeup(){var ids=routes.map(function(r){return r.dataset.i});
function by(m){return ids.filter(function(i){return mark(i)===m})}
var ok=by('worked'),no=by('failed'),noted=ids.filter(function(i){return !mark(i)&&(rec(i).note||'').trim()});
var out='## '+one('h1').textContent+'\\n\\n'+all('.about div').map(function(x){
return '- '+one('dt',x).textContent+': '+one('dd',x).textContent}).join('\\n')+'\\n';
if(ok.length)out+='\\n## What worked\\n\\n'+ok.map(part).join('\\n');
if(no.length)out+="\\n## What didn't work\\n\\n"+no.map(function(i){var n=(rec(i).note||'').trim();
return '- '+one('h3',byI[i]).textContent+(n?': '+n:'')}).join('\\n')+'\\n';
if(noted.length)out+='\\n## Other notes\\n\\n'+noted.map(part).join('\\n');return out}
all('.writeup').forEach(function(b){var label=b.textContent,t;b.onclick=function(){var text=writeup();
function said(s){b.textContent=s;clearTimeout(t);t=setTimeout(function(){b.textContent=label},1800)}
function old(){var a=d.createElement('textarea');a.value=text;a.style.position='fixed';a.style.opacity='0';
d.body.appendChild(a);a.select();var ok=false;try{ok=d.execCommand('copy')}catch(e){}d.body.removeChild(a);
said(ok?'Copied':"Couldn't copy")}
if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(text).then(function(){said('Copied')},old);
else old()}});

/* beside the map, keep the whole panel on screen so its buttons are always reachable */
var wide=matchMedia('(min-width:1280px)'),work=one('.work');
function fit(){panel.style.maxHeight=wide.matches?Math.max(320,
innerHeight-Math.max(16,work.getBoundingClientRect().top+16)-16)+'px':''}
window.addEventListener('scroll',fit,{passive:true});window.addEventListener('resize',fit);
function layout(){fit();place();if(!phone.matches&&!picked)pick('1')}
phone.addEventListener('change',layout);layout();paint();draw();
var m=/^#route-(\\d+)$/.exec(location.hash);if(m&&byI[m[1]])pick(m[1],true);
})();
""".replace("__W__", str(_W)).replace("__ROW__", str(ROW)).replace("__GAP__", str(GAP))


# --------------------------------------------------------------------------- page

def _tools(r: PrivescResult) -> str:
    n = len(r.leads)
    sure = sum(1 for x in r.leads if x.kind not in _CHECK_FIRST)
    show = "".join(
        f'<button class="btn" type="button" data-show="{key}" aria-pressed="{str(key == "all").lower()}">{label} '
        f'<span class="n">{count}</span></button>'
        for key, label, count in (("all", "All", n), ("sure", "Ready to try", sure),
                                  ("maybe", "Check first", n - sure)))
    return (f'<div class="tools"><div class="group" role="group" aria-label="Which routes to show">{show}</div>'
            '<label><input type="checkbox" id="hide"> Hide tried</label>'
            '<div class="progress"><span id="tried" aria-live="polite"></span>'
            '<i aria-hidden="true"><b id="meter"></b></i>'
            '<button class="btn" type="button" id="clear" hidden>Clear marks</button>'
            '<button class="btn writeup" type="button">Copy writeup draft</button></div></div>'
            '<div class="reached-note" id="won" role="status" hidden><span></span>'
            '<button class="btn writeup" type="button">Copy writeup draft</button></div>')


def render_html(r: PrivescResult, run_id: str = "") -> str:
    """*run_id* names the box, so marks and notes made on one report don't show up on another's."""
    f = r.facts
    host = f.hostname or "the target"
    n = len(r.leads)

    if f.is_root:
        title, intro = f"Already root on {host}", "There is nothing to escalate: the shell you ran this from is root."
    elif not n:
        title = f"No route found from {f.user} to root on {host}"
        intro = ("Go through the findings by hand. Then try a deeper tool such as LinPEAS, or watch for "
                 "scheduled jobs with pspy.")
    else:
        title = f"From {f.user} to root on {host}"
        intro = "Start with route 1 and work down the numbers. Mark each one as you go."
    if r.not_checked:
        k = len(r.not_checked)
        intro += (f' <a href="#checks" data-open="checks">{k} check{"s" if k != 1 else ""} could not be done</a>, '
                  "so there may be more routes.")

    about = [("System", f.os), ("Kernel", f.kernel), ("Groups", ", ".join(f.groups))]
    dl = "".join(f"<div><dt>{k}</dt><dd>{_e(v)}</dd></div>" for k, v in about if v)

    views: list[tuple[str, str, int, str]] = []
    if n:
        details = "".join(_route(r, i, x) for i, x in enumerate(r.leads, 1))
        views.append(("routes", "Routes", n,
                      f'{_tools(r)}<div class="work"><div>{_map(r)}'
                      '<p class="none" id="none" hidden>No routes to show with these filters.</p>'
                      '<p class="key">Lower numbers are better bets. A dashed line needs checking before you rely on '
                      f"it, or doesn't reach root on its own.</p></div><div class=\"panel\">{details}</div></div>"))
    if r.findings:
        views.append(("findings", "Findings", len(r.findings), _all_findings(r)))
    if not f.is_root:
        views.append(("checks", "Checks", len(CHECK_NAMES), _coverage(r)))

    tabs = "".join(f'<button type="button" role="tab" data-view="{vid}" aria-controls="{vid}" id="tab-{vid}">'
                   f'{_e(label)}<span class="n">{count}</span></button>' for vid, label, count, _ in views)
    sections = "".join(f'<section class="view" id="{vid}" role="tabpanel" aria-labelledby="{vid}-h">'
                       f'<h2 id="{vid}-h">{_e(label)}</h2>{body}</section>' for vid, label, _, body in views)

    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="light dark">'
        f"<title>Routes to root: {_e(host)}</title><style>{CSS}</style>"
        "<script>document.documentElement.classList.add('js')</script></head>"
        f'<body data-run="{_e(run_id)}"><a class="skip" href="#main">Skip to the report</a><div class="page">'
        f'<div class="bar"><div class="brand">{_icon("radar")}soul-toolkit</div>'
        f'<button class="btn theme" id="theme" type="button" hidden>{_icon("theme")}<span>Dark theme</span>'
        f'</button></div><main id="main"><header class="top"><h1>{_e(title)}</h1><p>{intro}</p>'
        f'<dl class="about">{dl}</dl></header>'
        f'<div class="tabs" role="tablist" aria-label="Report">{tabs}</div>{sections}'
        f"<footer><span>Generated by soul-toolkit v{_e(__version__)}</span>"
        "<span>Only test machines you own or have permission to test.</span></footer></main></div>"
        f"<script>{BASE_JS}{JS}</script></body></html>\n"
    )
