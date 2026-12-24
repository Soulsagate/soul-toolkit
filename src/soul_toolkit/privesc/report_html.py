"""Render a PrivescResult as one self-contained HTML page: a route map from your user to root.

Shares recon's page rules (see recon/report_html.py): everything inline, no requests, readable
without JavaScript. The map is drawn here, in Python, from fixed row heights, so it needs no
layout script. JavaScript only adds picking a route, marking what you tried, and copy buttons.
"""

from __future__ import annotations

from dataclasses import dataclass

from soul_toolkit import __version__
from soul_toolkit.core.models import Finding, Lead
from soul_toolkit.privesc.analyze import CHECK_NAMES, PrivescResult, runs_on
from soul_toolkit.recon.report_html import CSS as BASE_CSS
from soul_toolkit.recon.report_html import JS as BASE_JS
from soul_toolkit.recon.report_html import SEV_LABEL, _code, _e, _finding_body, _icon, _md, _section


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
         "Run <code>id</code>. It should show the other user. Run privesc again from there.", False),
    Line("look", "Needs a look", "May lead nowhere",
         "There is no set answer here. Mark it once you know either way.", False),
)}

_KIND_LINE = {
    "writable-passwd": "write", "writable-sudoers": "write", "writable-ldso": "write",
    "shadow-readable": "read", "shadow-group": "read", "disk-group": "read", "adm-group": "read",
    "sudo-user": "user", "ssh-key": "user", "creds-config": "user", "history": "user",
    "sudo-other": "look", "sudo-password": "look", "suid-unknown": "look", "suid-limited": "look",
    "sgid-gtfo": "look",
}

# Routes that rest on a guess (a version number, a file that might hold a password), not on a
# permission the collector saw. Drawn dashed.
_CHECK_FIRST = frozenset({
    "pwnkit", "suid-known-bad", "sudo-baron-samedit", "kernel-dirtypipe", "kernel-dirtycow",
    "sudo-other", "sudo-password",
    "suid-unknown", "suid-limited", "sgid-gtfo", "creds-config", "history", "ssh-key", "adm-group", "writable-ldso",
})


def line_for(lead: Lead) -> Line:
    if lead.kind in ("sudo-file", "suid-file"):
        return LINES["write" if "write any" in lead.title else "read"]
    return LINES[_KIND_LINE.get(lead.kind, "root")]


# --------------------------------------------------------------------------- the map

ROW, GAP = 50, 26     # px: height of a route, space between lines. Must match .stop/.branch in CSS.
_W = 84               # px: width of each strip of track


def _curve(x1: int, y1: float, x2: int, y2: float, cls: str, attrs: str = "") -> str:
    mid = (x1 + x2) / 2
    return f'<path class="{cls}" d="M{x1} {y1:g}C{mid:g} {y1:g} {mid:g} {y2:g} {x2} {y2:g}"{attrs}/>'


def _track(height: int, paths: list[str]) -> str:
    return (f'<svg class="track" width="{_W}" height="{height}" viewBox="0 0 {_W} {height}" aria-hidden="true" '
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
            dash = " maybe" if lead.kind in _CHECK_FIRST else ""
            left.append(_curve(0, middle, _W, row_y, f"ln l-{key}{dash}", f' data-i="{i}"'))
            right.append(_curve(0, row_y, _W, hub_y, f"ln l-{key}{dash}", f' data-i="{i}"'))
            tag = '<span class="tag">Check first</span>' if dash else ""
            stops.append(f'<li><a class="stop" href="#route-{i}" data-i="{i}"><span class="disc">{i}</span>'
                         f'<span class="name">{_e(lead.title)}</span>{tag}<span class="mark"></span></a></li>')
        ids = ",".join(str(i) for i, _ in items)
        last.append(_curve(0, hub_y, _W, middle, f"ln l-{key}{'' if line.reaches else ' maybe'}",
                           f' data-any="{ids}"'))
        branches.append(f'<div class="branch l-{key}"><h3>{_e(line.label)}</h3><ul>{"".join(stops)}</ul></div>')
        hubs.append(f'<div class="hub l-{key}" style="height:{len(items) * ROW}px"><strong>{_e(line.label)}</strong>'
                    f"<span>{_e(line.note)}</span></div>")
        y += len(items) * ROW + GAP

    return ('<div class="map">'
            f'<div class="end"><b title="{_e(r.facts.user)}">{_e(r.facts.user)}</b><span>You are here</span></div>'
            f'{_track(height, left)}<div class="col">{"".join(branches)}</div>{_track(height, right)}'
            f'<div class="col hubs">{"".join(hubs)}</div>{_track(height, last)}'
            '<div class="end goal" id="goal"><b>root</b><span>Not reached</span></div></div>')


# --------------------------------------------------------------------------- one route

def _command(r: PrivescResult, lead: Lead) -> str:
    place = runs_on(lead)
    if place == "read":
        return (f'<p>Read the method first: <a href="{_e(lead.command)}" rel="noreferrer noopener" target="_blank">'
                f"{_e(lead.command)}</a></p>")
    if place == "you":
        label = "Run on your own machine"
    else:
        label = f"Run on the target ({r.facts.hostname or 'target'}), as {r.facts.user}"
    return f'<div class="on-{place}">{_code(lead.command, label, copy=True)}</div>'


def _route(r: PrivescResult, i: int, lead: Lead) -> str:
    line = line_for(lead)
    maybe = ('<p class="caution">Check this one first. It rests on a version number or a guess, not on a '
             "permission that was seen on the box.</p>" if lead.kind in _CHECK_FIRST else "")
    step = f"<dt>Do</dt><dd>{_command(r, lead)}</dd>" if lead.command else ""
    return (f'<article class="route l-{line.key}" id="route-{i}" data-i="{i}" data-reaches="{int(line.reaches)}">'
            f'<h3><span class="disc">{i}</span>{_e(lead.title)}</h3>{maybe}'
            f"<dl><dt>Why</dt><dd>{_md(lead.why)}</dd>{step}<dt>Confirm</dt><dd>{line.proof}</dd></dl>"
            '<div class="verdict" hidden><button class="btn" type="button" data-mark="worked" aria-pressed="false">'
            'It worked</button><button class="btn" type="button" data-mark="failed" aria-pressed="false">'
            "It didn't work</button></div></article>")


# --------------------------------------------------------------------------- evidence and coverage

def _evidence(f: Finding) -> str:
    fold = "" if f.severity == "high" else " data-fold"
    detail = f"<p>{_md(f.detail)}</p>" if f.detail else ""
    url = f.data.get("url")
    link = (f'<p><a href="{_e(url)}" rel="noreferrer noopener" target="_blank">{_e(url)}</a></p>' if url else "")
    return (f'<details class="finding card sev-{f.severity}" data-sev="{f.severity}" open{fold}>'
            f'<summary>{_icon("chev", "chev")}<span class="pill">{SEV_LABEL[f.severity]}</span>'
            f'<span class="ftitle">{_e(f.title)}</span></summary>'
            f'<div class="fbody">{detail}{link}{_finding_body(f.data)}</div></details>')


def _coverage(r: PrivescResult) -> str:
    blocked = {}
    for text in r.not_checked:
        name, _, reason = text.partition(": ")
        blocked[name] = reason
    rows = []
    for name in CHECK_NAMES:
        label = name[0].upper() + name[1:]
        if name in blocked:
            rows.append(f'<li class="c-blocked"><b>{_e(label)}</b>'
                        f"<span>Could not check: {_md(blocked[name])}</span></li>")
        elif name in r.checked_clean:
            rows.append(f'<li class="c-clean"><b>{_e(label)}</b><span>Nothing found</span></li>')
        else:
            rows.append(f'<li class="c-found"><b>{_e(label)}</b><span>Found something</span></li>')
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
.page{{max-width:1160px;margin:0 auto;padding:var(--s5) var(--s5) var(--s7)}}
.bar{{display:flex;justify-content:space-between;align-items:center;margin-bottom:var(--s6)}}
.top h1{{font-size:clamp(1.5rem,4vw,2.2rem);font-weight:700;letter-spacing:-.02em;text-wrap:balance;
overflow-wrap:anywhere}}
.top p{{margin:var(--s2) 0 0;max-width:70ch}}
.about{{display:flex;flex-wrap:wrap;gap:var(--s1) var(--s5);margin:var(--s3) 0 0;font-size:.9rem}}
.about div{{display:flex;gap:6px}}.about dt{{color:var(--muted)}}.about dd{{margin:0}}

.map{{display:grid;grid-template-columns:104px {_W}px minmax(0,1fr) {_W}px 164px {_W}px 84px;align-items:center;
margin:var(--s6) 0 var(--s5)}}
.col{{display:flex;flex-direction:column;gap:{GAP}px;min-width:0}}
.branch ul{{list-style:none;margin:0;padding:0}}
.branch h3{{display:none}}
.track{{display:block;overflow:visible}}
.ln{{fill:none;stroke:var(--line);stroke-width:4;transition:opacity .15s,stroke-width .15s}}
.ln.maybe{{stroke-dasharray:3 7;stroke-linecap:round}}
.picked .ln{{opacity:.28}}
.picked .ln.on{{opacity:1;stroke-width:6}}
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
.stop .disc{{margin-left:8px}}
.name{{flex:1;min-width:0;font-weight:600;font-size:.92rem;line-height:1.25;display:-webkit-box;
-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}}
.tag,.mark{{flex:none;font-size:.75rem;color:var(--muted);white-space:nowrap}}
.mark:empty{{display:none}}
.stop.worked .mark{{color:var(--l-done);font-weight:700}}
.stop.worked .tag,.stop.failed .tag{{display:none}}
.stop.failed .name{{text-decoration:line-through;color:var(--muted);font-weight:400}}
.hub{{display:flex;flex-direction:column;justify-content:center;padding:0 10px;line-height:1.3}}
.hub strong{{color:var(--line);font-size:.92rem}}
.hub span{{font-size:.78rem;color:var(--muted)}}
.key{{font-size:.85rem;color:var(--muted);margin:0 0 var(--s5)}}

.route{{border-top:4px solid var(--line);background:var(--surface);padding:var(--s5);scroll-margin-top:var(--s4)}}
.route+.route{{margin-top:var(--s5)}}
.route h3{{display:flex;align-items:center;gap:var(--s3);font-size:1.15rem}}
.route dl{{display:grid;grid-template-columns:72px minmax(0,1fr);gap:var(--s4);margin:var(--s4) 0 0}}
.route dt{{color:var(--muted);font-weight:600}}
.route dd{{margin:0;max-width:78ch}}.route dd p{{margin:0}}
.route .codebar,.evidence .codebar{{text-transform:none;letter-spacing:0;font-size:.8rem}}
.route pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
.on-target .codebar{{color:var(--text)}}
.on-you .codebar{{background:var(--info-bg);color:var(--info-fg)}}
.caution{{margin:var(--s3) 0 0;color:var(--medium-fg)}}
.verdict{{display:flex;gap:var(--s2);margin:var(--s4) 0 0 calc(72px + var(--s4))}}
.verdict [aria-pressed=true]{{background:var(--surface-2);border-color:var(--text);color:var(--text);font-weight:700}}
@media screen{{.js .route:not(.sel){{display:none}}.js .route{{margin-top:0}}}}

.coverage{{list-style:none;margin:0;padding:0;columns:2;column-gap:var(--s6)}}
.coverage li{{break-inside:avoid;padding:var(--s2) 0;border-bottom:1px solid var(--border);display:flex;
gap:var(--s4)}}
.coverage b{{flex:0 0 45%;font-weight:600}}
.coverage span{{color:var(--muted)}}
.c-blocked span{{color:var(--medium-fg)}}
.c-found span{{color:var(--text)}}

@media (max-width:900px){{
.page{{padding:var(--s4) var(--s4) var(--s7)}}
.map{{display:block}}
.track,.hubs,.end{{display:none}}
.branch h3{{display:block;color:var(--line);font-size:.95rem;margin-bottom:var(--s1)}}
.branch ul{{border-left:4px solid var(--line);margin-left:23px}}
.stop{{height:auto;min-height:{ROW}px;padding:6px 0}}
.stop .disc{{margin-left:-19px}}
.route{{padding:var(--s4)}}
.route dl{{display:block}}.route dt{{margin-top:var(--s3)}}
.verdict{{margin-left:0}}
.coverage{{columns:1}}
}}
@media print{{.verdict,.bar .btn{{display:none!important}}.map{{break-inside:avoid}}.page{{max-width:none;padding:0}}
.route{{break-inside:avoid;padding:var(--s3) 0}}}}
"""

JS = """
(function(){
var d=document,map=d.querySelector('.map');if(!map)return;
function all(s){return Array.prototype.slice.call(d.querySelectorAll(s))}
var stops=all('.stop'),routes=all('.route'),lines=all('.ln'),goal=d.getElementById('goal');
var key='soul-privesc:'+d.body.dataset.run,marks={};
try{marks=JSON.parse(localStorage.getItem(key))||{}}catch(e){}
function has(p,i){return p.dataset.i?p.dataset.i===i:p.dataset.any.split(',').indexOf(i)>=0}
function pick(i){map.classList.add('picked');
stops.forEach(function(s){if(s.dataset.i===i)s.setAttribute('aria-current','true');
else s.removeAttribute('aria-current')});
routes.forEach(function(r){r.classList.toggle('sel',r.dataset.i===i)});
lines.forEach(function(p){p.classList.toggle('on',has(p,i))})}
function paint(){var won=false;
routes.forEach(function(r){var m=marks[r.dataset.i];if(m==='worked'&&r.dataset.reaches==='1')won=true;
r.querySelectorAll('[data-mark]').forEach(function(b){b.setAttribute('aria-pressed',String(b.dataset.mark===m))})});
stops.forEach(function(s){var m=marks[s.dataset.i];s.classList.toggle('worked',m==='worked');
s.classList.toggle('failed',m==='failed');
s.querySelector('.mark').textContent=m==='worked'?'Worked':m==='failed'?"Didn't work":''});
lines.forEach(function(p){var ids=p.dataset.i?[p.dataset.i]:p.dataset.any.split(',');
var tail=!p.dataset.i,line=tail&&p.classList.contains('maybe');
p.classList.toggle('worked',!line&&ids.some(function(i){return marks[i]==='worked'}));
p.classList.toggle('failed',ids.every(function(i){return marks[i]==='failed'}))});
goal.classList.toggle('reached',won);goal.querySelector('span').textContent=won?'Reached':'Not reached'}
stops.forEach(function(s){s.addEventListener('click',function(e){e.preventDefault();pick(s.dataset.i);
if(matchMedia('(max-width:900px)').matches)d.getElementById('route-'+s.dataset.i).scrollIntoView()})});
routes.forEach(function(r){r.querySelector('.verdict').hidden=false;
r.querySelectorAll('[data-mark]').forEach(function(b){b.onclick=function(){var i=r.dataset.i;
if(marks[i]===b.dataset.mark)delete marks[i];else marks[i]=b.dataset.mark;
try{localStorage.setItem(key,JSON.stringify(marks))}catch(e){}paint()}})});
var m=/^#route-(\\d+)$/.exec(location.hash);pick(m&&d.getElementById('route-'+m[1])?m[1]:'1');paint();
})();
"""


# --------------------------------------------------------------------------- page

def render_html(r: PrivescResult, run_id: str = "") -> str:
    """*run_id* keeps the marks of one run apart from the next run's."""
    f = r.facts
    host = f.hostname or "the target"
    ready = sum(1 for x in r.leads if x.kind not in _CHECK_FIRST)
    n = len(r.leads)

    if f.is_root:
        title, intro = f"Already root on {host}", "There is nothing to escalate: the shell you ran this from is root."
    elif not n:
        title = f"No route found from {f.user} to root on {host}"
        intro = ("Read the evidence below by hand. Then try a deeper tool such as LinPEAS, or watch for "
                 "scheduled jobs with pspy.")
    else:
        title = f"From {f.user} to root on {host}"
        intro = (f"{n} route{'s' if n != 1 else ''} found. {ready} rest{'s' if ready == 1 else ''} on a permission "
                 f"seen on the box, {n - ready} need{'s' if n - ready == 1 else ''} checking first.")

    about = [("System", f.os), ("Kernel", f.kernel), ("Groups", ", ".join(f.groups))]
    dl = "".join(f"<div><dt>{k}</dt><dd>{_e(v)}</dd></div>" for k, v in about if v)
    parts = [
        f'<div class="bar"><div class="brand">{_icon("radar")}soul-toolkit</div>'
        f'<button class="btn theme" id="theme" type="button" hidden>{_icon("theme")}<span>Dark theme</span>'
        "</button></div>",
        f'<main id="main"><header class="top"><h1>{_e(title)}</h1><p>{_e(intro)}</p>'
        f'<dl class="about">{dl}</dl></header>',
    ]
    if n:
        parts.append(_map(r))
        parts.append('<p class="key">Numbers are the order to try them in. A dashed line needs checking before you '
                     "rely on it, or doesn't reach root on its own.</p>")
        parts.append(f'<div class="routes">{"".join(_route(r, i, x) for i, x in enumerate(r.leads, 1))}</div>')
    if not f.is_root:
        parts.append(_section("coverage", "What was checked", _coverage(r)))
    if r.findings:
        ordered = sorted(r.findings, key=lambda x: (-x.rank, x.module))
        parts.append(_section("evidence", "Evidence", '<div class="findings evidence">'
                              + "".join(_evidence(x) for x in ordered) + "</div>", count=len(ordered)))
    parts.append(f"<footer><span>Generated by soul-toolkit v{_e(__version__)}</span>"
                 "<span>Only test machines you own or have permission to test.</span></footer></main>")

    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="light dark">'
        f"<title>Routes to root: {_e(host)}</title><style>{CSS}</style>"
        "<script>document.documentElement.classList.add('js')</script></head>"
        f'<body data-run="{_e(run_id)}"><a class="skip" href="#main">Skip to the report</a>'
        f'<div class="page">{"".join(parts)}</div><script>{BASE_JS}{JS}</script></body></html>\n'
    )
