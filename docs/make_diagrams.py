#!/usr/bin/env python3
"""Generates the README diagrams as self-contained SVG cards (own dark background, readable in
GitHub's light and dark modes). Standard library only. From the repo root:

    python docs/make_diagrams.py    ->  docs/workflow.svg, docs/severity.svg, docs/architecture.svg

Edit the text below and run it again; update the alt text in README.md with it.
"""
import os
import sys
from html import escape

HERE = os.path.dirname(os.path.abspath(__file__))
FONT = "'Fira Code', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
GREEN, AMBER, RED, PALE, MUTED = "#00ff66", "#ffbd2e", "#ff5f56", "#d4dad6", "#8b9a91"
TEXT, PANEL, BORDER, BG = "#f0f5f1", "#101512", "#26352b", "#0a0a0a"
W = 1200


def text(a, x, y, s, size=13, fill=MUTED, weight=400, anchor="start", room=None):
    if room and len(s) * size * 0.6 > room:
        print(f"warning: '{s}' needs ~{int(len(s) * size * 0.6)}px, has {int(room)}px", file=sys.stderr)
    a(f'<text x="{x}" y="{y}" fill="{fill}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}">{escape(s)}</text>')


def card(h, title, subtitle, desc):
    o = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h}" viewBox="0 0 {W} {h}" '
        f'font-family="{FONT}" role="img" aria-labelledby="t d">',
        f'<title id="t">{escape(title)}</title><desc id="d">{escape(desc)}</desc><defs>',
        f'<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BG}"/>'
        '<stop offset="1" stop-color="#0c110e"/></linearGradient>',
        f'<radialGradient id="glow" cx="0.1" cy="0.02" r="0.65"><stop offset="0" stop-color="{GREEN}" stop-opacity="0.12"/>'
        f'<stop offset="1" stop-color="{GREEN}" stop-opacity="0"/></radialGradient>',
        '<pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">'
        f'<circle cx="2" cy="2" r="1.2" fill="{GREEN}" fill-opacity="0.07"/></pattern>',
        '<filter id="soft" x="-10%" y="-10%" width="120%" height="140%">'
        '<feDropShadow dx="0" dy="6" stdDeviation="8" flood-color="#000" flood-opacity="0.4"/></filter>',
    ]
    for c in (GREEN, AMBER, RED, PALE):
        o.append(f'<marker id="m{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                 f'orient="auto-start-reverse"><path d="M0 1 L9 5 L0 9 z" fill="{c}"/></marker>')
    o.append("</defs>")
    for f in ("bg", "dots", "glow"):
        o.append(f'<rect width="{W}" height="{h}" rx="14" fill="url(#{f})"/>')
    o.append(f'<rect x="0.5" y="0.5" width="{W - 1}" height="{h - 1}" rx="14" fill="none" stroke="{BORDER}"/>')
    text(o.append, 38, 58, title, 28, TEXT, 700)
    text(o.append, 38, 88, subtitle, 15, room=W - 76)
    return o


def node(a, x, y, w, tag, title, lines, c=GREEN, dashed=False):
    h = 66 + 20 * len(lines)
    style = f'stroke="{c}" stroke-opacity="0.6" stroke-dasharray="6 5"' if dashed else f'stroke="{BORDER}" filter="url(#soft)"'
    a(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{PANEL}" {style}/>')
    if not dashed:
        a(f'<rect x="{x}" y="{y + 14}" width="4" height="{h - 28}" rx="2" fill="{c}"/>')
    text(a, x + 16, y + 25, tag, 12, c, 600, room=w - 26)
    text(a, x + 16, y + 49, title, 17, TEXT, 700, room=w - 26)
    for i, l in enumerate(lines):
        text(a, x + 16, y + 72 + 20 * i, l, 13, MUTED, room=w - 26)
    return {"l": (x, y + h / 2), "r": (x + w, y + h / 2), "t": (x + w / 2, y), "b": (x + w / 2, y + h)}


def zone(a, x, y, w, h, label, note="", c=GREEN, dashed=False, indent=16):
    dash = ' stroke-dasharray="6 5"' if dashed else ""
    a(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{c}" fill-opacity="0.035" stroke="{c}" stroke-opacity="0.35"{dash}/>')
    a(f'<text x="{x + indent}" y="{y + 27}" font-size="13"><tspan fill="{c}" font-weight="700" letter-spacing="1.5">{escape(label)}</tspan>'
      f'<tspan fill="{MUTED}" dx="14">{escape(note)}</tspan></text>')


def wire(a, pts, c=GREEN, dashed=False, both=False):
    d = "M" + " L".join(f"{x} {y}" for x, y in pts)
    a(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="2" stroke-opacity="0.85" stroke-linejoin="round"'
      f'{" stroke-dasharray=" + chr(34) + "6 5" + chr(34) if dashed else ""} marker-end="url(#m{c[1:]})"'
      f'{" marker-start=" + chr(34) + f"url(#m{c[1:]})" + chr(34) if both else ""}/>')


def write(name, o):
    with open(os.path.join(HERE, name), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(o) + "\n</svg>\n")
    print("wrote docs/" + name)


# --- 1. a mission, from start to report ---------------------------------------------------------
o = card(690, "How a mission runs", "Tools do the work and code makes the decisions. The AI only advises.",
         "You give a target and an authorization reference. The request is checked, then five phases run in order: "
         "recon, enum, exploit, postexploit, report. The local AI only drafts summaries and suggests leads. You get a PDF report.")
a = o.append
you = node(a, 38, 122, 230, "YOU", "Start a mission", ["target", "authorization ref"], PALE)
chk = node(a, 318, 122, 270, "BEFORE ANYTHING RUNS", "Request checked", ["authorization given", "target valid, slot free"], AMBER)
pdf = node(a, 932, 122, 230, "YOU GET", "PDF report", ["findings, risk score", "leads to check"], PALE)
text(a, 760, 170, "progress shows live", 13, MUTED, anchor="middle")
text(a, 760, 190, "on the dashboard", 13, MUTED, anchor="middle")

zone(a, 24, 278, 1152, 168, "ORCHESTRATOR", "runs the phases in order, one after the other", indent=136)
phases = [("1 · RECON", "Map it", ["DNS, nmap", "ports, services, OS"], GREEN),
          ("2 · ENUM", "Explore it", ["gobuster, ffuf, nikto", "nuclei, crawler"], GREEN),
          ("3 · EXPLOIT", "Prove it", ["sqlmap, dalfox", "commix"], RED),
          ("4 · POSTEXPLOIT", "What next?", ["no tool runs", "leads only"], GREEN),
          ("5 · REPORT", "Write it up", ["risk computed", "PDF generated"], GREEN)]
ps = [node(a, 38 + i * 230, 324, 204, *p[:3], c=p[3]) for i, p in enumerate(phases)]
wire(a, [you["r"], chk["l"]])
wire(a, [chk["b"], (chk["b"][0], 253), (ps[0]["t"][0], 253), ps[0]["t"]])
for p, q in zip(ps, ps[1:]):
    wire(a, [p["r"], q["l"]])
wire(a, [ps[4]["t"], (ps[4]["t"][0], pdf["b"][1])])
text(a, 40, 604, "A phase fails: the error is logged and the mission goes on.", 13, PALE)
text(a, 40, 626, "Stuck in a loop: after 10 cycles it goes straight to the report.", 13, PALE)

zone(a, 24, 496, 1152, 78, "LOCAL AI", "advice only, runs on your machine", AMBER, dashed=True)
text(a, 40, 552, "Drafts summaries and suggests leads. It never sets a severity or the risk score.", 14, TEXT)
for p in ps:
    wire(a, [(p["b"][0] + 70, 496), (p["b"][0] + 70, p["b"][1])], AMBER, dashed=True)
x = 38
for c, dash, label in ((GREEN, "", "always runs"), (AMBER, ' stroke-dasharray="6 5"', "advice, can be ignored")):
    a(f'<line x1="{x}" y1="656" x2="{x + 32}" y2="656" stroke="{c}" stroke-width="2"{dash}/>')
    text(a, x + 42, 660, label, 13)
    x += 200
write("workflow.svg", o)

# --- 2. how a result gets its severity -----------------------------------------------------------
o = card(482, "How a result gets its severity", "No proof, no high severity. The AI has no say in it.",
         "A result proven by an exploitation tool keeps its high severity. A result seen but not exploited is capped at medium. "
         "A hunch becomes a lead with no severity. The overall risk is the highest severity among findings; leads never count.")
a = o.append
rows = [(RED, ("PROVEN", "A tool exploited it", ["sqlmap, dalfox, commix"]), ("RULE", "Keeps its severity", ["up to CRITICAL"]),
         ("FINDING", "Scored", ["with the tool's proof"])),
        (GREEN, ("SEEN", "Found, not exploited", ["nmap, nikto, nuclei..."]), ("RULE", "Capped at MEDIUM", ["the cap is noted"]),
         ("FINDING", "Scored", ["MEDIUM or lower"])),
        (AMBER, ("HUNCH", "Not confirmed", ["AI idea, weak signal"]), ("RULE", "Gets no severity", ["kept on its own list"]),
         ("LEAD", "Not scored", ["check it by hand"]))]
ends = []
for i, (c, n1, n2, n3) in enumerate(rows):
    y = 122 + i * 118
    b1 = node(a, 38, y, 264, *n1, c=c)
    b2 = node(a, 342, y, 252, *n2, c=c)
    b3 = node(a, 634, y, 236, *n3, c=c, dashed=i == 2)
    wire(a, [b1["r"], b2["l"]], c)
    wire(a, [b2["r"], b3["l"]], c)
    ends.append(b3["r"])
risk = node(a, 942, 171, 220, "OVERALL RISK", "Highest finding", ["same findings,", "same score"], PALE)
for (x, y), c, dy in zip(ends[:2], (RED, GREEN), (-16, 16)):
    wire(a, [(x, y), (906, y), (906, risk["l"][1] + dy), (942, risk["l"][1] + dy)], c)
text(a, 890, ends[2][1] - 4, "listed in the report,", 13, AMBER)
text(a, 890, ends[2][1] + 16, "never in the risk score", 13, AMBER)
write("severity.svg", o)

# --- 3. what runs where --------------------------------------------------------------------------
o = card(560, "What runs where", "The AI runs on your own machine. Only the tools reach the target you chose.",
         "Your browser opens the dashboard on port 8000 of your own machine. Docker Compose runs the framework container "
         "(dashboard and API, orchestrator, security tools) and an Ollama container with the local model. "
         "Missions and reports are saved in local folders. Only the tools reach the target.")
a = o.append
br = node(a, 38, 212, 200, "YOU", "Browser", ["localhost:8000"], PALE)
zone(a, 278, 118, 644, 400, "DOCKER COMPOSE", "your machine")
zone(a, 294, 162, 612, 154, "FRAMEWORK", "container, runs as non-root")
api = node(a, 308, 212, 180, "FASTAPI", "Dashboard", ["API, live updates"])
orc = node(a, 514, 212, 176, "LANGGRAPH", "Orchestrator", ["5 agents"])
tls = node(a, 716, 212, 176, "TOOLS", "8 scanners", ["nmap to commix"], RED)
tgt = node(a, 976, 212, 186, "OUTSIDE", "Target", ["never bundled"], RED)
dsk = node(a, 308, 390, 212, "YOUR DISK", "Saved results", ["./db and ./reports"], PALE)
oll = node(a, 560, 390, 332, "OLLAMA CONTAINER", "Local AI model", ["qwen3.5:9b, no cloud, no API key"], AMBER, dashed=True)
wire(a, [br["r"], api["l"]], both=True)
wire(a, [api["r"], orc["l"]])
wire(a, [orc["r"], tls["l"]])
wire(a, [tls["r"], tgt["l"]], RED)
wire(a, [(398, 316), (398, 390)], PALE)
wire(a, [(602, 390), (602, orc["b"][1])], AMBER, dashed=True)
text(a, 616, 356, "advice only", 13, AMBER)
write("architecture.svg", o)
