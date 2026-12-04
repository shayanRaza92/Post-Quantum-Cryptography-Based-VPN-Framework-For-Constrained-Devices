#!/usr/bin/env python3
"""System figure for the paper: the drone (ESP32) and the ground station (laptop) and the
mutual challenge-response authentication between them (pass 1: drone -> GCS, pass 2: GCS -> drone).

    python3 tools/draw_system_figure.py

Writes to results/e4/figures/:
  fig_system.drawio   editable in draw.io / app.diagrams.net (File > Open); export from there
                      with File > Export as > PDF, "Crop" ticked, zoom 100 %
  fig_system.svg      the same drawing, from the same coordinates
  fig_system.pdf      the SVG printed by headless Google Chrome (if installed), for the paper

Units are points: the page is 252 pt (3.5 in) wide, the IEEE column width, so font sizes
here are the printed font sizes (7-8 pt).
"""
import shutil
import subprocess
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "e4" / "figures"
W, H = 262, 282
INK, INK2, SOFT = "#0b0b0b", "#52514e", "#f3f2ee"
BLUE, ORANGE = "#2a78d6", "#eb6834"
FONT = "Helvetica"

# Mutual authentication: pass 1 (drone proves itself, 1-4) and pass 2 (GCS proves itself, 5-8)
# are the same exchange with the roles swapped. Text "x_Y" draws Y as a subscript.
XD, XG = 74, 190            # lifelines: drone, ground station
TOP_BOX, BOX_H = 4, 40
LIFE_END = 276

# ---------------------------------------------------------------- layout (one list, two outputs)
# box:   (x, y, w, h, lines[(text, size, bold)], fill)
# arrow: (x0, x1, y, color, dashed, both_ends)
# text:  (x_center, y_baseline, text, size, bold, color)
# line:  (x0, y0, x1, y1, color, dashed, width)
boxes = [
    (XD - 48, TOP_BOX, 96, BOX_H, [("Drone", 8, True), ("ESP32, 240 MHz", 8, False)], SOFT),
    (XG - 56, TOP_BOX, 112, BOX_H, [("Ground station (GCS)", 8, True), ("Laptop, Ubuntu 24.04", 8, False)], SOFT),
    (XD - 46, 96, 92, 18, [("2  σ = Sign(sk, M)", 8, False)], "#ffffff"),
    (XG - 48, 140, 96, 18, [("4  Verify(pk, M, σ)", 8, False)], "#ffffff"),
    (XG - 52, 206, 104, 18, [("6  σ_G = Sign(sk_G, M_G)", 8, False)], "#ffffff"),
    (XD - 56, 250, 112, 18, [("8  Verify(pk_G, M_G, σ_G)", 8, False)], "#ffffff"),
]
arrows = [
    (XD, XG, 62, INK2, True, True),
    (XG, XD, 84, BLUE, False, False),
    (XD, XG, 130, ORANGE, False, False),
    (XD, XG, 184, ORANGE, False, False),
    (XG, XD, 240, BLUE, False, False),
]
mid = (XD + XG) / 2
texts = [
    (mid, 58, "public keys (once)", 8, False, INK2),
    (mid, 80, "1  CHALLENGE c (32 B)", 8, True, INK),
    (mid, 126, "3  AUTH (M, σ)", 8, True, INK),
    (mid, 180, "5  CHALLENGE c_D (32 B)", 8, True, INK),
    (mid, 236, "7  AUTH (M_G, σ_G)", 8, True, INK),
]
lines = [(XD, TOP_BOX + BOX_H, XD, LIFE_END, INK2, True, 0.7),
         (XG, TOP_BOX + BOX_H, XG, LIFE_END, INK2, True, 0.7)]
# brackets: T_auth = pass 1 (challenge sent .. signature verified, right side);
#           T_mutual = both passes (left side)
XR, XL = 250, 12
lines += [(XR - 5, 84, XR, 84, INK2, False, 0.8), (XR, 84, XR, 158, INK2, False, 0.8),
          (XR - 5, 158, XR, 158, INK2, False, 0.8),
          (XL + 5, 84, XL, 84, INK2, False, 0.8), (XL, 84, XL, 268, INK2, False, 0.8),
          (XL + 5, 268, XL, 268, INK2, False, 0.8)]
# rotated bracket labels: (x, y_center, main, sub)
BRACKET_LABELS = [(XR + 8, 121, "T", "auth"), (XL - 4, 176, "T", "mutual")]
legend = []   # everything else is said in the caption and the text


def svg_text(t):
    """'a_B' -> a with subscript B (one character or up to the next space/comma/paren)."""
    out, k = [], 0
    while k < len(t):
        if t[k] == "_" and k + 1 < len(t):
            m = k + 1
            while m < len(t) and t[m] not in " ,)=":
                m += 1
            out.append(f'<tspan font-size="0.72em" baseline-shift="-22%">{escape(t[k + 1:m])}</tspan>')
            k = m
        else:
            out.append(escape(t[k]))
            k += 1
    return "".join(out)


def html_text(t):
    out, k = [], 0
    while k < len(t):
        if t[k] == "_" and k + 1 < len(t):
            m = k + 1
            while m < len(t) and t[m] not in " ,)=":
                m += 1
            out.append(f"<sub>{t[k + 1:m]}</sub>")
            k = m
        else:
            out.append(t[k])
            k += 1
    return "".join(out)


# ---------------------------------------------------------------- SVG
def svg():
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}pt" height="{H}pt" viewBox="0 0 {W} {H}" '
         f'font-family="{FONT}, Arial, sans-serif">',
         '<defs>' + "".join(
             f'<marker id="m{c[1:]}" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" '
             f'markerUnits="userSpaceOnUse" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
             for c in (INK2, BLUE, ORANGE)) + "".join(
             f'<marker id="s{c[1:]}" viewBox="0 0 10 10" refX="0" refY="5" markerWidth="7" markerHeight="7" '
             f'markerUnits="userSpaceOnUse" orient="auto"><path d="M10,0 L0,5 L10,10 z" fill="{c}"/></marker>'
             for c in (INK2,)) + '</defs>']
    for x0, y0, x1, y1, c, dashed, w in lines:
        da = ' stroke-dasharray="3,2"' if dashed else ""
        o.append(f'<line x1="{x0}" y1="{y0}" x2="{x1}" y2="{y1}" stroke="{c}" stroke-width="{w}"{da}/>')
    for x, y, w, h, ls, fill in boxes:
        o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="3" fill="{fill}" stroke="{INK2}" '
                 f'stroke-width="0.8"/>')
        n = len(ls)
        for i, (t, s, b) in enumerate(ls):
            yy = y + h / 2 + (i - (n - 1) / 2) * (s + 3) + s * 0.35
            o.append(f'<text x="{x + w / 2}" y="{yy}" font-size="{s}" text-anchor="middle" fill="{INK}"'
                     f'{" font-weight=\"bold\"" if b else ""}>{svg_text(t)}</text>')
    for x0, x1, y, c, dashed, both in arrows:
        da = ' stroke-dasharray="4,2"' if dashed else ""
        ms = f' marker-start="url(#s{c[1:]})"' if both else ""
        o.append(f'<line x1="{x0}" y1="{y}" x2="{x1}" y2="{y}" stroke="{c}" stroke-width="1.2"{da} '
                 f'marker-end="url(#m{c[1:]})"{ms}/>')
    for x, y, t, s, b, c in texts:
        o.append(f'<text x="{x}" y="{y}" font-size="{s}" text-anchor="middle" fill="{c}"'
                 f'{" font-weight=\"bold\"" if b else ""}>{svg_text(t)}</text>')
    for x, y, main, sub in BRACKET_LABELS:
        o.append(f'<text x="{x}" y="{y}" font-size="8" fill="{INK}" font-style="italic" text-anchor="middle" '
                 f'transform="rotate(-90 {x} {y})">{main}<tspan font-size="7" font-style="normal" dy="2">{sub}'
                 f'</tspan></text>')
    for x, y, t in legend:
        o.append(f'<text x="{x}" y="{y}" font-size="7" fill="{INK}">{escape(t)}</text>')
    o.append("</svg>")
    return "\n".join(o)


# ---------------------------------------------------------------- draw.io
def drawio():
    cells, n = [], [1]

    def cid():
        n[0] += 1
        return f"c{n[0]}"

    def vertex(value, x, y, w, h, style):
        cells.append(f'<mxCell id="{cid()}" value="{escape(value, {chr(34): "&quot;"})}" style="{style}" '
                     f'vertex="1" parent="1"><mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" '
                     f'as="geometry"/></mxCell>')

    def edge(x0, y0, x1, y1, style):
        cells.append(f'<mxCell id="{cid()}" value="" style="{style}" edge="1" parent="1">'
                     f'<mxGeometry relative="1" as="geometry"><mxPoint x="{x0}" y="{y0}" as="sourcePoint"/>'
                     f'<mxPoint x="{x1}" y="{y1}" as="targetPoint"/></mxGeometry></mxCell>')

    base = f"html=1;fontFamily={FONT};fontColor={INK};"
    for x0, y0, x1, y1, c, dashed, w in lines:
        edge(x0, y0, x1, y1, f"endArrow=none;html=1;strokeColor={c};strokeWidth={w};"
             + ("dashed=1;dashPattern=3 2;" if dashed else ""))
    for x0, x1, y, c, dashed, both in arrows:
        edge(x0, y, x1, y, f"endArrow=block;endFill=1;endSize=5;html=1;strokeColor={c};strokeWidth=1.2;"
             + ("startArrow=block;startFill=1;startSize=5;" if both else "")
             + ("dashed=1;dashPattern=4 2;" if dashed else ""))
    for x, y, w, h, ls, fill in boxes:
        val = "<br>".join(f'<span style="font-size:{s}px">{"<b>" if b else ""}{html_text(t)}{"</b>" if b else ""}</span>'
                          for t, s, b in ls)
        vertex(val, x, y, w, h, base + f"rounded=1;arcSize=8;whiteSpace=wrap;fillColor={fill};"
               f"strokeColor={INK2};strokeWidth=0.8;fontSize=8;")
    for x, y, t, s, b, c in texts:
        vertex(html_text(t), x - 70, y - s - 2, 140, s + 4, base + f"text;align=center;verticalAlign=bottom;fontSize={s};"
               f"fontColor={c};" + ("fontStyle=1;" if b else ""))
    for x, y, main, sub in BRACKET_LABELS:
        vertex(f"<i>{main}</i><sub>{sub}</sub>", x - 20, y - 7, 40, 14,
               base + "text;align=center;verticalAlign=middle;fontSize=8;rotation=-90;")
    for x, y, t in legend:
        vertex(t, x, y - 9, 200, 11, base + "text;align=left;verticalAlign=bottom;fontSize=7;")
    return ('<mxfile host="drawio"><diagram id="system" name="System">'
            f'<mxGraphModel dx="0" dy="0" grid="0" gridSize="1" guides="1" page="1" pageWidth="{W}" '
            f'pageHeight="{H}" background="#ffffff" math="0" shadow="0"><root><mxCell id="0"/>'
            '<mxCell id="1" parent="0"/>' + "".join(cells) + "</root></mxGraphModel></diagram></mxfile>")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "fig_system.drawio").write_text(drawio())
    s = svg()
    (OUT / "fig_system.svg").write_text(s)
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if chrome:
        with tempfile.TemporaryDirectory() as tmp:
            html = Path(tmp) / "f.html"
            html.write_text(f"<html><head><style>@page{{size:{W}pt {H}pt;margin:0}}"
                            f"html,body{{margin:0;padding:0}}</style></head><body>{s}</body></html>")
            subprocess.run([chrome, "--headless", "--disable-gpu", "--no-pdf-header-footer",
                            f"--user-data-dir={tmp}/profile",
                            f"--print-to-pdf={OUT / 'fig_system.pdf'}", html.as_uri()],
                           check=True, capture_output=True)
    print(f"fig_system.drawio / .svg{' / .pdf' if chrome else ''} in {OUT}")


if __name__ == "__main__":
    main()
