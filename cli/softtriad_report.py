#!/usr/bin/env python3
"""
softtriad_report.py - Zero-Dependency Self-Contained Offline HTML Report Generator

Generates a single standalone HTML file (zero external CDN, fonts, CSS, or JS)
with dark/light responsive styling, Canon v2 invariant badges, SVG speedup bars,
syntax-highlighted C11 previews, 8-division 1B swarm conservation tables, and
one-click copyable 88 B HWM1-SL2 `softtriad replay` cards.
"""
import html
import re
from datetime import datetime, timezone

_C11_KW = {
    "const", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t",
    "int32_t", "int64_t", "size_t", "uintptr_t", "int", "void", "static", "inline",
    "return", "if", "else", "for", "while", "goto", "sizeof", "struct", "typedef",
}
_TOK_RE = re.compile(
    r"(/\*[\s\S]*?\*/|//[^\n]*|\"(?:\\.|[^\"\\])*\"|\b0x[0-9a-fA-F]+[uUlL]*\b|\b\d+[uUlL]*\b|\b[A-Za-z_][A-Za-z0-9_]*\b)"
)


def highlight_c11(code: str, max_lines: int = 180) -> str:
    lines = code.splitlines()
    truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        truncated = True
    src = "\n".join(lines)

    out = []
    pos = 0
    for m in _TOK_RE.finditer(src):
        if m.start() > pos:
            out.append(html.escape(src[pos:m.start()]))
        tok = m.group(0)
        esc = html.escape(tok)
        if tok.startswith(("/*", "//")):
            out.append(f'<span class="cm">{esc}</span>')
        elif tok.startswith('"'):
            out.append(f'<span class="st">{esc}</span>')
        elif tok[0].isdigit():
            out.append(f'<span class="nm">{esc}</span>')
        elif tok in _C11_KW:
            out.append(f'<span class="kw">{esc}</span>')
        else:
            out.append(esc)
        pos = m.end()
    if pos < len(src):
        out.append(html.escape(src[pos:]))
    if truncated:
        out.append('\n<span class="cm">/* ... truncated in preview ... */</span>')
    return "".join(out)


def render_svg_bars(bars: list[tuple[str, float, str]]) -> str:
    if not bars:
        return ""
    max_v = max((v for _, v, _ in bars), default=1.0)
    if max_v <= 0:
        max_v = 1.0
    row_h = 34
    height = len(bars) * row_h + 18
    parts = [
        f'<svg viewBox="0 0 640 {height}" width="100%" role="img" aria-label="Performance comparison">'
    ]
    for i, (label, val, unit) in enumerate(bars):
        y = 10 + i * row_h
        w = max(8.0, (val / max_v) * 340.0)
        parts.append(
            f'<text x="4" y="{y + 16}" fill="currentColor" font-size="12" font-family="monospace">{html.escape(label[:24])}</text>'
            f'<rect x="190" y="{y + 3}" width="{w:.1f}" height="18" rx="4" fill="#3b82f6"/>'
            f'<text x="{198 + w:.1f}" y="{y + 16}" fill="currentColor" font-size="12" font-weight="600">{val:.2f}{html.escape(unit)}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def generate_html_report(
    title: str,
    target: str,
    badges: list[tuple[str, str]],
    metrics: list[tuple[str, str]],
    bars: list[tuple[str, float, str]] | None = None,
    handles: list[dict] | None = None,
    divisions: list[dict] | None = None,
    code_title: str = "",
    code_text: str = "",
    extra_note: str = "",
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    badge_html = "".join(
        f'<span class="badge {html.escape(cls)}">{html.escape(txt)}</span>'
        for txt, cls in badges
    )
    metric_html = "".join(
        f'<div class="card"><div class="mlabel">{html.escape(k)}</div>'
        f'<div class="mval">{html.escape(v)}</div></div>'
        for k, v in metrics
    )

    bars_html = ""
    if bars:
        bars_html = f'<section><h2>Measured Performance</h2><div class="panel">{render_svg_bars(bars)}</div></section>'

    handles_html = ""
    if handles:
        cards = []
        for idx, h in enumerate(handles):
            hx = h.get("hex", "")
            cmd = h.get("replay_cmd", f"softtriad replay {hx}")
            meta = h.get("meta", "")
            cards.append(
                f'<div class="hcard">'
                f'<div class="hhead"><strong>Finding #{idx + 1}</strong> <span>{html.escape(meta)}</span>'
                f'<button type="button" class="copybtn" onclick="copyCmd(this)" data-cmd="{html.escape(cmd)}">Copy Replay Command</button></div>'
                f'<code class="hex">{html.escape(cmd)}</code></div>'
            )
        handles_html = f'<section><h2>88 B HWM1-SL2 Deterministic Replay Handles</h2>{"".join(cards)}</section>'

    div_html = ""
    if divisions:
        rows = []
        for d in divisions:
            rows.append(
                f'<tr><td>{html.escape(str(d.get("name", "")))}</td>'
                f'<td class="num">{d.get("lanes", 0):,}</td>'
                f'<td class="num">{d.get("eval", 0):,}</td>'
                f'<td class="num">{d.get("pruned", 0):,}</td>'
                f'<td class="num">{d.get("n6", 0):,}</td>'
                f'<td class="num">{d.get("dormant", 0):,}</td>'
                f'<td class="num">{d.get("diversity_pct", 0.0):.2f}%</td></tr>'
            )
        div_html = (
            '<section><h2>IPR Hybrid Swarm Division Conservation</h2>'
            '<div class="panel"><table><thead><tr>'
            '<th>Division</th><th class="num">Lanes</th><th class="num">Evaluated</th>'
            '<th class="num">N3a Pruned</th><th class="num">N6 Collapsed</th>'
            '<th class="num">Dormant</th><th class="num">Diversity</th>'
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    code_html = ""
    if code_text:
        code_html = (
            f'<section><h2>{html.escape(code_title or "Emitted C11 Source")}</h2>'
            f'<pre class="code"><code>{highlight_c11(code_text)}</code></pre></section>'
        )

    note_html = f'<p class="note">{html.escape(extra_note)}</p>' if extra_note else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} - softtriad v3.0</title>
<style>
:root {{ --bg:#0f172a; --fg:#e2e8f0; --muted:#94a3b8; --card:#1e293b; --border:#334155; --ok:#10b981; --warn:#f59e0b; --acc:#3b82f6; }}
@media (prefers-color-scheme: light) {{
  :root {{ --bg:#f8fafc; --fg:#0f172a; --muted:#475569; --card:#ffffff; --border:#cbd5e1; --ok:#059669; --warn:#d97706; --acc:#2563eb; }}
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui,-apple-system,sans-serif; max-width:1100px; margin-inline:auto; }}
header {{ border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }}
h1 {{ margin:0 0 6px; font-size:22px; }}
h2 {{ margin:24px 0 10px; font-size:16px; }}
.sub {{ color:var(--muted); font-size:13px; }}
.badges {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; }}
.badge {{ padding:3px 10px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid var(--border); }}
.badge.ok {{ background:rgba(16,185,129,.15); color:var(--ok); border-color:var(--ok); }}
.badge.info {{ background:rgba(59,130,246,.15); color:var(--acc); border-color:var(--acc); }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; }}
.card,.panel,.hcard {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
.mlabel {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
.mval {{ font-size:18px; font-weight:700; margin-top:4px; }}
.hcard {{ margin-bottom:10px; }}
.hhead {{ display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:8px; }}
.hex {{ display:block; overflow-x:auto; padding:8px; border-radius:6px; background:rgba(15,23,42,.35); font:12px/1.4 monospace; }}
.copybtn {{ background:var(--acc); color:#fff; border:none; border-radius:6px; padding:5px 10px; cursor:pointer; font-size:12px; font-weight:600; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th,td {{ padding:8px 10px; border-bottom:1px solid var(--border); text-align:left; }}
th.num,td.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
pre.code {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; overflow-x:auto; font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace; }}
.kw {{ color:#60a5fa; font-weight:600; }} .cm {{ color:var(--muted); font-style:italic; }} .nm {{ color:#f59e0b; }} .st {{ color:#10b981; }}
.note {{ color:var(--muted); font-size:12px; margin-top:20px; }}
</style>
</head>
<body>
<header>
  <h1>{html.escape(title)}</h1>
  <div class="sub">Target: <code>{html.escape(target)}</code> &middot; Generated: {html.escape(now)} &middot; Offline self-contained report (0 external requests)</div>
  <div class="badges">{badge_html}</div>
</header>
<section><div class="grid">{metric_html}</div></section>
{bars_html}
{handles_html}
{div_html}
{code_html}
{note_html}
<script>
function copyCmd(btn) {{
  var txt = btn.getAttribute("data-cmd") || "";
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(txt).then(function() {{ btn.textContent = "Copied!"; setTimeout(function(){{ btn.textContent = "Copy Replay Command"; }}, 1500); }});
  }} else {{
    var ta = document.createElement("textarea"); ta.value = txt; document.body.appendChild(ta); ta.select();
    try {{ document.execCommand("copy"); btn.textContent = "Copied!"; }} catch (e) {{}}
    document.body.removeChild(ta);
  }}
}}
</script>
</body>
</html>
"""
