"""Helpers de gráfico compartilhados pelos relatórios HTML.

Vive num módulo próprio porque `inspect.py` importa de `verdict.py` — se o
verdict importasse do inspect, fecharia um ciclo. Ambos importam daqui.

Tudo é SVG/CSS inline: nenhuma dependência externa, funciona offline.
"""
from __future__ import annotations

import datetime as _dt
import html
import re
from collections import Counter

# cores por tática (MITRE ATT&CK for IaaS) — usadas nas barras dos relatórios
TACTIC_COLOR = {
    "Discovery": "var(--teal)", "DataAccess": "var(--amber)", "PrivilegeEscalation": "#e5484d",
    "Persistence": "var(--viol)", "CredentialAccess": "#f0663a", "DefenseEvasion": "#8b7bf0",
    "Exfiltration": "#e5484d", "ResourceExposure": "#2dd4bf", "Execution": "#f4b740",
    "InitialAccess": "#f0663a", "Impact": "#e5484d", "Collection": "#f4b740",
}


def esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _strip_tags(s: str) -> str:
    """Texto puro de um rótulo com markup (p/ o atributo title)."""
    return re.sub(r"<[^>]+>", " ", str(s)).replace("  ", " ").strip()


def fmt(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def bars(items, color="var(--teal)", maxn=12, unit="", colormap=None, html_labels=False):
    """Barras horizontais ordenadas por valor (desc).

    `html_labels=True` permite passar markup no rótulo (ex.: os spans .pt/.en do
    bilíngue). Nesse caso o rótulo NÃO é escapado e o title cai para texto puro.
    """
    items = sorted([(k, v) for k, v in items if v], key=lambda x: -x[1])[:maxn]
    if not items:
        return '<div class="muted-note">—</div>'
    mx = max(v for _, v in items) or 1
    out = ['<div class="barlist">']
    for label, v in items:
        pct = max(2, round(100 * v / mx))
        c = (colormap or {}).get(label, color)
        if html_labels:
            shown = label
            title = esc(_strip_tags(label))
        else:
            shown = title = esc(label)
        out.append(f'<div class="brow"><span class="blabel" title="{title}">{shown}</span>'
                   f'<span class="btrack"><span class="bfill" style="width:{pct}%;background:{c}">'
                   f"</span></span>"
                   f'<span class="bval">{fmt(v)}{unit}</span></div>')
    out.append("</div>")
    return "".join(out)


def timeline(pairs, ticks=6):
    """Histograma vertical. `pairs` em ordem cronológica."""
    if not pairs:
        return '<div class="muted-note">—</div>'
    mx = max(v for _, v in pairs) or 1
    cols = "".join(
        f'<span class="tlcol" title="{esc(lbl)}: {fmt(v)}">'
        f'<span class="tlbar" style="height:{max(3, round(100 * v / mx))}%"></span></span>'
        for lbl, v in pairs)
    n = len(pairs)
    if n <= ticks:
        labels = [lbl for lbl, _ in pairs]
    else:
        idxs = sorted({round(i * (n - 1) / (ticks - 1)) for i in range(ticks)})
        labels = [pairs[i][0] for i in idxs]
    lbls = "".join(f"<span>{esc(x)}</span>" for x in labels)
    return f'<div class="tl">{cols}</div><div class="tlx">{lbls}</div>'


def rebucket(hist: list, max_days: float = 2.0) -> list:
    """Buckets horários ('YYYY-MM-DDTHH') -> diários se a janela for longa."""
    th = sorted(hist)
    if not th:
        return th
    try:
        lo = _dt.datetime.fromisoformat(th[0][0] + ":00:00+00:00")
        hi = _dt.datetime.fromisoformat(th[-1][0] + ":00:00+00:00")
        if (hi - lo).total_seconds() > max_days * 86400:
            daily: Counter = Counter()
            for b, c in th:
                daily[b[:10]] += c
            return sorted(daily.items())
    except Exception:
        pass
    return th


# CSS dos gráficos — injetado nos dois relatórios (inspect e verdict)
CHART_CSS = """
.sgrid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
@media(max-width:820px){.sgrid{grid-template-columns:1fr}}
.scard{border:1px solid var(--line);border-radius:12px;padding:14px 16px;background:var(--panel2)}
.scard h4{margin:0 0 12px;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--mut)}
.barlist{display:flex;flex-direction:column;gap:6px}
.brow{display:grid;grid-template-columns:150px 1fr 60px;align-items:center;gap:8px;font-size:12px}
.blabel{font-family:ui-monospace,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.btrack{background:var(--panel);border-radius:5px;height:10px;overflow:hidden}
.bfill{display:block;height:100%;border-radius:5px}
.bval{text-align:right;font-variant-numeric:tabular-nums;color:var(--mut)}
.tl{display:flex;align-items:flex-end;gap:2px;height:130px;border-bottom:1px solid var(--line)}
.tlcol{flex:1;display:flex;align-items:flex-end;height:100%}
.tlbar{width:100%;background:var(--teal);border-radius:3px 3px 0 0;min-height:3px}
.tlx{display:flex;justify-content:space-between;font-size:11px;color:var(--mut);margin-top:5px;
  font-family:ui-monospace,Menlo,monospace}
.toptabs{display:flex;gap:4px;border-bottom:2px solid var(--line);margin:18px 0 16px}
.toptab{background:none;border:0;font:600 14px inherit;color:var(--mut);padding:9px 16px;cursor:pointer;
  border-bottom:2px solid transparent;margin-bottom:-2px}
.toptab.active{color:var(--txt);border-bottom-color:var(--coral)}
.toppanel{display:none}.toppanel.active{display:block}
"""

# JS das abas top-level
CHART_JS = """
for(const b of document.querySelectorAll('.toptab')){
  b.onclick=()=>{document.querySelectorAll('.toptab').forEach(x=>x.classList.toggle('active',x===b));
    document.querySelectorAll('.toppanel').forEach(p=>p.classList.toggle('active',p.id===b.dataset.tp));};
}
"""
