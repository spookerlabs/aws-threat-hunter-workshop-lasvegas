"""Ferramentas de inspeção: mostram *como* cada DB foi composto e o ganho real
da detecção por anomalia frente ao detectionDB sozinho.

Três visões (subcomando ``awsth inspect <target>``):
  * ``userdb``        -> como o baseline ("normal") foi montado, por principal.
  * ``cloudtraildb``  -> o que foi ingerido (cobertura, principals, top ações).
  * ``gain``          -> assinatura (detectionDB sozinho) vs. pipeline comportamental
                         (desvio E TTP + sinais de "primeira vez visto").
"""
from __future__ import annotations

import html
from collections import Counter

from .charts import _strip_tags
from .charts import TACTIC_COLOR as _TACTIC_COLOR
from .charts import bars as _bars
from .charts import timeline as _timeline
from .detectiondb import DetectionDB
from .diffdb import is_excluded, run_diff
from .geo import INTERNAL, Geo
from .store import BaselineStore, EventStore
from .verdict import run_verdict


def _svc(action: str) -> str:
    return action.split(":", 1)[0]


def _esc(s) -> str:
    return html.escape(str(s))


def _L(pt: str, en: str) -> str:
    """Span bilíngue: mostra PT ou EN conforme o toggle de idioma (class no body)."""
    return f'<span class="pt">{pt}</span><span class="en">{en}</span>'


def _origins_text(geo: Geo, ips: dict[str, int]) -> str:
    """Linha de texto com as origens (país/rótulo) dos IPs do principal."""
    rows = geo.summarize(ips)
    if not rows:
        return "—"
    return "  ".join(f"{geo.label_for(c, lb)}×{n}" for c, lb, n, _ in rows)


# ---------------------------------------------------------------------------
# HTML (mesmo tema do report do veredito)
# ---------------------------------------------------------------------------

_CSS = """
:root{--bg:#0E1117;--panel:#161C26;--panel2:#1B2331;--line:#2B3546;--txt:#EAEEF5;--mut:#97A3B6;
  --code:#0A0E14;--coral:#F0663A;--teal:#2DD4BF;--amber:#F4B740;--viol:#8B7BF0;
  --serif:"Charter","Bitstream Charter",Georgia,"Times New Roman",serif}
body.theme-light{--bg:#fff;--panel:#f6f8fa;--panel2:#fff;--line:#d8dee4;--txt:#1f2328;--mut:#59636e;--code:#eef1f5}
body.lang-pt .en{display:none}body.lang-en .pt{display:none}
.toptabs{display:flex;gap:4px;border-bottom:2px solid var(--line);margin:18px 0 16px}
.toptab{background:none;border:0;font:600 14px inherit;color:var(--mut);padding:9px 16px;cursor:pointer;border-bottom:2px solid transparent;margin-bottom:-2px}
.tabn{background:var(--coral);color:#fff;border-radius:9px;padding:1px 7px;font-size:11px;margin-left:5px;font-weight:700}.toptab.active{color:var(--txt);border-bottom-color:var(--coral)}
.toppanel{display:none}.toppanel.active{display:block}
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
.gantt{display:flex;flex-direction:column;gap:5px}
.grow{display:grid;grid-template-columns:160px 1fr;align-items:center;gap:8px;font-size:12px}
.glabel{font-family:ui-monospace,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.gtrack{position:relative;height:12px;background:var(--panel);border-radius:5px}
.gbar{position:absolute;top:0;height:100%;background:var(--teal);border-radius:5px;min-width:3px}
.gfoot{margin-top:10px;font-size:11px;color:var(--mut);font-family:ui-monospace,Menlo,monospace}
.tl{display:flex;align-items:flex-end;gap:2px;height:130px;border-bottom:1px solid var(--line)}
.tlcol{flex:1;display:flex;align-items:flex-end;height:100%}
.tlbar{width:100%;background:var(--teal);border-radius:3px 3px 0 0;min-height:3px}
.tlx{display:flex;justify-content:space-between;font-size:11px;color:var(--mut);margin-top:5px;font-family:ui-monospace,Menlo,monospace}
.branches{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
@media(max-width:900px){.branches{grid-template-columns:1fr 1fr}}
.branch{background:var(--panel);border:1px solid var(--line);border-left-width:3px;
  border-radius:10px;padding:11px 13px}
.bname{font-weight:700;font-size:13px;font-family:ui-monospace,Menlo,monospace;margin-bottom:5px}
.bdesc{font-size:12px;color:var(--txt);line-height:1.4}
.beff{font-size:11px;color:var(--mut);margin-top:6px;font-style:italic}
.pill{display:inline-block;font-size:10.5px;font-weight:700;padding:3px 9px;border-radius:999px}
.pill.danger{background:rgba(240,102,58,.16);color:var(--coral)}
.pill.ok{background:rgba(45,212,191,.14);color:var(--teal)}
.danolist{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.dano{display:inline-flex;align-items:center;gap:6px;background:var(--panel);
  border:1px solid var(--line);border-radius:7px;padding:3px 8px;font-size:12px}
.dano b{font-family:ui-monospace,Menlo,monospace;font-weight:600}
.tag{font-size:9.5px;font-weight:700;color:#0E1117;padding:1px 6px;border-radius:4px}
.sc{color:var(--mut);font-variant-numeric:tabular-nums;font-size:11px}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);transition:background .15s,color .15s;
  font:14px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
header{padding:26px 32px 20px;border-bottom:1px solid var(--line);position:relative;
  max-width:1500px;margin:0 auto;box-sizing:border-box;
  background:radial-gradient(900px 380px at 88% -40%,rgba(240,102,58,.10),transparent 60%)}
h1{margin:0;font-family:var(--serif);font-size:30px;font-weight:700;letter-spacing:-.3px}
h1 .k{color:var(--coral)}
.sub{color:var(--mut);font-size:13px;margin-top:4px}
.toggles{position:absolute;top:22px;right:32px;display:inline-flex;gap:8px}
.toggle{display:inline-flex;border:1px solid var(--line);border-radius:999px;overflow:hidden}
.toggle button{background:transparent;color:var(--mut);border:0;padding:5px 11px;font:inherit;font-size:12px;font-weight:600;cursor:pointer}
.toggle button.active{background:#6ea8fe;color:#fff}
main{padding:24px 32px;max-width:1500px;margin:0 auto}
.statrow{display:flex;gap:14px;margin-bottom:22px;flex-wrap:wrap}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 20px;min-width:150px}
.stat.wide{flex:1;min-width:320px}
.snum{font-family:var(--serif);font-size:40px;font-weight:700;line-height:1}
.slab{color:var(--mut);font-size:12px;margin-top:6px;text-transform:uppercase;letter-spacing:.5px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px 20px;margin-bottom:14px}
.pname{font-weight:700;font-size:17px}.ptype{color:var(--mut);font-size:12px;margin-left:6px}
.meta{color:var(--mut);font-size:13px;margin:6px 0 2px;font-family:ui-monospace,Menlo,monospace}
.lbl{font-size:11px;color:var(--mut);text-transform:uppercase;letter-spacing:.8px;margin:16px 0 9px;font-weight:700}
.chips{display:flex;gap:7px;flex-wrap:wrap;margin:6px 0}
.flag{background:var(--code);border:1px solid var(--line);border-radius:999px;padding:3px 11px;font-size:12px}
.flag.hot{border-color:var(--coral);color:#f3a085}
.anolist{display:flex;flex-direction:column;gap:1px}
.ano{display:grid;align-items:center;gap:14px;padding:8px 4px;border-bottom:1px solid var(--line)}
.ano code{background:var(--code);padding:2px 6px;border-radius:4px;font-size:12px}
.ano span{font-size:13px}.ano b{text-align:right;font-variant-numeric:tabular-nums}
.bar{height:8px;background:var(--code);border-radius:5px;overflow:hidden}
.bar>i{display:block;height:100%;border-radius:5px;background:var(--teal)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:6px}
th,td{text-align:left;padding:6px 9px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.5px}
td.mono,code{font-family:ui-monospace,Menlo,monospace}
code{background:var(--code);padding:1px 5px;border-radius:4px;font-size:12px}
.note{color:var(--mut);font-size:12px;margin-top:16px}
.ttp{margin-left:10px;font-size:11px;color:var(--amber);border:1px solid var(--amber);border-radius:999px;padding:2px 9px;vertical-align:middle}
.tabbar{display:flex;gap:2px;flex-wrap:wrap;margin:14px 0 0;border-bottom:1px solid var(--line)}
.tab{background:transparent;border:0;border-bottom:2px solid transparent;color:var(--mut);padding:8px 12px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;margin-bottom:-1px}
.tab:hover{color:var(--txt)}
.tab.active{color:var(--txt);border-bottom-color:var(--teal)}
.tab .cnt{color:var(--mut);font-size:11px;margin-left:6px;background:var(--code);border-radius:999px;padding:1px 7px;font-variant-numeric:tabular-nums}
.tab.active .cnt{color:var(--teal)}
.panel{display:none;padding-top:12px}
.panel.active{display:block}
.muted-note{color:var(--mut);font-size:12px;margin-top:8px}
.ipbig{font-size:30px;font-weight:700;color:var(--teal);line-height:1.15}
.ipbig span{font-size:12px;color:var(--mut);font-weight:400;margin-left:8px}
.ipsplit{font-size:12px;color:var(--mut);margin:1px 0 11px}
.origins{display:flex;gap:8px;flex-wrap:wrap}
.origin{display:inline-flex;flex-direction:column;gap:2px;background:var(--code);
  border:1px solid var(--line);border-radius:10px;padding:7px 12px}
.origin b{font-weight:600;font-size:12.5px}
.origin .om{color:var(--mut);font-size:11px;font-variant-numeric:tabular-nums}
.ptable{width:100%;border-collapse:separate;border-spacing:0;margin-top:6px;table-layout:fixed;
  background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden}
.ptable th.num{width:92px}
.ptable th.ttpcol{width:132px}
.prow td.pn{white-space:normal;word-break:break-word;line-height:1.55}
.ptools{display:flex;align-items:center;gap:10px;margin:2px 0 0}
.psearch{background:var(--panel);border:1px solid var(--line);border-radius:9px;color:var(--txt);
  padding:8px 12px;font:inherit;font-size:13px;min-width:240px;outline:none}
.psearch:focus{border-color:var(--teal)}
.psearch::placeholder{color:var(--mut)}
.ptools .spacer{flex:1}
.pbtn{background:var(--panel);border:1px solid var(--line);border-radius:9px;color:var(--mut);
  padding:8px 12px;font:inherit;font-size:12px;font-weight:600;cursor:pointer}
.pbtn:hover{color:var(--txt);border-color:var(--teal)}
.ptable thead th{cursor:pointer;user-select:none;white-space:nowrap;font-size:10.5px;
  text-transform:uppercase;letter-spacing:.6px;color:var(--mut);font-weight:700;
  padding:12px 16px;border-bottom:1px solid var(--line);background:var(--panel2)}
.ptable thead th.num{text-align:right}
.ptable thead th:hover{color:var(--txt)}
.ptable thead th::after{content:"↕";opacity:.25;margin-left:5px;font-size:10px}
.ptable thead th.sorted{color:var(--teal)}
.ptable thead th.sorted::after{content:"▾";opacity:1;color:var(--teal)}
.ptable thead th.sorted.asc::after{content:"▴"}
.ptable tbody.pg+tbody.pg .prow>td{border-top:1px solid var(--line)}
.prow{cursor:pointer}
.prow>td{padding:12px 16px;border:0;font-size:14px;vertical-align:middle}
.prow:hover>td{background:var(--panel2)}
.pg.open .prow>td{background:var(--panel2)}
.prow td.num{text-align:right;font-variant-numeric:tabular-nums;color:var(--txt);font-weight:600}
.prow td.num.zero{color:var(--mut);font-weight:400}
.prow .tw{display:inline-block;width:14px;color:var(--mut);transition:transform .15s;font-size:11px}
.pg.open .prow .tw{transform:rotate(90deg);color:var(--teal)}
.tpill{display:inline-block;font-size:10px;font-weight:700;padding:2px 8px;border-radius:6px;
  margin-left:9px;border:1px solid var(--line);background:var(--code);vertical-align:1px;
  text-transform:uppercase;letter-spacing:.3px}
.tp-iam{color:var(--teal);border-color:var(--teal)}
.tp-role{color:#7aa2ff;border-color:#3a5bbf}
.tp-sso{color:#b58cff;border-color:#7a52c0}
.via{color:var(--mut);font-size:11.5px;margin-left:8px;font-family:ui-monospace,Menlo,monospace}
.ttpcell{display:inline-flex;align-items:center;gap:8px;justify-content:flex-end}
.ttpcell .tb{width:46px;height:5px;border-radius:3px;background:var(--line);overflow:hidden}
.ttpcell .tb i{display:block;height:100%;background:var(--amber)}
.ttpcell b{font-variant-numeric:tabular-nums;font-weight:600;min-width:40px;text-align:right}
.pdetail{display:none}
.pg.open .pdetail{display:table-row}
.pdetail>td{padding:0!important;border:0}
.pdetail .detail{padding:4px 18px 18px;background:var(--panel2);border-left:2px solid var(--teal)}
.pdetail .detail .tabbar{margin-top:4px}
"""

_JS = """
<script>
function _grpActive(btn){btn.parentElement.querySelectorAll('button').forEach(x=>x.classList.toggle('active',x===btn));}
for(const b of document.querySelectorAll('.toggle.theme button')){
  b.onclick=()=>{document.body.classList.toggle('theme-light',b.dataset.t==='light');_grpActive(b);};
}
function setLang(l){
  document.body.classList.remove('lang-pt','lang-en');document.body.classList.add('lang-'+l);
  var s=document.querySelector('.psearch');if(s)s.placeholder=(l==='en'?'filter principal…':'filtrar principal…');
  var fa=document.querySelector('.pfAction');if(fa)fa.placeholder=(l==='en'?'action: iam:CreateUser':'ação: iam:CreateUser');
  var ft=document.querySelector('.pfTactic');if(ft&&ft.options[0])ft.options[0].text=(l==='en'?'all tactics':'todas as táticas');
}
for(const b of document.querySelectorAll('.toptab')){
  b.onclick=()=>{document.querySelectorAll('.toptab').forEach(x=>x.classList.toggle('active',x===b));
    document.querySelectorAll('.toppanel').forEach(p=>p.classList.toggle('active',p.id===b.dataset.tp));};
}
for(const b of document.querySelectorAll('.toggle.lang button')){
  b.onclick=()=>{setLang(b.dataset.l);_grpActive(b);};
}
document.addEventListener('click',function(e){
  var t=e.target.closest('.tab'); if(!t) return;
  var bar=t.parentElement, card=bar.parentElement, tabs=[].slice.call(bar.children), i=tabs.indexOf(t);
  var panels=card.querySelector('.panels').children;
  for(var k=0;k<tabs.length;k++){tabs[k].classList.toggle('active',k===i);
    if(panels[k])panels[k].classList.toggle('active',k===i);}
});
document.addEventListener('click',function(e){
  var row=e.target.closest('.prow'); if(!row) return;
  row.parentElement.classList.toggle('open');
});
for(const th of document.querySelectorAll('.ptable thead th')){
  th.onclick=function(){
    var k=th.dataset.k, tbl=th.closest('table'), num=th.classList.contains('num');
    // mesma coluna -> inverte; coluna nova -> padrão (num=desc, texto=asc)
    var asc = th.classList.contains('sorted') ? !th.classList.contains('asc') : !num;
    tbl.querySelectorAll('thead th').forEach(x=>x.classList.remove('sorted','asc'));
    th.classList.add('sorted'); if(asc) th.classList.add('asc');
    var gs=[].slice.call(tbl.querySelectorAll('tbody.pg'));
    gs.sort(function(a,b){
      var x=a.dataset[k], y=b.dataset[k];
      if(num){x=parseFloat(x);y=parseFloat(y);return asc?(x-y):(y-x);}
      return asc?String(x).localeCompare(y):String(y).localeCompare(x);
    });
    gs.forEach(g=>tbl.appendChild(g));
  };
}
function applyFilters(){
  var nEl=document.querySelector('.psearch'),
      tEl=document.querySelector('.pfTactic'),
      aEl=document.querySelector('.pfAction'),
      cEl=document.querySelector('.pfCount');
  var n=(nEl&&nEl.value||'').toLowerCase().trim();
  var t=(tEl&&tEl.value||'').toLowerCase().trim();
  var acts=(aEl&&aEl.value||'').toLowerCase().split(/[\s,]+/).filter(Boolean);
  var shown=0,total=0;
  document.querySelectorAll('.ptable tbody.pg').forEach(function(g){
    total++;
    var okN=!n||(g.dataset.name||'').indexOf(n)>=0;
    var okT=!t||(' '+(g.dataset.tactics||'')+' ').indexOf(' '+t+' ')>=0;
    var okA=acts.every(function(a){return (g.dataset.actions||'').indexOf(a)>=0;});
    var ok=okN&&okT&&okA;
    g.style.display=ok?'':'none';
    if(ok)shown++;
  });
  if(cEl)cEl.textContent=(n||t||acts.length)?(shown+' / '+total):'';
}
['.psearch','.pfTactic','.pfAction'].forEach(function(sel){
  var el=document.querySelector(sel);
  if(el)el.addEventListener(el.tagName==='SELECT'?'change':'input',applyFilters);
});
document.querySelectorAll('.pbtn').forEach(function(btn){
  btn.onclick=function(){
    var open=btn.dataset.act==='expand';
    document.querySelectorAll('.ptable tbody.pg').forEach(function(g){
      if(g.style.display!=='none') g.classList.toggle('open',open);
    });
  };
});
</script>"""


def _html_doc(title: str, header_sub: str, body: str) -> str:
    """`title` pode conter spans bilíngues (_L): o <h1> renderiza o HTML, e o
    <title> da aba usa a versão em texto puro. Antes o título era escapado e um
    _L() vazava como '<span class="pt">…' na tela — o mesmo bug do html_labels.
    Títulos literais (userDB, diffDB…) passam por aqui sem mudar nada.
    """
    plain = _strip_tags(title)
    return (f"<!DOCTYPE html>\n<html lang=\"pt-BR\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>AWS Threat Hunter — {_esc(plain)}</title><style>{_CSS}</style></head>"
            # default: EN + light. O workshop é em inglês e projetor come tema escuro.
            f"<body class=\"lang-en theme-light\"><header>"
            f"<span class=\"toggles\">"
            f"<span class=\"toggle lang\"><button data-l=\"pt\">PT-BR</button>"
            f"<button data-l=\"en\" class=\"active\">EN</button></span>"
            f"<span class=\"toggle theme\"><button data-t=\"dark\">Dark</button>"
            f"<button data-t=\"light\" class=\"active\">Light</button></span></span>"
            f"<h1>AWS Threat Hunter <span class=\"k\">·</span> {title}</h1>"
            f"<div class=\"sub\">{header_sub}</div></header><main>{body}</main>{_JS}</body></html>")


def _fmt(n: int) -> str:
    """11799 -> '11.799' (separador de milhar pt-BR)."""
    return f"{n:,}".replace(",", ".")


def _origins_html(geo: Geo, ips: dict[str, int]) -> str:
    rows = geo.summarize(ips)
    if not rows:
        return '<span class="flag">—</span>'
    out = []
    for code, label, n, nips in rows:
        lab = geo.label_for(code, label)
        if not lab or lab == "—":
            lab = "Público (sem geoIP)"  # IP público sem base de geolocalização offline
        ips_txt = f'{_fmt(nips)} IP' + ("s" if nips != 1 else "")
        out.append(
            f'<span class="origin"><b>{_esc(lab)}</b>'
            f'<span class="om">{ips_txt} · {_fmt(n)} eventos</span></span>')
    return "".join(out)


def _barrows(pairs, limit=None) -> str:
    """Lista de barras (label · barra · contagem) reaproveitando o estilo .ano."""
    if not pairs:
        return '<div class="muted-note">—</div>'
    shown = pairs[:limit] if limit else pairs
    maxc = shown[0][1] or 1
    rows = "".join(
        '<div class="ano" style="grid-template-columns:minmax(180px,340px) 1fr 54px">'
        f'<code>{_esc(str(lab))}</code>'
        f'<div class="bar"><i style="width:{min(100, c * 100 // max(1, maxc))}%"></i></div>'
        f'<b>{c}</b></div>' for lab, c in shown)
    extra = (f'<div class="muted-note">…e mais {len(pairs) - limit}</div>'
             if limit and len(pairs) > limit else "")
    return f'<div class="anolist">{rows}</div>{extra}'


# ---------------------------------------------------------------------------
# userDB — composição do baseline
# ---------------------------------------------------------------------------


def _tactics_of(actions, ddb):
    """Táticas MITRE presentes no baseline deste principal (via detectionDB)."""
    out = set()
    if ddb is None:
        return out
    for a in actions:
        det = ddb.lookup(a)
        if det:
            out.update(det.findings)
    return out

def inspect_userdb(bs: BaselineStore, principal: str | None = None, top: int = 12,
                   geo: Geo | None = None, out: str | None = None, ddb=None,
                   actions_filter=None, tactic_filter=None, match_mode: str = "all",
                   trail_store=None) -> None:
    geo = geo or Geo()
    built = bs.get_meta("built_at", "?")
    nprin = bs.get_meta("principals", "?")
    nev = bs.get_meta("events", "?")
    print("=== userDB — composição do baseline ('normal' por principal) ===")
    print(f"  montado em : {built}")
    print(f"  baseline   : {nprin} principals · {nev} eventos")
    if ddb is not None:
        print(f"  detectionDB: {len(ddb)} ações catalogadas")
    print()

    rows = bs.principals()
    if principal:
        rows = [r for r in rows if r["principal"] == principal]
        if not rows:
            print(f"  principal '{principal}' não está no baseline.")
            return

    # --- filtros de caça: por ação (glob) e/ou por tática do detectionDB ---
    if actions_filter:
        import fnmatch
        pats = [a.strip() for a in actions_filter if a.strip()]
        def _has(pat, acts):
            pl = pat.lower()
            return any(fnmatch.fnmatch(a.lower(), pl) or pl in a.lower() for a in acts)
        keep = []
        for r in rows:
            acts = bs.known_actions(r["principal"])
            hits = [p for p in pats if _has(p, acts)]
            if (len(hits) == len(pats)) if match_mode == "all" else bool(hits):
                keep.append(r)
        print(f"  filtro ação ({match_mode}): {', '.join(pats)} -> {len(keep)}/{len(rows)} principals")
        rows = keep

    if tactic_filter and ddb is not None:
        tl = tactic_filter.lower()
        keep = []
        for r in rows:
            for a in bs.known_actions(r["principal"]):
                det = ddb.lookup(a)
                if det and any(tl == f.lower() for f in det.findings):
                    keep.append(r)
                    break
        print(f"  filtro tática: {tactic_filter} -> {len(keep)}/{len(rows)} principals")
        rows = keep

    if not rows:
        print("  nenhum principal do baseline bate com o filtro.")
        return

    cards = []
    found_ttps: set = set()
    for r in rows:
        p = r["principal"]
        acts = bs.known_actions(p)
        regions = bs.known_attrs(p, "region")
        ips = bs.known_attrs(p, "ip")
        uas = bs.known_attrs(p, "user_agent")
        sso_users = bs.known_attrs(p, "sso_user")
        permsets = bs.known_attrs(p, "permset")
        xaccts = bs.known_attrs(p, "xacct")
        services = sorted({_svc(a) for a in acts})
        svc_counts = Counter()
        for a, d in acts.items():
            svc_counts[_svc(a)] += d["count"]
        ncat = None
        ptactics: list = []
        cat_actions: list = []
        if ddb is not None:
            tac: Counter = Counter()
            for a in acts:
                if ddb.is_suspicious(a):
                    tactic = ddb.lookup(a).top_finding
                    tac[tactic] += 1
                    cat_actions.append((a, acts[a]["count"], tactic))
            ncat = sum(tac.values())
            ptactics = sorted(tac.items(), key=lambda kv: kv[1], reverse=True)
            cat_actions.sort(key=lambda x: -x[1])
            found_ttps.update(a for a, _, _ in cat_actions)
        top_acts = sorted(acts.items(), key=lambda kv: kv[1]["count"], reverse=True)[:top]
        print(f"▸ {p}  ({r['principal_type'] or '—'})")
        print(f"    {r['event_count']} eventos · {len(acts)} ações distintas · "
              f"{len(services)} serviços · janela {r['first_seen']} → {r['last_seen']}")
        print(f"    serviços : {', '.join(services) or '—'}")
        print(f"    regiões  : {', '.join(sorted(regions)) or '—'}   |   "
              f"IPs: {len(ips)}   |   user-agents: {len(uas)}")
        print(f"    origens  : {_origins_text(geo, ips)}")
        if ncat is not None:
            print(f"    TTP já catalogadas no baseline (detectionDB): {ncat}/{len(acts)}")
            if ptactics:
                print("    táticas (detectionDB): "
                      + "  ".join(f"{c0}×{n0}" for c0, n0 in ptactics))
        shown = "  ".join(f"{a}×{d['count']}" for a, d in top_acts)
        print(f"    top ações: {shown}\n")
        cards.append((r, regions, ips, uas, services, top_acts, ncat, len(acts), ptactics,
                      svc_counts, cat_actions, sso_users, permsets, xaccts, acts))
    print("Isto é o que o veredito trata como 'conhecido' — qualquer coisa fora "
          "disto na janela de observação é DESVIO.")

    if out:
        catalog = len(ddb) if ddb is not None else None
        orphans = []
        if trail_store is not None:
            known = {r["principal"] for r in bs.principals()}
            for p in trail_store.list_principals():
                if p["principal"] not in known:
                    orphans.append(p)
            orphans.sort(key=lambda d: d.get("first_seen") or "")
        _write_userdb_html(out, str(built), str(nprin), str(nev), cards, geo, catalog,
                           len(found_ttps) if ddb is not None else None, bs.time_histogram(),
                           all_tactics=(sorted(ddb.tactics) if ddb is not None else []),
                           orphans=orphans,
                           bs_meta=(bs.get_meta("window_start", None), bs.get_meta("window_end", None)))
        print(f"\n[inspect] relatório HTML -> {out}")


def _gantt(spans):
    import datetime as _dt

    def _p(s):
        try:
            return _dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        except Exception:
            return None
    pts = [(n, _p(f), _p(l), ev) for n, f, l, ev in spans]
    pts = [p for p in pts if p[1] and p[2]]
    if not pts:
        return '<div class="muted-note">—</div>'
    lo = min(p[1] for p in pts)
    hi = max(p[2] for p in pts)
    span = (hi - lo).total_seconds() or 1
    out = ['<div class="gantt">']
    for n, f, ll, ev in sorted(pts, key=lambda p: p[1]):
        left = 100 * (f - lo).total_seconds() / span
        width = max(1.2, 100 * (ll - f).total_seconds() / span)
        out.append(f'<div class="grow"><span class="glabel" title="{_esc(n)}">{_esc(n)}</span>'
                   f'<span class="gtrack"><span class="gbar" style="left:{left:.1f}%;width:{width:.1f}%" '
                   f'title="{_esc(f)} → {_esc(ll)} · {_fmt(ev)} ev"></span></span></div>')
    out.append(f'</div><div class="gfoot">{_esc(lo.isoformat())} → {_esc(hi.isoformat())}</div>')
    return "".join(out)


def _userdb_stats_panel(cards, timehist=None):
    tac: Counter = Counter()
    svc: Counter = Counter()
    act: Counter = Counter()
    typ: Counter = Counter()
    pev, spans = [], []
    for c in cards:
        r, top_acts, svc_counts, cat_actions = c[0], c[5], c[9], c[10]
        typ[r["principal_type"] or "—"] += 1
        pev.append((r["principal"], r["event_count"]))
        spans.append((r["principal"], r["first_seen"], r["last_seen"], r["event_count"]))
        svc.update(svc_counts)
        for a, d in top_acts:
            act[a] += d["count"]
        for a, cnt, t in cat_actions:
            tac[t] += cnt

    def sc(pt, en, inner):
        return '<div class="scard"><h4>' + _L(pt, en) + "</h4>" + inner + "</div>"

    grid = ('<div class="sgrid">'
            + sc("Total por tática (detectionDB)", "Total per tactic (detectionDB)", _bars(list(tac.items()), colormap=_TACTIC_COLOR))
            + sc("Top principals (eventos)", "Top principals (events)", _bars(pev, "var(--teal)"))
            + sc("Top serviços", "Top services", _bars(list(svc.items()), "var(--teal)"))
            + sc("Top ações", "Top actions", _bars(list(act.items()), "var(--viol)", maxn=15))
            + sc("Tipos de principal", "Principal types", _bars(list(typ.items()), "var(--coral)"))
            + "</div>")

    th = list(timehist or [])
    if th:
        import datetime as _dt
        try:
            lo = _dt.datetime.fromisoformat(th[0][0] + ":00:00+00:00")
            hi = _dt.datetime.fromisoformat(th[-1][0] + ":00:00+00:00")
            long_span = (hi - lo).total_seconds() > 2 * 86400
        except Exception:
            long_span = False
        if long_span:                       # janela longa -> agrega por dia
            daily: Counter = Counter()
            for b, c in th:
                daily[b[:10]] += c
            th = sorted(daily.items())
        tl_inner = _timeline(th)
        tl_title = ("Eventos ao longo do tempo", "Events over time")
    else:                                   # fallback (userDB sem histograma)
        tl_inner = _gantt(spans)
        tl_title = ("Timeline — janela de atividade por principal", "Timeline — activity window per principal")
    tl = ('<div class="scard" style="margin-top:20px"><h4>' + _L(*tl_title) + "</h4>" + tl_inner + "</div>")
    return grid + tl



def _write_userdb_html(out, built, nprin, nev, cards, geo: Geo, catalog=None,
                       found_n=None, timehist=None, all_tactics=None, orphans=None, bs_meta=None) -> None:
    _all_tacs = sorted(all_tactics or [])
    orphans = orphans or []
    all_ips: Counter = Counter()
    for c in cards:
        all_ips.update(c[2])
    _ws, _we = (bs_meta or (None, None))
    if _ws and _we:
        sub = _L(f"janela da baseline {_esc(_ws[:19])} → {_esc(_we[:19])} · montado em {_esc(built[:19])}",
                 f"baseline window {_esc(_ws[:19])} → {_esc(_we[:19])} · built at {_esc(built[:19])}")
    else:
        sub = _L(f"baseline montado em {_esc(built)}", f"baseline built at {_esc(built)}")
    ddb_stat = ""
    if found_n is not None:
        catx = ('<div class="slab" style="text-transform:none;letter-spacing:0;margin-top:3px;'
                'font-size:11px">' + _L(f'de {catalog} no catálogo', f'of {catalog} in catalog') + '</div>' if catalog else "")
        ddb_stat = (f'<div class="stat"><div class="snum" style="color:var(--amber)">{found_n}</div>'
                    '<div class="slab">' + _L('TTPs únicos encontrados','unique TTPs found') + '</div>'
                    f'{catx}</div>')
    n_ips = len(all_ips)
    n_int = sum(1 for ip in all_ips if geo.country(ip)[0] == INTERNAL)
    ip_line = (f'<div class="ipbig">{_fmt(n_ips)}<span>{_L("IPs distintos","distinct IPs")}</span></div>'
               f'<div class="ipsplit">{_fmt(n_int)} ' + _L('internos/serviço','internal/service') + ' · '
               f'{_fmt(n_ips - n_int)} ' + _L('públicos','public') + '</div>')
    statrow = (
        '<div class="statrow">'
        f'<div class="stat"><div class="snum" style="color:var(--teal)">{_esc(nprin)}</div>'
        '<div class="slab">' + _L('principals','principals') + '</div></div>'
        f'<div class="stat"><div class="snum">{_esc(nev)}</div>'
        '<div class="slab">' + _L('eventos no baseline','events in baseline') + '</div></div>'
        f'{ddb_stat}'
        '<div class="stat wide"><div class="slab">' + _L('IPs &amp; origens do baseline','IPs &amp; origins (baseline)') + '</div>'
        f'{ip_line}'
        f'<div class="origins">{_origins_html(geo, dict(all_ips))}</div></div></div>')
    parts = [statrow]
    rows: list[str] = []
    for (r, regions, ips, uas, services, top_acts, ncat, nacts, ptactics,
         svc_counts, cat_actions, sso_users, permsets, xaccts, all_acts) in cards:
        maxc = top_acts[0][1]["count"] if top_acts else 1
        ano = "".join(
            '<div class="ano" style="grid-template-columns:minmax(200px,340px) 1fr 54px">'
            f'<code>{_esc(a)}</code>'
            f'<div class="bar"><i style="width:{min(100, d["count"] * 100 // max(1, maxc))}%"></i></div>'
            f'<b>{d["count"]}</b></div>'
            for a, d in top_acts)
        acoes_panel = f'<div class="anolist">{ano}</div>'
        svc_panel = _barrows(svc_counts.most_common())
        ips_panel = _barrows(sorted(ips.items(), key=lambda kv: -kv[1]), limit=25)
        reg_panel = _barrows(sorted(regions.items(), key=lambda kv: -kv[1]))
        ua_panel = _barrows(sorted(uas.items(), key=lambda kv: -kv[1]), limit=25)
        pais_panel = f'<div class="chips">{_origins_html(geo, ips)}</div>'
        norigins = len(geo.summarize(ips))

        tabs = [(_L("Ações", "Actions"), nacts, acoes_panel),
                (_L("Serviços", "Services"), len(services), svc_panel),
                ("IPs", len(ips), ips_panel),
                (_L("Regiões", "Regions"), len(regions), reg_panel),
                (_L("User-agents", "User agents"), len(uas), ua_panel),
                (_L("Origens", "Origins"), norigins, pais_panel)]
        if xaccts:  # contas cross-account que este principal assumiu (contexto, não score)
            xa_panel = (
                '<div class="muted-note">' + _L('Contas em que este principal assumiu role (cross-account: origem ≠ destino). Contexto — não afeta o Signal.', 'Accounts where this principal assumed a role (cross-account: source ≠ target). Context — does not affect the Signal.') + '</div>'
                f'{_barrows(sorted(xaccts.items(), key=lambda kv: -kv[1]))}')
            tabs.append(("Cross-account", len(xaccts), xa_panel))
        if sso_users:  # role do Identity Center: separa por usuário do SSO (session name)
            sso_panel = (
                '<div class="muted-note">' + _L('Usuários do Identity Center que assumiram esta role (role session name) — atividade por usuário:', 'Identity Center users who assumed this role (role session name) — activity per user:') + '</div>'
                f'{_barrows(sorted(sso_users.items(), key=lambda kv: -kv[1]), limit=50)}')
            tabs.insert(1, (_L("Usuários SSO", "SSO users"), len(sso_users), sso_panel))
        if ncat is not None:  # detectionDB foi passado -> aba sempre presente (mesmo 0)
            tchips = "".join(
                f'<span class="flag" style="border-color:{_CATCOLOR.get(c0, "#97A3B6")};'
                f'color:{_CATCOLOR.get(c0, "#97A3B6")}">{_esc(c0)} · {n0}</span>'
                for c0, n0 in ptactics) or '<span class="muted-note">' + _L('nenhuma tática','no tactic') + '</span>'
            maxcc = cat_actions[0][1] if cat_actions else 1
            crows = "".join(
                '<div class="ano" style="grid-template-columns:minmax(180px,300px) 150px 1fr 48px">'
                f'<code>{_esc(a0)}</code>'
                f'<span style="color:{_CATCOLOR.get(t0, "#97A3B6")};font-weight:600;font-size:12px">'
                f'{_esc(t0)}</span>'
                f'<div class="bar"><i style="width:{min(100, c0 * 100 // max(1, maxcc))}%;'
                f'background:{_CATCOLOR.get(t0, "#97A3B6")}"></i></div><b>{c0}</b></div>'
                for a0, c0, t0 in cat_actions)
            body_ddb = ('<div class="lbl" style="margin-top:0">' + _L('Ações catalogadas','Catalogued actions') + '</div>'
                        f'<div class="anolist">{crows}</div>') if cat_actions else (
                '<div class="muted-note">' + _L('Nenhuma ação deste principal está no detectionDB (assinatura pura não acenderia — só desvio comportamental).', 'No action of this principal is in the detectionDB (signature alone would not fire — only behavioral deviation).') + '</div>')
            ddb_panel = (
                f'<div class="muted-note"><b style="color:var(--amber)">{ncat}</b> ' + _L(f'de {nacts} ações do baseline estão catalogadas no detectionDB (mapeadas a TTP). Por tática:', f'of {nacts} baseline actions are catalogued in the detectionDB (mapped to a TTP). By tactic:')
                + '</div><div class="chips" style="margin:8px 0 14px">' + tchips + '</div>' + body_ddb)
            tabs.append(("detectionDB", ncat, ddb_panel))

        tabbar = "".join(
            f'<button class="tab{" active" if i == 0 else ""}">{name}'
            f'<span class="cnt">{cnt}</span></button>' for i, (name, cnt, _) in enumerate(tabs))
        panels = "".join(
            f'<div class="panel{" active" if i == 0 else ""}">{panel}</div>'
            for i, (_, _, panel) in enumerate(tabs))
        role_badge = ""
        if r["principal_type"] == "IdentityCenterUser" and permsets:
            ps_list = sorted(permsets.keys())
            role_badge = f'<span class="via">via {_esc(", ".join(ps_list))}</span>'
        detail = (
            f'<div class="meta">{r["event_count"]} ' + _L("eventos","events") + f' · {len(services)} ' + _L("serviços","services") + ' · ' + _L("janela","window") + f' {_esc(r["first_seen"])} → {_esc(r["last_seen"])}</div>'
            f'<div class="tabbar">{tabbar}</div><div class="panels">{panels}</div>')
        ptype = r["principal_type"] or ""
        tcls = {"IAMUser": "tp-iam", "AssumedRole": "tp-role",
                "IdentityCenterUser": "tp-sso"}.get(ptype, "")
        type_pill = f'<span class="tpill {tcls}">{_esc(ptype or "—")}</span>'
        if ncat is not None:
            pct = (ncat * 100 // nacts) if nacts else 0
            ttp_cell = (f'<span class="ttpcell"><span class="tb"><i style="width:{pct}%"></i>'
                        f'</span><b>{ncat}/{nacts}</b></span>')
            ncat_sort = ncat
        else:
            ttp_cell = '<span class="ttpcell"><b style="color:var(--mut)">—</b></span>'
            ncat_sort = -1

        def _num(v):
            return f'<td class="num{" zero" if not v else ""}">{v}</td>'
        rows.append(
            f'<tbody class="pg" data-name="{_esc(r["principal"].lower())}" '
            f'data-type="{_esc(ptype.lower())}" '
            f'data-events="{r["event_count"]}" data-services="{len(services)}" '
            f'data-ips="{len(ips)}" data-regions="{len(regions)}" data-ttp="{ncat_sort}" '
            f'data-actions="{_esc(" ".join(sorted(a.lower() for a in all_acts)))}" '
            f'data-tactics="{_esc(" ".join(sorted(t for t, _ in ptactics)).lower())}">'
            f'<tr class="prow"><td class="pn"><span class="tw">▸</span> '
            f'<b>{_esc(r["principal"])}</b>{type_pill}{role_badge}</td>'
            f'{_num(r["event_count"])}{_num(len(services))}{_num(len(ips))}{_num(len(regions))}'
            f'<td class="num">{ttp_cell}</td></tr>'
            f'<tr class="pdetail"><td colspan="6"><div class="detail">{detail}</div></td></tr>'
            "</tbody>")
    thead = ('<thead><tr>'
             '<th data-k="name">Principal</th>'
             '<th data-k="events" class="num">' + _L('Eventos','Events') + '</th>'
             '<th data-k="services" class="num">' + _L('Serviços','Services') + '</th>'
             '<th data-k="ips" class="num">IPs</th>'
             '<th data-k="regions" class="num">' + _L('Regiões','Regions') + '</th>'
             '<th data-k="ttp" class="num ttpcol">TTP</th></tr></thead>')
    parts.append(
        '<div class="lbl" style="margin-bottom:6px">' + _L(f'Principals ({len(rows)}) · clique numa linha para expandir · clique nos títulos para ordenar', f'Principals ({len(rows)}) · click a row to expand · click a header to sort') + '</div>'
        '<div class="ptools">'
        '<input class="psearch" type="text" placeholder="filtrar principal…" '
        'autocomplete="off" spellcheck="false">'
        '<select class="pfTactic"><option value="">todas as táticas</option>'
        + "".join('<option value="%s">%s</option>' % (_esc(t.lower()), _esc(t)) for t in _all_tacs)
        + '</select>'
        '<input class="pfAction" type="text" placeholder="iam:CreateUser" '
        'autocomplete="off" spellcheck="false">'
        '<span class="pfCount"></span>'
        '<span class="spacer"></span>'
        '<button class="pbtn" data-act="expand">' + _L('expandir todos','expand all') + '</button>'
        '<button class="pbtn" data-act="collapse">' + _L('recolher todos','collapse all') + '</button></div>'
        f'<table class="ptable">{thead}{"".join(rows)}</table>')
    _note_pt = ('Tudo aqui é o "normal" por principal. '
                'Na observação, ação/serviço/IP/país fora deste baseline é DESVIO. '
                '"TTP catalogadas" = ações do baseline que já existem no detectionDB '
                '(por isso assinatura sozinha gera ruído). '
                'Linhas <b>IdentityCenterUser</b> são usuários do AWS Identity Center '
                '(SSO): cada um é um principal próprio, e o rótulo <b>via …</b> '
                'mostra a permission set (role AWSReservedSSO_) por onde ele entrou. '
                'A role continua listada à parte, com a aba "Usuários SSO". '
                'Clique numa linha para expandir; clique num título para ordenar.')
    _note_en = ('Everything here is each principal\'s "normal". '
                'In observation, any action/service/IP/country outside this baseline is DEVIATION. '
                '"Catalogued TTPs" = baseline actions already in the detectionDB '
                '(which is why signatures alone are noisy). '
                '<b>IdentityCenterUser</b> rows are AWS Identity Center (SSO) users: '
                'each is its own principal, and the <b>via …</b> label '
                'shows the permission set (AWSReservedSSO_ role) they came in through. '
                'The role is still listed separately, with the "SSO users" tab. '
                'Click a row to expand; click a header to sort.')
    principals_html = "".join(parts[1:]) + '<div class="note">' + _L(_note_pt, _note_en) + "</div>"
    orph_tab = ""
    orph_panel = ""
    if orphans:
        rws = "".join(
            '<tr><td class="pn"><b>' + _esc(o["principal"]) + '</b>'
            + f'<span class="tpill tp-role">{_esc(o.get("principal_type") or "—")}</span></td>'
            + f'<td class="num">{o.get("n", 0)}</td>'
            + f'<td class="mono">{_esc((o.get("first_seen") or "")[:19])}</td>'
            + f'<td class="mono">{_esc((o.get("last_seen") or "")[:19])}</td></tr>'
            for o in orphans)
        orph_tab = ('<button class="toptab" data-tp="tp-orphans">'
                    + _L("Sem baseline", "No baseline")
                    + f' <span class="tabn">{len(orphans)}</span></button>')
        orph_panel = (
            '<div class="toppanel" id="tp-orphans">'
            '<div class="card"><div class="lbl" style="margin-bottom:10px">'
            + _L(f'{len(orphans)} principals aparecem na trilha mas NÃO existem nesta baseline',
                 f'{len(orphans)} principals appear in the trail but do NOT exist in this baseline')
            + '</div>'
            '<table class="ptable"><thead><tr><th>Principal</th>'
            '<th class="num">' + _L("Eventos", "Events") + '</th>'
            '<th>' + _L("Primeiro visto", "First seen") + '</th>'
            '<th>' + _L("Último visto", "Last seen") + '</th></tr></thead>'
            '<tbody>' + rws + '</tbody></table>'
            '<p style="color:var(--mut);font-size:13px;margin:14px 0 0">'
            + _L("Eles não existiam antes da data de corte, então não há histórico com o que comparar. "
                 "Um principal sem baseline não pode desviar de si mesmo — <b>ser novo já é o sinal</b>.",
                 "They did not exist before the cut date, so there is no history to compare them against. "
                 "A principal with no baseline cannot deviate from itself — <b>being new IS the signal</b>.")
            + '</p></div></div>')
    toptabs = ('<div class="toptabs">'
               '<button class="toptab active" data-tp="tp-principals">Principals</button>'
               + orph_tab
               + '<button class="toptab" data-tp="tp-stats">' + _L("Estatísticas", "Statistics") + "</button></div>")
    body = (parts[0] + toptabs
            + '<div class="toppanel active" id="tp-principals">' + principals_html + "</div>"
            + orph_panel
            + '<div class="toppanel" id="tp-stats">' + _userdb_stats_panel(cards, timehist) + "</div>")
    with open(out, "w", encoding="utf-8") as f:
        f.write(_html_doc("userDB · baseline", sub, body))


# ---------------------------------------------------------------------------
# cloudtrailDB — o que foi ingerido
# ---------------------------------------------------------------------------

def inspect_cloudtraildb(es: EventStore, top: int = 15,
                         geo: Geo | None = None, out: str | None = None, ddb=None) -> None:
    geo = geo or Geo()
    con = es.conn
    n = es.count()
    rng = con.execute("SELECT MIN(event_time), MAX(event_time) FROM events").fetchone()
    accounts = [r[0] for r in con.execute(
        "SELECT DISTINCT account_id FROM events "
        "WHERE account_id IS NOT NULL AND account_id <> '' ORDER BY account_id")]
    print("=== cloudtrailDB — eventos ingeridos ===")
    print(f"  {n} eventos · janela {rng[0]} → {rng[1]}")
    prins = es.list_principals()
    print(f"  {len(prins)} principals distintos\n")

    top_actions = con.execute(
        "SELECT action, COUNT(*) c FROM events GROUP BY action ORDER BY c DESC LIMIT ?",
        (top,)).fetchall()
    print(f"  top {top} ações:")
    for action, c in top_actions:
        print(f"    {action:<40} {c}")

    # possíveis triggers: o que uma ASSINATURA (detectionDB sozinho) acenderia
    trig = None
    if ddb is not None:
        ev = 0
        acts: set[str] = set()
        pset: set[str] = set()
        cat: Counter = Counter()
        for p, action, c in con.execute(
                "SELECT principal, action, COUNT(*) c FROM events GROUP BY principal, action"):
            if ddb.is_suspicious(action):
                ev += c
                acts.add(action)
                pset.add(p)
                cat[ddb.lookup(action).top_finding] += c
        trig = {"catalog": len(ddb), "events": ev, "actions": len(acts),
                "principals": len(pset),
                "by_cat": sorted(cat.items(), key=lambda kv: kv[1], reverse=True)}
        print(f"\n  detectionDB: {len(ddb)} ações catalogadas")
        print(f"  possíveis triggers (assinatura sozinha): {ev} eventos · "
              f"{len(acts)} ações · {len(pset)} principals")
        for c0, e0 in trig["by_cat"][:top]:
            print(f"    {c0:<22} {e0:>7} eventos")

    iprows = con.execute(
        "SELECT source_ip, COUNT(*) c FROM events WHERE source_ip IS NOT NULL "
        "GROUP BY source_ip").fetchall()
    ip_counts = {ip: c for ip, c in iprows}
    origins = geo.summarize(ip_counts)
    print("\n  top países de origem:")
    for code, label, ev, nips in origins[:top]:
        print(f"    {geo.label_for(code, label):<34} {ev:>7} eventos · {nips} IP(s)")

    print(f"\n  top {top} principals (por volume):")
    for r in prins[:top]:
        print(f"    {r['principal']:<40} {r['n']:>7}  {r['first_seen']} → {r['last_seen']}")
    print("\nDica: o baseline (userDB) é construído de uma fatia desta janela; "
          "o restante é a observação que o veredito analisa.")

    if out:
        # país dominante por principal
        pdom: dict[str, tuple[str, str]] = {}
        rows = con.execute(
            "SELECT principal, source_ip, COUNT(*) c FROM events "
            "WHERE source_ip IS NOT NULL GROUP BY principal, source_ip").fetchall()
        acc: dict[str, Counter] = {}
        for p, ip, c in rows:
            acc.setdefault(p, Counter())[geo.country(ip)] += c
        for p, cnt in acc.items():
            pdom[p] = cnt.most_common(1)[0][0]
        import datetime as _dt

        def _pt(s):
            try:
                return _dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
            except Exception:
                return None
        _a, _b = _pt(rng[0]), _pt(rng[1])
        _short = bool(_a and _b and (_b - _a).total_seconds() <= 2 * 86400)
        _cut = 13 if _short else 10   # YYYY-MM-DDTHH (por hora) vs YYYY-MM-DD (por dia)
        timeline = con.execute(
            f"SELECT substr(event_time,1,{_cut}) d, COUNT(*) c FROM events "
            "WHERE event_time IS NOT NULL GROUP BY d ORDER BY d").fetchall()
        _write_cloudtraildb_html(out, n, rng, prins, top_actions, origins, pdom, geo, top, trig, timeline, accounts)
        print(f"[inspect] relatório HTML -> {out}")


_CATCOLOR = {"PrivilegeEscalation": "#F0663A", "Persistence": "#8B7BF0",
             "CredentialAccess": "#F4B740", "Discovery": "#2DD4BF", "Exfiltration": "#e5484d",
             "DefenseEvasion": "#F4B740", "ResourceExposure": "#2DD4BF", "DataAccess": "#F4B740",
             "Execution": "#8B7BF0", "LateralMovement": "#e5484d"}


def _write_cloudtraildb_html(out, n, rng, prins, top_actions, origins, pdom, geo: Geo,
                             top, trig=None, timeline=None, accounts=None) -> None:
    sub = _L(f"janela {_esc(rng[0])} → {_esc(rng[1])}", f"window {_esc(rng[0])} → {_esc(rng[1])}")
    trig_stats = ""
    crows = ""
    trigger_card = ""
    if trig is not None:
        trig_stats = (
            f'<div class="stat"><div class="snum" style="color:var(--amber)">{trig["events"]}</div>'
            '<div class="slab">' + _L('possíveis triggers','possible triggers') + '</div></div>'
            f'<div class="stat"><div class="snum">{trig["catalog"]}</div>'
            '<div class="slab">' + _L('ações no detectionDB','actions in detectionDB') + '</div></div>')
        maxc = trig["by_cat"][0][1] if trig["by_cat"] else 1
        crows = "".join(
            '<div class="ano" style="grid-template-columns:minmax(200px,260px) 1fr 72px">'
            f'<span style="color:{_CATCOLOR.get(c0, "#97A3B6")};font-weight:600">{_esc(c0)}</span>'
            f'<div class="bar"><i style="width:{min(100, e0 * 100 // maxc)}%;'
            f'background:{_CATCOLOR.get(c0, "#97A3B6")}"></i></div><b>{e0}</b></div>'
            for c0, e0 in trig["by_cat"])
        trigger_card = (
            '<div class="card"><div class="lbl" style="margin-top:0">'
            + _L('Possíveis triggers — se uma assinatura (detectionDB) rodasse sozinha',
                 'Possible triggers — if a signature (detectionDB) ran alone')
            + '</div><div class="statrow" style="margin:10px 0 4px">'
            + f'<div class="stat"><div class="snum" style="color:var(--amber)">{trig["events"]}</div>'
            + '<div class="slab">' + _L('eventos acenderiam', 'events would fire') + '</div></div>'
            + f'<div class="stat"><div class="snum">{trig["actions"]}</div>'
            + '<div class="slab">' + _L('ações distintas', 'distinct actions') + '</div></div>'
            + f'<div class="stat"><div class="snum">{trig["principals"]}</div>'
            + '<div class="slab">principals</div></div></div>'
            + '<div class="lbl">'
            + _L("Por tática (MITRE ATT&amp;CK for IaaS)", "By tactic (MITRE ATT&amp;CK for IaaS)")
            + '</div>'
            + f'<div class="anolist">{crows}</div>'
            + '<div class="note">'
            + _L('Este é o volume de RUÍDO da assinatura pura. O veredito exige também DESVIO '
                 'do baseline — por isso o ranking final é muito menor.',
                 'This is the NOISE volume of pure signature. The verdict also requires DEVIATION '
                 'from the baseline — that is why the final ranking is far smaller.')
            + '</div></div>')
    accounts = accounts or []
    if len(accounts) == 1:
        acct_stat = (
            '<div class="stat"><div class="snum" style="font-size:20px;'
            'font-family:ui-monospace,Menlo,monospace">' + _esc(accounts[0]) + '</div>'
            '<div class="slab">' + _L('conta AWS (escopo)', 'AWS account (scope)') + '</div></div>')
    elif len(accounts) > 1:
        acct_stat = (
            '<div class="stat"><div class="snum" style="color:var(--coral)">'
            + str(len(accounts)) + '</div><div class="slab">'
            + _L('CONTAS — escopo misturado!', 'ACCOUNTS — mixed scope!') + '</div></div>')
    else:
        acct_stat = ""
    statrow = (
        '<div class="statrow">'
        f'<div class="stat"><div class="snum" style="color:var(--coral)">{n}</div>'
        '<div class="slab">' + _L('eventos ingeridos','ingested events') + '</div></div>'
        f'<div class="stat"><div class="snum">{len(prins)}</div>'
        '<div class="slab">' + _L('principals distintos','distinct principals') + '</div></div>'
        f'{acct_stat}'
        f'{trig_stats}'
        '<div class="stat wide"><div class="slab">' + _L('janela de observação','observation window') + '</div>'
        '<div style="font-family:ui-monospace,Menlo,monospace;font-size:13px;margin-top:10px">'
        f'{_esc(rng[0])} → {_esc(rng[1])}</div></div></div>')
    maxev = max((ev for *_, ev, _ in origins), default=1)
    orows = "".join(
        '<div class="ano" style="grid-template-columns:minmax(220px,1fr) 1.4fr 70px 60px">'
        f'<span>{_esc(geo.label_for(code, label) or "Desconhecido")}</span>'
        f'<div class="bar"><i style="width:{min(100, ev * 100 // maxev)}%"></i></div>'
        f'<b>{ev}</b><span style="color:var(--mut);text-align:right">{nips} IP</span></div>'
        for code, label, ev, nips in origins[:top])
    maxa = top_actions[0][1] if top_actions else 1
    arows = "".join(
        '<div class="ano" style="grid-template-columns:minmax(220px,360px) 1fr 54px">'
        f'<code>{_esc(a)}</code>'
        f'<div class="bar"><i style="width:{min(100, c * 100 // maxa)}%"></i></div><b>{c}</b></div>'
        for a, c in top_actions)
    prows = "".join(
        f'<tr><td>{_esc(r["principal"])}</td><td>{_esc(r["principal_type"] or "—")}</td>'
        f'<td>{r["n"]}</td><td>{_esc(geo.label_for(*pdom.get(r["principal"], ("??", "—"))) or "Desconhecido")}</td>'
        f'<td class="mono">{_esc(r["first_seen"])} → {_esc(r["last_seen"])}</td></tr>'
        for r in prins[:top])
    tabs = [
        (_L("Ações", "Actions"), len(top_actions), f'<div class="anolist">{arows}</div>'),
        (_L("Países", "Countries"), len(origins),
         '<div class="lbl">' + _L("por volume de eventos", "by event volume") + f'</div><div class="anolist">{orows}</div>'),
        (_L("Principais", "Top principals"), len(prins),
         '<table><thead><tr><th>Principal</th><th>Tipo</th><th>Eventos</th>'
         '<th>Origem dominante</th><th>Janela</th></tr></thead>'
         f'<tbody>{prows}</tbody></table>'),
    ]
    _tac = _bars(trig["by_cat"], colormap=_TACTIC_COLOR) if trig else '<div class="muted-note">—</div>'
    _stats = (
        '<div class="lbl">' + _L("Eventos ao longo do tempo", "Events over time") + '</div>' + _timeline(timeline or [])
        + '<div class="sgrid" style="margin-top:18px">'
        + '<div class="scard"><h4>' + _L("Total por tática", "Total per tactic") + '</h4>' + _tac + "</div>"
        + '<div class="scard"><h4>' + _L("Top principals", "Top principals") + '</h4>'
        + _bars([(r["principal"], r["n"]) for r in prins], "var(--teal)") + "</div>"
        + '<div class="scard"><h4>' + _L("Top ações", "Top actions") + '</h4>'
        + _bars(list(top_actions), "var(--viol)", maxn=15) + "</div>"
        + '<div class="scard"><h4>' + _L("Top origens", "Top origins") + '</h4>'
        + _bars([(lb, ev) for _c, lb, ev, _n in origins], "var(--coral)") + "</div>"
        + "</div>")
    tabs.append((_L("Estatísticas", "Statistics"), len(timeline or []), _stats))
    tabbar = "".join(
        f'<button class="tab{" active" if i == 0 else ""}">{name}'
        f'<span class="cnt">{cnt}</span></button>' for i, (name, cnt, _) in enumerate(tabs))
    panels = "".join(
        f'<div class="panel{" active" if i == 0 else ""}">{panel}</div>'
        for i, (_, _, panel) in enumerate(tabs))
    body = (statrow + trigger_card
            + f'<div class="card"><div class="tabbar">{tabbar}</div>'
            f'<div class="panels">{panels}</div></div>')
    with open(out, "w", encoding="utf-8") as f:
        f.write(_html_doc("cloudtrailDB · ingestão", sub, body))


# ---------------------------------------------------------------------------
# gain — anomalia vs. detectionDB sozinho
# ---------------------------------------------------------------------------

def gain_sets(signature: set[str], behavioral: set[str]) -> dict:
    """Compara o conjunto que a assinatura (detectionDB) acenderia com o que o
    pipeline comportamental confirma. Retorna suppressed/gained/both + redução."""
    suppressed = sorted(signature - behavioral)   # catálogo acende, sem desvio -> ruído
    gained = sorted(behavioral - signature)        # só por anomalia (sem TTP catalogada)
    both = sorted(behavioral & signature)
    base = len(signature) or 1
    return {"suppressed": suppressed, "gained": gained, "both": both,
            "reduction_pct": 100 * len(suppressed) / base}


def compare_gain(es: EventStore, bs: BaselineStore, ddb: DetectionDB,
                 obs_start: str, obs_end: str,
                 exclude_principals=None, exclude_roles=None, top: int = 12) -> None:
    exclude_principals = exclude_principals or []
    exclude_roles = exclude_roles or []

    # 1) ASSINATURA: detectionDB sozinho — todo principal com >=1 ação catalogada
    #    na observação, INDEPENDENTE de ser desvio. É o que um SIEM por regra acende.
    sig_hits: Counter = Counter()
    sig_principals: dict[str, str] = {}
    for row in es.iter_events(start=obs_start, end=obs_end):
        p, ptype, action = row["principal"], row["principal_type"], row["action"]
        if is_excluded(p, ptype, exclude_principals, exclude_roles):
            continue
        if ddb.lookup(action) is not None:
            sig_hits[p] += 1
            sig_principals[p] = ptype
    sig_set = set(sig_principals)

    # 2) PIPELINE COMPORTAMENTAL: desvio E TTP (+ sinais de primeira vez visto)
    verdicts = run_verdict(es, bs, ddb, obs_start=obs_start, obs_end=obs_end,
                           exclude_principals=exclude_principals, exclude_roles=exclude_roles)
    vmap = {v.principal: v for v in verdicts}
    vset = set(vmap)

    suppressed = sorted(sig_set - vset)      # catálogo acende, mas NÃO é desvio -> ruído
    gained = sorted(vset - sig_set)          # só por anomalia (sem TTP do catálogo)
    both = sorted(vset & sig_set)
    summary = gain_sets(sig_set, vset)

    print("=== Ganho de anomalia vs. detectionDB sozinho ===")
    print(f"  janela de observação: {obs_start} → {obs_end}\n")
    print(f"  (1) detectionDB SOZINHO (assinatura) : {len(sig_set)} principals com ação catalogada")
    print(f"  (2) pipeline COMPORTAMENTAL (veredito): {len(vset)} principals (desvio E TTP)\n")

    print(f"  ▸ RUÍDO removido pelo desvio: {len(suppressed)} principals")
    print("     (têm ação catalogada, mas é comportamento NORMAL — já no baseline)")
    for p in suppressed[:top]:
        print(f"       - {p}  ({sig_hits[p]} ações catalogadas, porém sem desvio)")
    if len(suppressed) > top:
        print(f"       … +{len(suppressed) - top}")

    print(f"\n  ▸ GANHO de anomalia: {len(gained)} principals que o catálogo sozinho PERDERIA")
    print("     (acendem por sinal comportamental — ex.: perm nova fora do catálogo, principal novo)")
    for p in gained[:top]:
        v = vmap[p]
        print(f"       + {p}  [{v.risk}] sinais: {', '.join(v.tactics) or '—'}")

    print(f"\n  ▸ Confirmados por ambos: {len(both)} (desvio + TTP catalogada)")
    for p in both[:top]:
        print(f"       = {p}  [{vmap[p].risk}]")

    print(f"\n  Resumo: o desvio cortou {summary['reduction_pct']:.0f}% do que a assinatura "
          f"acenderia ({len(suppressed)}/{len(sig_set)}) e ainda achou {len(gained)} que ela perderia.")


# =====================================================================
# inspect diffdb — o desvio, ANTES do portão de sinal
# =====================================================================
_BRANCH = [
    ("①", "correlacionado", "novo p/ o principal <b>e</b> catalogado no detectionDB",
     "new for the principal <b>and</b> catalogued in the detectionDB",
     "→ candidato ao verdict · com tática", "→ verdict candidate · with tactic", "var(--coral)"),
    ("②", "novel-perm", "mutação de permissão nova, fora do catálogo",
     "new permission mutation, outside the catalog",
     "→ candidato ao verdict · sem tática", "→ verdict candidate · no tactic", "var(--amber)"),
    ("③", "novel-write", "escrita nova, fora do catálogo",
     "new write, outside the catalog",
     "fica no diff · alimenta o desvio (D)", "stays in the diff · feeds deviation (D)", "var(--viol)"),
    ("④", "recon", "leitura nova, fora do catálogo (List/Describe/Get)",
     "new read, outside the catalog (List/Describe/Get)",
     "fica no diff · só contexto", "stays in the diff · context only", "var(--teal)"),
]



def _diffdb_stats_panel(diffs):
    """Aba Statistics do diffDB: funil, distribuição dos ramos, contexto e timeline."""
    from collections import Counter as _C
    branch = _C(); tac = _C(); svc = _C(); thist = _C(); per_dev = []
    for d in diffs:
        branch[_L("① correlacionado", "① matched")] += sum(c for _a, c, _s, _t in d.signal)
        branch[_L("② novel-perm", "② novel-perm")] += sum(c for _a, c in d.novel_perm)
        branch[_L("③ novel-write", "③ novel-write")] += sum(c for _a, c in d.novel_write)
        branch[_L("④ recon", "④ recon")] += sum(c for _a, c in d.recon)
        for _a, c, _sc, t in d.signal:
            tac[t] += c
        n_new = d.obs_event_count - d.known_events
        if n_new:
            per_dev.append((d.principal, n_new))
        for x in d.new_services:
            svc[x] += 1
        for b, c in d.timehist:
            thist[b] += c

    funnel = [
        (_L("principals na observação", "principals in observation"), len(diffs)),
        (_L("com algum desvio", "with any deviation"), sum(1 for d in diffs if d.deviated)),
        (_L("candidatos ao verdict", "verdict candidates"),
         sum(1 for d in diffs if d.verdict_candidate)),
    ]

    def sc(pt, en, inner):
        return '<div class="scard"><h4>' + _L(pt, en) + "</h4>" + inner + "</div>"

    grid = ('<div class="sgrid">'
            + sc("Funil — do desvio ao candidato", "Funnel — from deviation to candidate",
                 _bars(funnel, "var(--coral)", html_labels=True))
            + sc("Eventos por ramo", "Events per branch", _bars(list(branch.items()), "var(--amber)", html_labels=True))
            + sc("Táticas nos correlacionados (①)", "Tactics in matched (①)",
                 _bars(list(tac.items()), colormap=_TACTIC_COLOR))
            + sc("Eventos novos por principal", "New events per principal",
                 _bars(per_dev, "var(--teal)"))
            + sc("Serviços novos (quantos principals)", "New services (how many principals)",
                 _bars(list(svc.items()), "var(--viol)"))
            + "</div>")

    th = sorted(thist.items())
    if not th:
        return grid
    import datetime as _dt
    try:
        lo = _dt.datetime.fromisoformat(th[0][0] + ":00:00+00:00")
        hi = _dt.datetime.fromisoformat(th[-1][0] + ":00:00+00:00")
        if (hi - lo).total_seconds() > 2 * 86400:
            daily = _C()
            for b, c in th:
                daily[b[:10]] += c
            th = sorted(daily.items())
    except Exception:
        pass
    return grid + ('<div class="scard" style="margin-top:20px"><h4>'
                   + _L("Eventos NOVOS ao longo do tempo (só o desvio)",
                        "NEW events over time (deviation only)")
                   + "</h4>" + _timeline(th) + "</div>")


def inspect_diffdb(es: EventStore, bs: BaselineStore, ddb: DetectionDB,
                   obs_start: str | None = None, obs_end: str | None = None,
                   out: str | None = None, top: int = 20,
                   exclude_principals=None, exclude_roles=None,
                   show_sso_roles: bool = False) -> None:
    """Relatório do diffDB: o que é NOVO por principal, nos 4 ramos."""
    diffs = run_diff(es, bs, ddb, obs_start=obs_start, obs_end=obs_end,
                     exclude_principals=exclude_principals, exclude_roles=exclude_roles,
                     show_sso_roles=show_sso_roles)
    n_dev = sum(1 for d in diffs if d.deviated)
    n_cand = sum(1 for d in diffs if d.verdict_candidate)
    n_ev = sum(d.obs_event_count for d in diffs)

    print("=== diffDB — desvio por principal (observação vs baseline) ===")
    print(f"  janela     : {obs_start or '(início)'} → {obs_end or '(fim)'}")
    print(f"  principals : {len(diffs)} · com desvio: {n_dev} · candidatos ao verdict: {n_cand}")
    print(f"  eventos    : {_fmt(n_ev)}\n")
    for d in diffs[:top]:
        mark = "→" if d.verdict_candidate else "·"
        print(f"{mark} {d.principal}  ({d.principal_type})")
        print(f"    {d.obs_event_count} eventos na observação · {d.known_events} já eram do baseline")
        if d.signal:
            print(f"    ① correlacionado: {len(d.signal)} ação(ões) -> "
                  + ", ".join(f"{a}×{c} [{t}]" for a, c, _sc, t in d.signal[:5]))
        if d.novel_perm:
            print(f"    ② novel-perm  : {', '.join(f'{a}×{c}' for a, c in d.novel_perm[:5])}")
        if d.novel_write:
            print(f"    ③ novel-write: {', '.join(f'{a}×{c}' for a, c in d.novel_write[:5])}")
        if d.recon:
            print(f"    ④ recon      : {', '.join(f'{a}×{c}' for a, c in d.recon[:5])}")
        ctx = []
        if d.new_services:
            ctx.append(f"serviços novos: {', '.join(d.new_services[:6])}")
        if d.new_regions:
            ctx.append(f"regiões novas: {', '.join(d.new_regions)}")
        if d.new_ips:
            ctx.append(f"IPs novos: {len(d.new_ips)}")
        if ctx:
            print("    contexto novo: " + " · ".join(ctx))
        if not d.verdict_candidate:
            if d.deviated:
                print("    -> fica no diff: desviou, mas nada casou com o detectionDB.")
            else:
                print("    -> sem desvio: tudo o que fez já estava no baseline.")
        print()
    print("O diffDB não decide: ① e ② seguem para o verdict (etapa 5), que aplica a\n"
          "conjunção e pontua. Desvio sozinho NÃO é ataque.")
    if out:
        _write_diffdb_html(out, diffs, obs_start, obs_end, len(ddb))
        print(f"\n[inspect] relatório HTML -> {out}")


def _write_diffdb_html(out, diffs, obs_start, obs_end, catalog_n) -> None:
    n_dev = sum(1 for d in diffs if d.deviated)
    n_cand = sum(1 for d in diffs if d.verdict_candidate)
    n_ev = sum(d.obs_event_count for d in diffs)
    sub = _L(f"janela de observação {_esc(obs_start or '—')} → {_esc(obs_end or '—')}",
             f"observation window {_esc(obs_start or '—')} → {_esc(obs_end or '—')}")

    parts = ['<div class="statrow">']
    parts.append(f'<div class="stat"><div class="snum" style="color:var(--teal)">{len(diffs)}</div>'
                 '<div class="slab">' + _L("principals analisados", "principals analysed") + "</div></div>")
    parts.append(f'<div class="stat"><div class="snum">{n_dev}</div>'
                 '<div class="slab">' + _L("com algum desvio", "with some deviation") + "</div></div>")
    parts.append(f'<div class="stat"><div class="snum" style="color:var(--coral)">{n_cand}</div>'
                 '<div class="slab">' + _L("candidatos ao verdict", "verdict candidates") + "</div></div>")
    parts.append(f'<div class="stat"><div class="snum" style="color:var(--amber)">{_fmt(n_ev)}</div>'
                 '<div class="slab">' + _L("eventos na observação", "events in observation") + "</div></div>")
    parts.append("</div>")

    # legenda dos 4 ramos
    parts.append('<div class="lbl" style="margin:22px 0 8px">'
                 + _L("Os 4 ramos — todo evento NOVO cai em um deles",
                      "The 4 branches — every NEW event lands in one") + "</div>")
    parts.append('<div class="branches">')
    for num, name, dpt, den, ept, een, color in _BRANCH:
        parts.append(
            f'<div class="branch" style="border-left-color:{color}">'
            f'<div class="bname" style="color:{color}">{num} {_esc(name)}</div>'
            f'<div class="bdesc">{_L(dpt, den)}</div>'
            f'<div class="beff">{_L(ept, een)}</div></div>')
    parts.append("</div>")

    thead = ('<thead><tr><th data-k="name">Principal</th>'
             '<th data-k="events" class="num">' + _L("Eventos", "Events") + "</th>"
             '<th data-k="known" class="num">' + _L("Já no baseline", "In baseline") + "</th>"
             '<th data-k="signal" class="num">' + _L('① correlac.', '① matched') + '</th>'
             '<th data-k="perm" class="num">② perm</th>'
             '<th data-k="write" class="num">③ write</th>'
             '<th data-k="recon" class="num">④ recon</th>'
             '<th data-k="verdict">' + _L("Próxima etapa", "Next stage") + "</th></tr></thead>")

    rows = []
    for d in diffs:
        def _n(v, color=None):
            st = f' style="color:{color}"' if (color and v) else ""
            return f'<td class="num{" zero" if not v else ""}"{st}>{v}</td>'
        badge = ('<span class="pill danger">' + _L("→ vai ao verdict", "→ to the verdict") + "</span>"
                 if d.verdict_candidate else
                 '<span class="pill ok">' + _L("fica no diff", "stays in the diff") + "</span>")
        tpill = f'<span class="tpill">{_esc(d.principal_type or "—")}</span>'
        # Identity Center: mostra de qual permission set o usuário veio, igual ao
        # userDB. Sem isso a pessoa aparece solta e some o vínculo com a origem.
        if d.sso_permsets:
            tpill += f'<span class="via">via {_esc(", ".join(d.sso_permsets))}</span>'
        newp = ('<span class="pill danger" style="margin-left:6px">'
                + _L("principal NOVO", "NEW principal") + "</span>") if d.new_principal else ""

        # detalhe
        det = []
        for label, items, color, fmt in (
            ("① correlacionado (detectionDB)", d.signal, "var(--coral)", "sig"),
            ("② novel-perm", d.novel_perm, "var(--amber)", "kv"),
            ("③ novel-write", d.novel_write, "var(--viol)", "kv"),
            ("④ recon", d.recon, "var(--teal)", "kv"),
        ):
            if not items:
                continue
            det.append(f'<div class="lbl" style="color:{color};margin-top:12px">{label} '
                       f'<span style="color:var(--mut)">({len(items)})</span></div>')
            chips = []
            for it in items[:24]:
                if fmt == "sig":
                    a, c, sc, t = it
                    chips.append(f'<span class="dano"><b>{_esc(a)}</b> ×{c} '
                                 f'<span class="tag" style="background:{_TACTIC_COLOR.get(t, color)}">'
                                 f'{_esc(t)}</span> <span class="sc">{sc:.2f}</span></span>')
                else:
                    a, c = it
                    chips.append(f'<span class="dano"><b>{_esc(a)}</b> ×{c}</span>')
            det.append('<div class="danolist">' + "".join(chips) + "</div>")
        ctx = []
        if d.new_services:
            ctx.append(_L("serviços novos", "new services") + ": " + _esc(", ".join(d.new_services)))
        if d.new_regions:
            ctx.append(_L("regiões novas", "new regions") + ": " + _esc(", ".join(d.new_regions)))
        if d.new_ips:
            ctx.append(_L("IPs novos", "new IPs") + f": {len(d.new_ips)}")
        if ctx:
            det.append('<div class="muted-note" style="margin-top:12px">'
                       + _L("Contexto novo (alimenta o desvio D): ",
                            "New context (feeds deviation D): ") + " · ".join(ctx) + "</div>")
        if not d.verdict_candidate:
            if d.deviated:
                det.append('<div class="muted-note" style="margin-top:10px">'
                           + _L("Desviou, mas nada casou com o detectionDB — então não segue para o "
                                "verdict. Desvio sozinho não é ataque: é exatamente este volume que "
                                "a conjunção descarta.",
                                "It deviated, but nothing matched the detectionDB — so it doesn't go "
                                "to the verdict. Deviation alone isn't an attack: this is exactly the "
                                "volume the conjunction discards.")
                           + "</div>")
            else:
                det.append('<div class="muted-note" style="margin-top:10px">'
                           + _L(f"Sem desvio: os {d.obs_event_count} eventos da observação já estavam "
                                "no baseline deste principal. É o 'normal' se repetindo.",
                                f"No deviation: all {d.obs_event_count} observation events were already "
                                "in this principal's baseline. It's the 'normal' repeating.")
                           + "</div>")
        detail = "".join(det)
        rows.append(
            f'<tbody class="pg" data-name="{_esc(d.principal.lower())}" '
            f'data-events="{d.obs_event_count}" data-known="{d.known_events}" '
            f'data-signal="{len(d.signal)}" data-perm="{len(d.novel_perm)}" '
            f'data-write="{len(d.novel_write)}" data-recon="{len(d.recon)}" '
            f'data-verdict="{1 if d.verdict_candidate else 0}">'
            f'<tr class="prow"><td class="pn"><span class="tw">▸</span> '
            f'<b>{_esc(d.principal)}</b>{tpill}{newp}</td>'
            f'{_n(d.obs_event_count)}{_n(d.known_events)}'
            f'{_n(len(d.signal), "var(--coral)")}{_n(len(d.novel_perm), "var(--amber)")}'
            f'{_n(len(d.novel_write), "var(--viol)")}{_n(len(d.recon), "var(--teal)")}'
            f"<td>{badge}</td></tr>"
            f'<tr class="pdetail"><td colspan="8"><div class="detail">{detail}</div></td></tr>'
            "</tbody>")

    principals_html = ('<div class="lbl" style="margin:26px 0 6px">'
            + _L(f"Principals ({len(diffs)}) · clique numa linha para expandir",
                 f"Principals ({len(diffs)}) · click a row to expand") + "</div>"
            + '<div class="ptools"><input class="psearch" placeholder="filtrar principal…">'
            + '<span class="spacer"></span>'
            + '<button class="pbtn" data-act="expand">' + _L("expandir todos", "expand all") + "</button>"
            + '<button class="pbtn" data-act="collapse">' + _L("recolher todos", "collapse all") + "</button></div>"
            + f'<table class="ptable">{thead}{"".join(rows)}</table>'
            + '<div class="note">'
            + _L("O diffDB responde <b>uma</b> pergunta: o que é NOVO para este principal? "
                 "Ele <b>não decide</b> — apenas isola o desvio e marca o que já casa com o "
                 "detectionDB (etapa 4). Quem aplica a conjunção, pontua e abre o finding é o "
                 "<b>verdict</b> (etapa 5): por isso aqui falamos em <i>candidato</i>. "
                 "O ramo é decidido pelo catálogo primeiro — uma <i>leitura</i> catalogada "
                 "(ex.: <code>ec2:DescribeInstances</code> = Discovery) é ①; ③ e ④ são só o que "
                 "está <b>fora</b> do detectionDB e viram contexto para o componente de desvio (D). "
                 "Repare quantos principals desviaram e mesmo assim <b>não</b> seguem adiante: "
                 "é isso que separa hunting comportamental de assinatura pura.",
                 "The diffDB answers <b>one</b> question: what is NEW for this principal? "
                 "It <b>does not decide</b> — it isolates the deviation and marks what already "
                 "matches the detectionDB (stage 4). Applying the conjunction, scoring and opening "
                 "the finding is the <b>verdict</b>'s job (stage 5): hence <i>candidate</i> here. "
                 "The branch is decided by the catalog first — a catalogued <i>read</i> "
                 "(e.g. <code>ec2:DescribeInstances</code> = Discovery) is ①; ③ and ④ are only what "
                 "falls <b>outside</b> the detectionDB and become context for the deviation (D) "
                 "component. Notice how many principals deviated and still don't move forward: "
                 "that's what separates behavioral hunting from pure signature.")
            + "</div>")
    toptabs = ('<div class="toptabs">'
               '<button class="toptab active" data-tp="tp-diff">' + _L("Desvio", "Deviation") + "</button>"
               '<button class="toptab" data-tp="tp-stats">' + _L("Estatísticas", "Statistics") + "</button></div>")
    body = ("".join(parts) + toptabs
            + '<div class="toppanel active" id="tp-diff">' + principals_html + "</div>"
            + '<div class="toppanel" id="tp-stats">' + _diffdb_stats_panel(diffs) + "</div>")
    with open(out, "w", encoding="utf-8") as f:
        f.write(_html_doc("diffDB · desvio", sub, body))
