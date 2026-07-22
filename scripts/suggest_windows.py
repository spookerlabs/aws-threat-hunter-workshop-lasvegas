#!/usr/bin/env python3
"""Sugere janelas de baseline/observação para um dataset de CloudTrail.

A pergunta que todo mundo faz na segunda-feira é "que janela eu uso?". A resposta
depende dos dados, não de uma regra fixa: um baseline curto demais não aprendeu o
normal (tudo desvia); longo demais engole o ataque (nada desvia).

Este script mede, para vários cortes candidatos:
  - saturação  : o baseline já parou de aprender ações novas?
  - volume     : quantos eventos/principals de cada lado
  - ruído      : quantos eventos uma ASSINATURA sozinha acenderia na observação
  - sinal      : quantos principals desviam e quantos findings a conjunção abre

E recomenda um corte, imprimindo o comando pronto.

Uso:
    python3 scripts/suggest_windows.py --json-file data/live_full.json
    python3 scripts/suggest_windows.py --cloudtraildb out/cloudtraildb.sqlite
    python3 scripts/suggest_windows.py --json-file d.json --start 2026-07-01 --end 2026-07-16
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from awsth.charts import TACTIC_COLOR, esc  # noqa: E402
from awsth.detectiondb import DetectionDB  # noqa: E402
from awsth.diffdb import risk_band, run_diff  # noqa: E402
from awsth.store import BaselineStore, EventStore  # noqa: E402
from awsth.inspect import _L, _html_doc  # noqa: E402
from awsth.verdict import run_verdict  # noqa: E402

_RISK_COLOR = {"Critical": "var(--coral)", "High": "var(--coral)", "Medium": "var(--amber)",
               "Low": "var(--mut)", "Info": "var(--mut)"}

# cortes de baseline testados, como fração do período total
# Vai até 0.92 de propósito: parar em 0.75 escondia justamente a lição — o que
# acontece quando o baseline fica longo demais e passa por cima do ataque. Uma
# ferramenta que só mostra as janelas confortáveis não ensina nada.
FRACTIONS = (0.10, 0.15, 0.20, 0.25, 0.33, 0.50, 0.65, 0.75, 0.85, 0.92)


def _p(s: str) -> dt.datetime:
    """Aceita 'YYYY-MM-DD' ou ISO completo; sempre devolve aware (assume UTC).

    Sem isto, `--start 2026-07-05` vira naive e explode ao comparar com os
    timestamps dos eventos, que vêm com timezone.
    """
    d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _iso(d: dt.datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def _build_id() -> str:
    """Carimbo de versão do relatório.

    Sem isto, olhar um relatório não diz qual código o gerou — e "rodei e não
    parece atualizado" vira adivinhação. Usa o commit do git quando disponível
    (é o que muda a cada correção); cai no __version__ do pacote fora do repo.
    """
    import subprocess
    try:
        out = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=3)
        if out.returncode == 0 and out.stdout.strip():
            dirty = subprocess.run(["git", "-C", ROOT, "status", "--porcelain"],
                                   capture_output=True, text=True, timeout=3)
            suffix = "+local" if dirty.stdout.strip() else ""
            return out.stdout.strip() + suffix
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        from awsth import __version__
        return f"v{__version__}"
    except ImportError:
        return "?"


class C:
    """Cores; desligadas se não for um terminal."""

    on = sys.stdout.isatty()
    B = "\033[1m" if on else ""
    D = "\033[2m" if on else ""
    R = "\033[0m" if on else ""
    G = "\033[38;5;43m" if on else ""
    RED = "\033[38;5;167m" if on else ""
    AMB = "\033[38;5;179m" if on else ""


def load_store(args, tmpdir: str) -> EventStore:
    """Devolve um EventStore pronto — do sqlite dado ou ingerindo o JSON."""
    if args.cloudtraildb:
        if not os.path.exists(args.cloudtraildb):
            sys.exit(f"erro: cloudtrailDB não encontrado: {args.cloudtraildb}")
        return EventStore(args.cloudtraildb)

    from awsth.sources.base import build_source
    from awsth.timerange import TimeRange

    if not os.path.exists(args.json_file):
        sys.exit(f"erro: JSON não encontrado: {args.json_file}")
    es = EventStore(os.path.join(tmpdir, "ct.sqlite"))
    es.add(build_source("json", path=args.json_file).fetch(TimeRange.resolve()))
    return es


def saturation(es: EventStore, lo: dt.datetime, hi: dt.datetime) -> list[tuple]:
    """Quantos PARES principal-ação o baseline conhece a cada dia que passa.

    O par (quem, o quê) é a unidade certa porque o baseline é por principal:
    saber que s3:GetObject acontece na conta não ensina nada — saber que a ALICE
    faz s3:GetObject é o que permite dizer que o DAVE fazendo isso é novo.

    Quando a curva achata, o baseline amadureceu: esticar mais não ensina nada
    novo, só dá mais chance de engolir o ataque.
    """
    total_days = max((hi - lo).days, 1)
    steps = min(total_days, 14)
    rows = []
    seen: set[str] = set()
    prev = 0
    for i in range(1, steps + 1):
        cut = lo + (hi - lo) * (i / steps)
        seen = {
            f"{e['principal']}|{e['action']}"
            for e in es.iter_events(end=cut.isoformat())
        }
        rows.append((cut, len(seen), len(seen) - prev))
        prev = len(seen)
    return rows


def evaluate(es: EventStore, ddb: DetectionDB, lo, cut, hi, tmpdir: str) -> dict:
    """Mede um corte candidato ponta a ponta."""
    path = os.path.join(tmpdir, f"ud_{cut:%Y%m%d%H%M}.sqlite")
    if os.path.exists(path):
        os.remove(path)
    bs = BaselineStore(path)
    st = bs.build_from_events(es.iter_events(start=lo.isoformat(), end=cut.isoformat()))

    base = {r["principal"]: set(bs.known_actions(r["principal"])) for r in bs.principals()}
    obs_events = obs_trig = obs_new = 0
    obs_principals: set[str] = set()
    obs_first = obs_last = None
    for e in es.iter_events(start=cut.isoformat(), end=hi.isoformat()):
        obs_events += 1
        obs_principals.add(e["principal"])
        # span REAL da observação: 1o e último evento que de fato existe aqui
        t = e["event_time"]
        if t:
            if obs_first is None or t < obs_first:
                obs_first = t
            if obs_last is None or t > obs_last:
                obs_last = t
        if ddb.lookup(e["action"]):
            obs_trig += 1
        if e["action"] not in base.get(e["principal"], set()):
            obs_new += 1

    # span REAL do baseline: MIN/MAX barato (há índice em event_time)
    base_first = base_last = None
    for e in es.iter_events(start=lo.isoformat(), end=cut.isoformat()):
        t = e["event_time"]
        if t:
            if base_first is None or t < base_first:
                base_first = t
            if base_last is None or t > base_last:
                base_last = t

    diffs = run_diff(es, bs, ddb, obs_start=cut.isoformat(), obs_end=hi.isoformat())
    verdicts = run_verdict(es, bs, ddb, obs_start=cut.isoformat(), obs_end=hi.isoformat())
    bs.close()

    def _span_hours(a, b):
        if not a or not b:
            return 0.0
        try:
            da = dt.datetime.fromisoformat(a.replace("Z", "+00:00"))
            db = dt.datetime.fromisoformat(b.replace("Z", "+00:00"))
            return max(0.0, (db - da).total_seconds() / 3600)
        except ValueError:
            return 0.0

    return {
        "cut": cut,
        "base_events": st["events"],
        "base_principals": st["principals"],
        "base_actions": st["actions"],
        "obs_events": obs_events,
        "obs_principals": len(obs_principals),
        "obs_trig": obs_trig,
        "obs_new": obs_new,
        # duração da JANELA (o que você configurou) e span REAL dos eventos
        # (do 1o ao último que existe). Diferença grande = lacunas de log.
        "base_window_h": max(0.0, (cut - lo).total_seconds() / 3600),
        "obs_window_h": max(0.0, (hi - cut).total_seconds() / 3600),
        "base_span_h": _span_hours(base_first, base_last),
        "obs_span_h": _span_hours(obs_first, obs_last),
        "deviated": sum(1 for d in diffs if d.deviated),
        "findings": len(verdicts),
        "top": max((v.signal_score for v in verdicts), default=0.0),
        "worst": verdicts[0].principal if verdicts else "",
        # QUEM disparou. É isto que decide a janela — não uma nota minha.
        "verdicts": [{
            "principal": v.principal,
            "type": v.principal_type,
            "score": v.signal_score,
            "risk": v.risk,
            "tactics": list(v.tactics),
            "actions": [a.action for a in v.anomalous_actions[:6]],
            "n_actions": len(v.anomalous_actions),
            "new_principal": v.new_principal,
            # QUANDO a atividade anômala aconteceu. Sem isto é impossível saber
            # por que dois cortes veem o mesmo: se o ataque é depois dos dois, os
            # dois enxergam igual — e isso é correto, não bug.
            "first": min((a.first_seen for a in v.anomalous_actions), default=""),
            "last": max((a.last_seen for a in v.anomalous_actions), default=""),
        } for v in verdicts],
    }


def noise_cut(r: dict):
    """Quanto do ruído de assinatura o baseline corta — e quando NÃO dizer isso.

    Armadilha: uma janela que não acha nada corta 100%. O número cru faria a
    janela cega liderar a coluna, que é o oposto do que ele significa. Sem
    finding, não há corte a comemorar: devolve None.
    """
    if not r["obs_trig"] or not r["findings"]:
        return None
    return 100 * (1 - r["findings"] / r["obs_trig"])


def window_note(r: dict, sat_cut) -> list:
    """Observações sobre a janela — fatos, não veredito.

    A versão anterior dava nota e escolhia uma janela "sugerida", chamando as
    outras de "baseline envenenado". Duas coisas erradas: (a) crescimento de
    vocabulário não é ataque — pode ser deploy, time novo, fim de trimestre, e aí
    o baseline DEVE aprender aquilo; eu afirmava malícia sem evidência; e (b) o
    workshop inteiro diz que a ferramenta não decide, ela mostra. Quem decide a
    janela são os findings, que agora ficam visíveis em cada linha.
    """
    notes = []
    if r["base_events"] == 0 or r["obs_events"] == 0:
        notes.append(_L("janela vazia de um dos lados", "one side of the window is empty"))
        return notes
    if sat_cut and r["cut"] >= sat_cut:
        notes.append(_L("baseline saturado", "baseline saturated"))
    else:
        notes.append(_L("baseline ainda aprendendo", "baseline still learning"))
    if r["obs_events"] < 0.05 * (r["base_events"] + r["obs_events"]):
        notes.append(_L("observação curta demais p/ caçar",
                        "observation too short to hunt in"))
    return notes


# ---------------------------------------------------------------- HTML ------
_EXTRA_CSS = """
.wt{width:100%;border-collapse:collapse;font-size:13px}
.wt th{text-align:right;font-size:11px;text-transform:uppercase;letter-spacing:.04em;
  color:var(--mut);font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line)}
.wt th:first-child{text-align:left}
.wt tbody.wg+tbody.wg .wrow>td{border-top:1px solid var(--line)}
.wrow>td{padding:9px 10px;text-align:right;font-variant-numeric:tabular-nums}
.pct{color:var(--mut);font-size:10px;margin-left:5px;font-weight:400}
.dur b{font-weight:600;white-space:nowrap}
.dur .pct{margin-left:4px}
.cut b{color:var(--teal)}
.nocut{color:var(--mut);font-size:10.5px;font-style:italic}
.wrow>td:first-child{text-align:left;font-family:ui-monospace,Menlo,monospace}
.wrow{cursor:pointer}.wrow:hover{background:var(--panel)}
.pill{display:inline-block;padding:1px 7px;border-radius:99px;font-size:10px;font-weight:700;
  letter-spacing:.03em;text-transform:uppercase}
.pill.best{background:var(--teal);color:#04201c}
.pill.warn{background:var(--amber);color:#2a1d00}
.det{display:none}.wg.open .det{display:table-row}
.det>td{padding:0 10px 16px;background:var(--panel)}
.tabs{display:flex;gap:4px;margin:12px 0 10px}
.tabs button{border:1px solid var(--line);background:transparent;color:var(--mut);
  border-radius:99px;padding:4px 13px;font-size:11.5px;font-weight:600;cursor:pointer;
  font-family:inherit;letter-spacing:.02em}
.tabs button.on{background:var(--teal);color:#04201c;border-color:var(--teal)}
.tp{display:none}
.tp.on{display:block}
.ft{width:100%;border-collapse:collapse;font-size:12px}
.ft th{text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:.04em;
  color:var(--mut);font-weight:600;padding:5px 8px;border-bottom:1px solid var(--line)}
.ft td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.ft tr:last-child td{border-bottom:0}
.fp{font-family:ui-monospace,Menlo,monospace;color:var(--txt);white-space:nowrap}
.ftype{display:block;font-size:9.5px;color:var(--mut);text-transform:uppercase;
  letter-spacing:.04em;margin-top:2px}
.fs{white-space:nowrap;font-variant-numeric:tabular-nums}
.fs b{font-size:14px}
.fr{display:block;font-size:9.5px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.tac{display:inline-block;padding:1px 6px;border-radius:99px;font-size:9.5px;font-weight:700;
  margin:0 3px 3px 0;letter-spacing:.02em}
.fa{font-family:ui-monospace,Menlo,monospace;font-size:11px;color:var(--mut);line-height:1.6}
.fw{font-family:ui-monospace,Menlo,monospace;font-size:11px;white-space:nowrap}
.fw b{color:var(--txt);font-weight:600}
.fh{display:block;font-size:10px;color:var(--mut)}
.more{color:var(--teal);font-weight:700}
.nofind{color:var(--mut);font-size:12.5px;margin:12px 0 0;line-height:1.6}
.why{color:var(--mut);font-size:12px;margin:10px 0 12px}
pre.cmd{margin:0;background:var(--code);border:1px solid var(--line);border-radius:8px;
  padding:12px 14px;overflow-x:auto;font-family:ui-monospace,Menlo,monospace;font-size:11.5px;
  line-height:1.65;color:var(--txt)}
pre.cmd .c{color:var(--mut)}
pre.cmd .f{color:var(--teal)}
/* 132px: 'AAAA-MM-DD HH:MM' em mono 12px mede ~116px. Com 112 quebrava em duas
   linhas e cada barra ficava com 37px de altura. nowrap p/ nunca mais quebrar. */
.satrow{display:grid;grid-template-columns:132px 1fr 130px;align-items:center;gap:9px;
  font-size:12px;padding:1px 0}
.satlab{font-family:ui-monospace,Menlo,monospace;color:var(--mut);white-space:nowrap}
.sattrack{background:var(--panel);border-radius:5px;height:11px;overflow:hidden}
.satfill{display:block;height:100%;border-radius:5px;background:var(--teal)}
.satfill.up{background:var(--coral)}
.satval{text-align:right;color:var(--mut);font-variant-numeric:tabular-nums}
.stamp{margin:16px 0 0;font-size:11px;color:var(--mut);font-family:ui-monospace,Menlo,monospace;
  text-align:right}
.stamp code{background:var(--code);padding:1px 5px;border-radius:4px}
.expl{margin:0 0 14px;font-size:12.5px;color:var(--mut);line-height:1.6;max-width:96ch}
.expl code{background:var(--code);padding:1px 5px;border-radius:4px;font-size:11.5px}
.expl b{color:var(--txt)}
.note{border-left:3px solid var(--coral);padding:9px 12px;background:var(--panel);
  border-radius:0 8px 8px 0;margin:12px 0 0;font-size:12.5px}
.kv{display:flex;gap:26px;flex-wrap:wrap;margin:8px 0 0}
.kv div{font-size:12px;color:var(--mut)}
.kv b{display:block;font-size:19px;color:var(--txt);font-variant-numeric:tabular-nums}
"""

_EXTRA_JS = """<script>
document.addEventListener('click',function(e){
  var t=e.target.closest('.tabs button');
  if(t){ var box=t.closest('.det');
    box.querySelectorAll('.tabs button').forEach(function(b){b.classList.toggle('on',b===t)});
    box.querySelectorAll('.tp').forEach(function(p){p.classList.toggle('on',p.dataset.tp===t.dataset.tp)});
    return; }
  var r=e.target.closest('.wrow'); if(!r) return;
  r.parentElement.classList.toggle('open');
});
</script>"""


def _cmds(lo, cut, hi, src_flag: str, ct: str, ud: str) -> str:
    """A sequência completa desta janela, pronta p/ colar.

    Os 6 passos do walkthrough: cada estágio constrói e depois RENDERIZA seu
    relatório. Construir o banco sem abrir o relatório não ensina nada — o
    relatório é o produto.

    `src_flag` já traz o --source: o awsth cloudtraildb o exige, e um comando que
    não roda quando copiado é pior que comando nenhum.
    """
    L, C_, H = _iso(lo), _iso(cut), _iso(hi)
    ddb = "detections/detections_clean.csv"
    steps = [
        (_L("# 1 · cloudtrailDB — ingerir e normalizar",
            "# 1 · cloudtrailDB — ingest & normalize"),
         f"awsth cloudtraildb --db {ct} {src_flag} \\\n     --start {L} --end {H}"),
        (_L("# 2 · cloudtrailDB — o relatório: o ruído cru",
            "# 2 · cloudtrailDB — the report: the raw noise"),
         f"awsth inspect cloudtraildb --cloudtraildb {ct} \\\n"
         f"     --detectiondb {ddb} --out 1-cloudtraildb.html"),
        (_L("# 3 · userDB — aprender o normal de cada principal",
            "# 3 · userDB — learn each principal's normal"),
         f"awsth userdb --db {ud} --from-cloudtraildb {ct} \\\n     --start {L} --end {C_}"),
        (_L("# 4 · userDB — o relatório: repare na coluna de TTP",
            "# 4 · userDB — the report: look at the TTP column"),
         f"awsth inspect userdb --userdb {ud} \\\n"
         f"     --detectiondb {ddb} --top 20 --out 2-userdb.html"),
        (_L("# 5 · diffDB — isolar o desvio (não decide: produz candidatos)",
            "# 5 · diffDB — isolate the deviation (it doesn't decide: it yields candidates)"),
         f"awsth inspect diffdb --cloudtraildb {ct} --userdb {ud} \\\n"
         f"     --detectiondb {ddb} \\\n"
         f"     --obs-start {C_} --obs-end {H} --out 3-diffdb.html"),
        (_L("# 6 · verdict — a conjunção: desvio E TTP",
            "# 6 · verdict — the conjunction: deviation AND TTP"),
         f"awsth verdict --cloudtraildb {ct} --userdb {ud} \\\n"
         f"     --detectiondb {ddb} \\\n"
         f"     --obs-start {C_} --obs-end {H} --out 4-verdict.html"),
    ]
    out = []
    for comment, cmd in steps:
        if out:
            out.append("")
        out.append(f'<span class="c">{comment}</span>')   # _L() já é HTML: não escapar
        out.append(f'<span class="f">{esc(cmd)}</span>')
    return '<pre class="cmd">' + "\n".join(out) + "</pre>"



def _when(v: dict) -> str:
    """Janela da atividade anômala — responde 'por que este corte vê e o outro não'."""
    if not v.get("first"):
        return '<span class="nocut">—</span>'
    f_, l_ = v["first"][:16].replace("T", " "), v["last"][:16].replace("T", " ")
    if f_[:10] == l_[:10]:                       # mesmo dia: não repete a data
        return f'<b>{esc(f_[:10])}</b><span class="fh">{esc(f_[11:])} → {esc(l_[11:])}</span>'
    return f'<b>{esc(f_)}</b><span class="fh">→ {esc(l_)}</span>'


def _dur(hours: float) -> str:
    """Formata duração legível: min < 1h, h < 48h, senão dias."""
    if hours < 1:
        return f"{hours * 60:.0f} min"
    if hours < 48:
        return f"{hours:.0f} h"
    return f"{hours / 24:.1f} d"


def _dur_cell(span_h: float, window_h: float) -> str:
    """Span real como número principal; se difere muito da janela, mostra o gap.

    Um baseline com janela de 6 dias mas span de 2 dias é fraco disfarçado — o
    subtexto '(de 6.0 d)' torna isso visível.
    """
    main = _dur(span_h)
    # só mostra a janela se o span cobre menos de ~90% dela (há lacuna real)
    if window_h > 0 and span_h < 0.9 * window_h:
        return f'<b>{esc(main)}</b><span class="pct">de {esc(_dur(window_h))}</span>'
    return f'<b>{esc(main)}</b>'


def _cut_cell(r: dict) -> str:
    pct = noise_cut(r)
    if pct is None:
        # sem finding não existe corte: 100% aqui significa cegueira, não mérito
        return f'<span class="nocut">{_L("nada achado", "nothing found")}</span>'
    return f'<b>{pct:.2f}%</b>'


def _findings_panel(r: dict) -> str:
    """QUEM disparou nesta janela. É o que decide o timeframe."""
    if not r["verdicts"]:
        return ('<p class="nofind">'
                + _L("Nenhum finding com este corte. Ou não há o que caçar na observação, "
                     "ou o baseline já absorveu o que havia — compare com os cortes mais curtos.",
                     "No findings at this cut. Either there's nothing to hunt in the observation, "
                     "or the baseline already absorbed it — compare with the shorter cuts.")
                + "</p>")
    out = ['<table class="ft"><thead><tr>'
           f'<th>{_L("Principal", "Principal")}</th>'
           f'<th>{_L("Score", "Score")}</th>'
           f'<th>{_L("Quando", "When")}</th>'
           f'<th>{_L("Táticas", "Tactics")}</th>'
           f'<th>{_L("Ações anômalas", "Anomalous actions")}</th>'
           '</tr></thead><tbody>']
    for v in r["verdicts"]:
        chips = "".join(
            f'<span class="tac" style="background:{TACTIC_COLOR.get(t, "#6E7B79")}22;'
            f'color:{TACTIC_COLOR.get(t, "#6E7B79")}">{esc(t)}</span>' for t in v["tactics"])
        acts = ", ".join(v["actions"])
        if v["n_actions"] > len(v["actions"]):
            acts += f' <span class="more">+{v["n_actions"] - len(v["actions"])}</span>'
        newp = (f' <span class="pill warn">{_L("principal novo", "new principal")}</span>'
                if v["new_principal"] else "")
        out.append(
            f'<tr><td class="fp">{esc(v["principal"])}{newp}'
            f'<span class="ftype">{esc(v["type"])}</span></td>'
            f'<td class="fs"><b style="color:{_RISK_COLOR.get(v["risk"], "var(--mut)")}">'
            f'{v["score"]:.2f}</b><span class="fr">{esc(v["risk"])}</span></td>'
            f'<td class="fw">{_when(v)}</td>'
            f'<td>{chips}</td><td class="fa">{acts}</td></tr>')
    out.append("</tbody></table>")
    return "".join(out)


def render_html(meta: dict, sat: list, rows: list, lo, hi, src_flag: str) -> str:
    n_ev, n_pr, trig = meta["events"], meta["principals"], meta["trig"]
    days = meta["days"]

    head = (
        f'<div class="kv">'
        f'<div>{_L("Período", "Period")}<b>{days:.1f} {_L("dias", "days")}</b></div>'
        f'<div>{_L("Eventos", "Events")}<b>{n_ev:,}</b></div>'
        f'<div>{_L("Principals", "Principals")}<b>{n_pr}</b></div>'
        f'<div>{_L("Assinatura sozinha acenderia", "A signature alone would fire on")}'
        f'<b style="color:var(--amber)">{trig:,}</b></div>'
        f'</div>'
    )

    # --- saturação ---
    mx = max(r[1] for r in sat) or 1
    sat_html = []
    for i, (cut, total, new) in enumerate(sat):
        up = new >= max(3, 0.005 * mx) and cut > (meta.get("sat_cut") or hi)
        # A primeira barra não tem "novos": ela É o conjunto inicial. Mostrar
        # "+735" ali sugeria uma explosão no primeiro dia que não existe.
        delta = (f'<b style="color:var(--mut)">{_L("início", "start")}</b>' if i == 0
                 else f'<b style="color:{"var(--coral)" if up else "var(--mut)"}">+{new}</b>')
        sat_html.append(
            f'<div class="satrow"><span class="satlab">{cut:%Y-%m-%d %H:%M}</span>'
            f'<span class="sattrack"><span class="satfill{" up" if up else ""}" '
            f'style="width:{100*total/mx:.1f}%"></span></span>'
            f'<span class="satval">{total} {delta}</span></div>'
        )
    sat_note = ""
    if meta.get("sat_cut"):
        sat_note += (f'<div class="note">{_L("O baseline satura em", "The baseline saturates at")} '
                     f'<b>{meta["sat_cut"]:%Y-%m-%d %H:%M}</b>. '
                     f'{_L("Esticar além disso não ensina nada novo — só dá mais chance de engolir o ataque.", "Stretching past it teaches nothing new — it only gives the attack more chance to be swallowed.")}</div>')
    if meta.get("spike"):
        sp = ", ".join(f"{c:%m-%d}(+{n})" for c, n in meta["spike"][-3:])
        sat_note += (f'<div class="note">{_L("Depois de achatar, a curva volta a subir em", "After flattening, the curve climbs again at")} '
                     f'<b>{esc(sp)}</b>. '
                     f'{_L("Alguém passou a fazer o que nunca fazia — costuma ser exatamente o que você procura.", "Someone started doing what they never did — usually exactly what you are looking for.")}</div>')

    # --- candidatos ---
    trs = []
    for r in rows:
        note = " · ".join(r["note"])
        tab_f = _L("Findings", "Findings")
        tab_c = _L("Comandos", "Commands")
        # % do total de eventos que cada lado cobre (as duas somam ~100%):
        # mostra ONDE o corte divide o período, não só o valor absoluto.
        total_ev = r["base_events"] + r["obs_events"]
        base_pct = 100 * r["base_events"] / total_ev if total_ev else 0
        obs_pct = 100 * r["obs_events"] / total_ev if total_ev else 0
        trs.append(
            f'<tbody class="wg">'
            f'<tr class="wrow"><td>▸ {r["cut"]:%Y-%m-%d %H:%M}</td>'
            f'<td>{r["base_events"]:,}<span class="pct">{base_pct:.0f}%</span></td>'
            f'<td class="dur">{_dur_cell(r["base_span_h"], r["base_window_h"])}</td>'
            f'<td>{r["base_principals"]}</td>'
            f'<td>{r["obs_events"]:,}<span class="pct">{obs_pct:.0f}%</span></td>'
            f'<td class="dur">{_dur_cell(r["obs_span_h"], r["obs_window_h"])}</td>'
            f'<td>{r["obs_principals"]}</td>'
            f'<td style="color:var(--amber)">{r["obs_trig"]:,}</td>'
            f'<td>{r["deviated"]}</td>'
            f'<td style="color:{"var(--coral)" if r["findings"] else "var(--mut)"}">{r["findings"]}</td>'
            f'<td class="cut">{_cut_cell(r)}</td>'
            f'<td>{r["top"]:.2f}</td></tr>'
            f'<tr class="det"><td colspan="12">'
            f'<div class="why">{note}</div>'
            f'<div class="tabs"><button class="on" data-tp="f">{tab_f} ({r["findings"]})</button>'
            f'<button data-tp="c">{tab_c}</button></div>'
            f'<div class="tp on" data-tp="f">{_findings_panel(r)}</div>'
            f'<div class="tp" data-tp="c">'
            f'{_cmds(lo, r["cut"], hi, src_flag, "out/cloudtraildb.sqlite", "out/userdb.sqlite")}'
            f'</div></td></tr></tbody>'
        )

    # Sem title=: o atributo é texto puro e o _L() são spans — _strip() colava
    # PT e EN numa frase só. A legenda acima da tabela já explica cada coluna.
    tbl = (
        f'<table class="wt"><thead><tr>'
        f'<th>{_L("Corte do baseline", "Baseline cut")}</th>'
        f'<th>{_L("Baseline ev. · %", "Baseline ev. · %")}</th>'
        f'<th>{_L("Duração", "Span")}</th><th>{_L("Princ.", "Princ.")}</th>'
        f'<th>{_L("Observ. ev. · %", "Obs. ev. · %")}</th>'
        f'<th>{_L("Duração", "Span")}</th><th>{_L("Princ.", "Princ.")}</th>'
        f'<th>{_L("Assinatura sozinha", "Signature alone")}</th>'
        f'<th>{_L("Desviaram", "Deviated")}</th>'
        f'<th>{_L("Findings", "Findings")}</th>'
        f'<th>{_L("Ruído cortado", "Noise cut")}</th>'
        f'<th>{_L("Maior", "Top")}</th>'
        f'</tr></thead>{"".join(trs)}</table>'
    )

    # Strings fora da f-string: Python 3.11 não aceita backslash dentro delas.
    h_sat = _L("Saturação do baseline — quando o 'normal' para de crescer",
               "Baseline saturation — when 'normal' stops growing")
    sat_expl = (
        '<p class="expl">'
        + _L("Cada barra conta os <b>pares principal-ação</b> que o baseline já viu até ali — "
             "<code>alice → s3:GetObject</code> é um par. É a unidade certa porque o baseline é "
             "<b>por principal</b>: saber que <code>s3:GetObject</code> acontece na conta não "
             "ensina nada; saber que a <b>alice</b> faz isso é o que permite dizer que o "
             "<b>dave</b> fazendo o mesmo é novo.",
             "Each bar counts the <b>principal-action pairs</b> the baseline has seen so far — "
             "<code>alice → s3:GetObject</code> is one pair. It's the right unit because the "
             "baseline is <b>per principal</b>: knowing <code>s3:GetObject</code> happens in the "
             "account teaches you nothing; knowing that <b>alice</b> does it is what lets you say "
             "<b>dave</b> doing the same is new.")
        + "</p>"
    )
    h_cand = _L("Janelas candidatas — clique numa linha para os comandos",
                "Candidate windows — click a row for the commands")
    cand_expl = (
        '<p class="expl">'
        + _L("<b>Assinatura sozinha</b> = eventos da observação cuja ação está no detectionDB — "
             "o que um alerta por catálogo acenderia. <b>Não</b> é o tamanho do detectionDB "
             "(fixo) nem findings. <b>Desviaram</b> = principals que fizeram algo novo para eles. "
             "<b>Findings</b> = o que a conjunção abre: desviou <b>E</b> casou com TTP. "
             "<b>Ruído cortado</b> = a distância entre os dois, em porcentagem — uma janela que "
             "não acha nada cortaria 100%, então ela mostra <i>nada achado</i>: isso é cegueira, "
             "não mérito.",
             "<b>Signature alone</b> = observation events whose action is in the detectionDB — "
             "what a catalog-only alert would fire on. It is <b>not</b> the detectionDB size "
             "(fixed) nor findings. <b>Deviated</b> = principals that did something new for them. "
             "<b>Findings</b> = what the conjunction opens: deviated <b>AND</b> matched a TTP. "
             "<b>Noise cut</b> = the gap between the two, as a percentage — a window that finds "
             "nothing would cut 100%, so it shows <i>nothing found</i> instead: that is blindness, "
             "not merit.")
        + "</p>"
    )
    sat_body = "".join(sat_html)
    body = (
        f'<style>{_EXTRA_CSS}</style>'
        f'<section class="scard">{head}</section>'
        f'<section class="scard" style="margin-top:18px"><h4>{h_sat}</h4>'
        f'{sat_expl}{sat_body}{sat_note}</section>'
        f'<section class="scard" style="margin-top:18px"><h4>{h_cand}</h4>'
        f'{cand_expl}{tbl}</section>'
        f'{_EXTRA_JS}'
    )
    stamp = (
        f'<p class="stamp">{_L("Gerado por", "Generated by")} '
        f'<code>suggest_windows.py</code> · <b>{esc(_build_id())}</b> · '
        f'{esc(dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))}</p>'
    )
    body = body + stamp
    sub = (f'{_L("Período", "Period")} {esc(_iso(lo))} → {esc(_iso(hi))} · '
           f'{_L("clique numa janela para ver a sequência completa", "click a window for the full command sequence")}')
    return _html_doc(_L("Planejador de janelas", "Window planner"), sub, body)


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Sugere janelas de baseline/observação a partir de um dataset.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Uso:")[-1],
    )
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--json-file", help="Export CloudTrail em JSON.")
    src.add_argument("--cloudtraildb", help="cloudtrailDB SQLite já ingerido.")
    ap.add_argument("--detectiondb", default=os.path.join(ROOT, "detections", "detections_clean.csv"))
    ap.add_argument("--start", help="Limita o período (default: início dos dados).")
    ap.add_argument("--end", help="Limita o período (default: fim dos dados).")
    ap.add_argument("--top", type=int, default=8, help="Quantos candidatos mostrar.")
    ap.add_argument("--out", help="Escrever relatório HTML (bilíngue PT-BR/EN).")
    a = ap.parse_args()

    if not os.path.exists(a.detectiondb):
        sys.exit(f"erro: detectionDB não encontrado: {a.detectiondb}")
    ddb = DetectionDB.load(a.detectiondb)

    with tempfile.TemporaryDirectory() as tmp:
        es = load_store(a, tmp)
        times = [e["event_time"] for e in es.iter_events()]
        if not times:
            sys.exit("erro: o dataset não tem eventos.")
        lo, hi = _p(min(times)), _p(max(times))
        if a.start:
            lo = max(lo, _p(a.start))
        if a.end:
            hi = min(hi, _p(a.end))
        hi = hi + dt.timedelta(minutes=1)
        days = (hi - lo).total_seconds() / 86400

        # As contagens têm que respeitar --start/--end: antes eu somava o arquivo
        # inteiro e o "volume" contradizia o "período" logo acima.
        n_ev = 0
        principals: set[str] = set()
        trig_all = 0
        for e in es.iter_events(start=lo.isoformat(), end=hi.isoformat()):
            n_ev += 1
            principals.add(e["principal"])
            if ddb.lookup(e["action"]):
                trig_all += 1
        if n_ev == 0:
            sys.exit("erro: nenhum evento no período pedido.")
        print(f"\n{C.B}window planner{C.R} {C.D}· build {_build_id()}{C.R}")
        print(f"\n{C.B}dataset{C.R}")
        print(f"  período   {_iso(lo)}  ->  {_iso(hi)}   ({days:.1f} dias)")
        print(f"  volume    {_fmt(n_ev)} eventos · {len(principals)} principals")
        print(f"  {C.AMB}uma assinatura sozinha acenderia em {_fmt(trig_all)} eventos{C.R}"
              f" ({100*trig_all/n_ev:.1f}%)")

        # ---- saturação --------------------------------------------------
        print(f"\n{C.B}saturação do baseline{C.R} {C.D}— quando o 'normal' para de crescer{C.R}")
        print(f"{C.D}  conta PARES principal-ação (alice → s3:GetObject = 1 par): o baseline é"
              f" por principal,{C.R}")
        print(f"{C.D}  então o que importa não é a ação existir na conta, é QUEM a faz.{C.R}")
        sat = saturation(es, lo, hi)
        mx = max(r[1] for r in sat) or 1
        sat_cut = None
        spike = []
        for i, (cut, total, new) in enumerate(sat):
            bar = "█" * max(1, round(24 * total / mx))
            flat = new <= max(2, 0.01 * mx)
            if flat and sat_cut is None:
                sat_cut = cut
            mark = f"  {C.G}<- satura aqui{C.R}" if (flat and sat_cut == cut) else ""
            d = f"{C.D}(início){C.R}" if i == 0 else f"{C.D}(+{new}){C.R}"
            print(f"  {cut:%m-%d %H:%M}  {bar:<24} {total:5} pares  {d}{mark}")
        if sat_cut is None:
            print(f"  {C.AMB}não saturou no período — o baseline ainda estava aprendendo no fim{C.R}")
        else:
            # Depois de achatar, a curva voltar a subir é sinal: alguém começou a
            # fazer o que nunca fez. Costuma ser exatamente o que você procura.
            spike = [(c, new) for c, _t, new in sat
                     if c > sat_cut and new >= max(3, 0.005 * mx)]
            if spike:
                when = ", ".join(f"{c:%m-%d}(+{n})" for c, n in spike[-3:])
                print(f"  {C.RED}atenção:{C.R} depois de achatar, a curva volta a subir em {when}")
                print(f"  {C.D}          alguém passou a fazer o que nunca fazia — provavelmente é o que você procura{C.R}")

        # ---- candidatos -------------------------------------------------
        print(f"\n{C.B}janelas candidatas{C.R}")
        hdr = (f"  {'baseline até':<16} {'base ev·%':>13} {'span':>6} {'pr':>3} │ "
               f"{'obs ev·%':>13} {'span':>6} {'pr':>3} {'assin.':>7} {'nov':>5} │ "
               f"{'desv':>4} {'find':>4} {'cortou':>8} {'top':>5}")
        print(f"{C.D}  base ev·% e obs ev·% = eventos e quanto do período cada lado cobre "
              f"(somam ~100%); span = duração real dos eventos naquele lado;{C.R}")
        print(f"{C.D}  assin. = eventos da observação com ação no detectionDB (o que uma assinatura"
              f" sozinha acenderia);{C.R}")
        print(f"{C.D}  find   = o que a conjunção abre (desviou E casou com TTP);{C.R}")
        print(f"{C.D}  cortou = quanto do ruído o baseline elimina. '—' = não achou nada, e aí não"
              f" há corte a comemorar.{C.R}")
        print(f"{C.D}{hdr}{C.R}")
        print(f"{C.D}  {'-'*16} {'-'*13} {'-'*6} {'-'*3} │ {'-'*13} {'-'*6} {'-'*3} {'-'*7} {'-'*5} │ "
              f"{'-'*4} {'-'*4} {'-'*8} {'-'*5}{C.R}")

        # Cortes: as frações fixas E, se a última ainda tem findings, cortes
        # extras avançando até bater em ZERO — porque ver a janela cega (o
        # baseline engolindo o ataque) é a lição, e um leque fixo pode não
        # alcançar esse ponto num dataset onde o ataque termina cedo.
        cut_times = []
        for f in FRACTIONS:
            c = (lo + (hi - lo) * f).replace(minute=0, second=0, microsecond=0)
            if lo < c < hi and c not in cut_times:
                cut_times.append(c)

        rows = []
        span_h = (hi - lo).total_seconds() / 3600
        extra_step = dt.timedelta(hours=max(6.0, span_h * 0.04))  # passo p/ estender
        reached_zero = False
        idx = 0
        while idx < len(cut_times):
            cut = cut_times[idx]
            idx += 1
            r = evaluate(es, ddb, lo, cut, hi, tmp)
            r["note"] = window_note(r, sat_cut)
            rows.append(r)
            if r["findings"] == 0:
                reached_zero = True
            # acabaram as frações mas ainda há findings: avança até zerar
            if idx == len(cut_times) and not reached_zero:
                nxt = (cut + extra_step).replace(minute=0, second=0, microsecond=0)
                # não passa do fim, e evita duplicar; limita a ~8 cortes extras
                if nxt < hi and nxt not in cut_times and len(cut_times) < len(FRACTIONS) + 8:
                    cut_times.append(nxt)
            pct = noise_cut(r)
            cut_s = (f"{C.G}{pct:>7.2f}%{C.R}" if pct is not None
                     else f"{C.D}{'—':>8}{C.R}")
            tot = r["base_events"] + r["obs_events"]
            bp = 100 * r["base_events"] / tot if tot else 0
            op = 100 * r["obs_events"] / tot if tot else 0
            base_c = f"{r['base_events']:,}·{bp:.0f}%"
            obs_c = f"{r['obs_events']:,}·{op:.0f}%"
            base_s = _dur(r["base_span_h"])
            obs_s = _dur(r["obs_span_h"])
            print(f"  {r['cut']:%Y-%m-%d %H:%M} {base_c:>13} {base_s:>6} {r['base_principals']:>3} │ "
                  f"{obs_c:>13} {obs_s:>6} {r['obs_principals']:>3} {r['obs_trig']:>7,} "
                  f"{r['obs_new']:>5,} │ {r['deviated']:>4} "
                  f"{(C.RED if r['findings'] else C.D)}{r['findings']:>4}{C.R} {cut_s} "
                  f"{r['top'] if r['top'] else 0:>5.2f}")
            # QUEM disparou: é isto que decide a janela, não uma nota da ferramenta
            for v in r["verdicts"][:4]:
                col = C.RED if v["risk"] in ("Critical", "High") else (
                    C.AMB if v["risk"] == "Medium" else C.D)
                when = f"{v['first'][5:16].replace('T', ' ')}→{v['last'][11:16]}" if v.get("first") else ""
                print(f"{C.D}      └ {C.R}{col}{v['score']:.2f} [{v['risk']:<8}]{C.R} "
                      f"{v['principal']:<28} {C.D}{when:<18} {','.join(v['tactics'][:3])}{C.R}")
            if len(r["verdicts"]) > 4:
                print(f"{C.D}      └ +{len(r['verdicts']) - 4} …{C.R}")

        if not [r for r in rows if r["obs_events"]]:
            sys.exit("\nnenhuma janela viável — o dataset é curto demais ou está vazio de um lado.")

        src_flag = (f"--cloudtraildb {a.cloudtraildb}" if a.cloudtraildb
                    else f"--json-file {a.json_file}")
        # o walkthrough resolve o --source sozinho; o awsth cru exige a flag
        awsth_src = (f"--source json --json-file {a.json_file}" if a.json_file
                     else "--source json --json-file SEU_EXPORT.json")

        print(f"\n{C.B}a janela é sua escolha{C.R}")
        print(f"{C.D}  Compare os findings de cada corte acima: eles é que dizem o que cada janela"
              f" enxerga.{C.R}")
        print(f"{C.D}  Um corte que perde um Critical que o corte anterior via não é 'mais limpo' —"
              f" está cego.{C.R}")
        print(f"{C.D}  Escolhido o corte, rode o baseline com ele e siga o pipeline:{C.R}")
        print(f"  {C.D}$ {C.R}awsth userdb --db out/user.sqlite --from-cloudtraildb out/ct.sqlite \\")
        print(f"      --start {_iso(lo)} --end {C.B}<SEU_CORTE>{C.R}")
        print(f"  {C.D}$ {C.R}awsth verdict --cloudtraildb out/ct.sqlite --userdb out/user.sqlite \\")
        print(f"      --detectiondb detections/detections_clean.csv \\")
        print(f"      --obs-start {C.B}<SEU_CORTE>{C.R} --obs-end {_iso(hi)} --out h2.html")
        if a.out:
            print(f"{C.D}  (no relatório HTML cada linha abre com os findings e os comandos"
                  f" prontos){C.R}")
        print()

        if a.out:
            meta = {"events": n_ev, "principals": len(principals), "trig": trig_all,
                    "days": days, "sat_cut": sat_cut, "spike": spike}
            html = render_html(meta, sat, rows, lo, hi, awsth_src)
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(html)
            print(f"{C.B}relatório{C.R}  {os.path.abspath(a.out)}\n")

        es.close()


if __name__ == "__main__":
    main()
