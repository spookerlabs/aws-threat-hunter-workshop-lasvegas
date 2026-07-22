"""``awsth-hunt`` — caça comportamental e resposta a incidentes em ambientes REAIS.

Ferramenta enxuta e separada do toolkit de labs. Aponta para a MESMA fonte de eventos
(OpenSearch, Athena, CloudTrail LookupEvents ou um export JSON), você define o **período
de baseline** e ela confronta **o restante** da janela com o ecossistema de hunting
(userDB -> cloudtrailDB -> diffDB + detectionDB -> veredito), num único comando.

Exemplo — 100 dias no OpenSearch, baseline = 30 primeiros, caça nos 70 restantes:

    awsth-hunt --source opensearch --os-host logs.example.com --os-index cloudtrail-* \\
        --start 2026-01-01 --end 2026-04-11 --baseline-days 30 --out hunt-incidente

Ou baseline por data explícita, no Athena:

    awsth-hunt --source athena --athena-db sec --athena-table cloudtrail \\
        --region us-east-1 --start 2026-01-01 --end 2026-04-11 \\
        --baseline-end 2026-01-31 --out hunt-incidente

Saída (na pasta --out): cloudtrail.sqlite, userdb.sqlite, verdict.json, report.html
(relatório bilíngue) e, com --graphs, os SVGs de caminho/atribuição.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys

from .timerange import TimeRange
from .store import EventStore, BaselineStore
from .detectiondb import DetectionDB
from .diffdb import load_ignore_patterns
from .verdict import run_verdict, render_html
# reusa exatamente as MESMAS fontes do toolkit principal
from .cli import add_source_args, make_source


def _parse_day(s: str) -> dt.datetime:
    return TimeRange.resolve(start=s, end=s).start


def default_detectiondb() -> str | None:
    here = os.path.dirname(os.path.abspath(__file__))
    for c in (
        os.environ.get("AWSTH_DETECTIONDB"),
        os.path.join(os.getcwd(), "detections", "detections_clean.csv"),
        os.path.join(here, "..", "detections", "detections_clean.csv"),
    ):
        if c and os.path.exists(c):
            return os.path.abspath(c)
    return None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="awsth-hunt",
        description="Caça comportamental / resposta a incidentes em ambientes reais "
                    "(OpenSearch, Athena, CloudTrail, JSON).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    add_source_args(p)  # --source + parâmetros de OpenSearch/Athena/lookup/json

    g = p.add_argument_group("janela")
    g.add_argument("--check-coverage", action="store_true",
                   help="Só checa o tempo de logging presente na fonte (min/max/contagem, "
                        "lacunas) e sugere filtros de baseline; não roda o hunt.")
    g.add_argument("--start", help="Início dos dados (YYYY-MM-DD ou ISO).")
    g.add_argument("--end", help="Fim dos dados (YYYY-MM-DD ou ISO; default=agora).")
    b = g.add_mutually_exclusive_group()
    b.add_argument("--baseline-days", type=float,
                   help="Quantos dias a partir de --start formam o baseline.")
    b.add_argument("--baseline-end",
                   help="Data/hora que separa baseline (antes) de observação (depois).")

    o = p.add_argument_group("análise & saída")
    o.add_argument("--detectiondb", default=None,
                   help="CSV de detecções (default: ./detections/detections_clean.csv "
                        "ou env AWSTH_DETECTIONDB).")
    o.add_argument("--exclude-role", action="append", default=["AWSServiceRole*"],
                   help="Padrões de role a ignorar (repetível). Default: AWSServiceRole*.")
    o.add_argument("--exclude-principal", action="append", default=[],
                   help="Principals a ignorar (repetível).")
    o.add_argument("--ignore-file", default=None,
                   help="Arquivo de ignore-list de principals (um padrão por linha, glob ok). "
                        "Default: config/ignore_principals.txt se existir, ou env AWSTH_IGNORE_FILE.")
    o.add_argument("--out", default=None,
                   help="Pasta de saída (default: hunt-AAAAMMDD-HHMMSS).")
    o.add_argument("--graphs", action="store_true",
                   help="Também gera os SVGs de caminho/atribuição (scripts/build_graphs.py).")
    o.add_argument("--top", type=int, default=15, help="Quantos principals no resumo do terminal.")
    return p


def _day(s):
    return dt.date.fromisoformat(s[:10]) if s else None


def _coverage_report(cov, requested=None):
    """Imprime o tempo de logging presente + sugestões de baseline. requested=
    (start_iso, baseline_end_iso, end_iso) valida a janela pedida."""
    if not cov:
        print("[cobertura] esta fonte não suporta checagem de cobertura "
              "(ex.: CloudTrail LookupEvents).", file=sys.stderr)
        return
    if cov.get("error"):
        print(f"[cobertura] erro ao consultar a fonte: {cov['error']}", file=sys.stderr)
        print("  dica: confirme que --os-time-field aponta para um campo mapeado como "
              "DATE (ex.: eventTime ou @timestamp).", file=sys.stderr)
        return
    mn, mx, n = cov.get("min"), cov.get("max"), cov.get("count", 0)
    where = cov.get("index") or cov.get("path") or ""
    print(f"\n=== Cobertura de logging — {cov.get('source')} {where} "
          f"(campo: {cov.get('time_field')}) ===")
    if not mn or not mx or n == 0:
        print("  nenhum evento encontrado — confira índice/campo de tempo/permissões.")
        return
    d0, d1 = _day(mn), _day(mx)
    span = (d1 - d0).days + 1
    present = {d for d, c in cov.get("per_day", []) if c > 0}
    gaps = [d0 + dt.timedelta(days=i) for i in range(span)
            if (d0 + dt.timedelta(days=i)).isoformat() not in present]
    print(f"  primeiro evento : {mn}")
    print(f"  último evento   : {mx}")
    print(f"  janela presente : {span} dia(s) · {n} eventos · ~{n / max(1, span):.0f}/dia")
    if gaps:
        ex = ", ".join(g.isoformat() for g in gaps[:6])
        print(f"  dias SEM eventos: {len(gaps)} (ex.: {ex}{' …' if len(gaps) > 6 else ''})")
    else:
        print("  sem lacunas diárias ✓")

    bd = max(7, min(45, round(span * 0.3))) if span >= 14 else max(1, span // 2)
    be = d0 + dt.timedelta(days=bd)
    print("\n  sugestão de split de baseline:")
    print(f"    --start {d0} --end {d1} --baseline-days {bd}")
    print(f"    → baseline [{d0} .. {be}] · observação ]{be} .. {d1}]")

    if requested:
        rs, rbe, re_ = requested
        if rs and _day(rs) < d0:
            print(f"  [aviso] --start {rs[:10]} é ANTES do primeiro log ({mn[:10]}).")
        if re_ and _day(re_) > d1:
            print(f"  [aviso] --end {re_[:10]} é DEPOIS do último log ({mx[:10]}).")
        if rbe and rs:
            cnt = sum(c for d, c in cov.get("per_day", [])
                      if _day(rs) <= dt.date.fromisoformat(d) < _day(rbe))
            if cnt == 0:
                print("  [aviso] a janela de BASELINE pedida não tem eventos — escolha outra.")
            elif cnt < 50:
                print(f"  [aviso] baseline pedido tem poucos eventos ({cnt}) — pode ficar raso.")


def main(argv=None):
    a = build_parser().parse_args(argv)
    src = make_source(a)

    # --- modo só-cobertura: checa o tempo de logging presente e sai ---
    if a.check_coverage:
        _coverage_report(src.coverage())
        return

    # --- janela e split de baseline ---
    if not a.start:
        sys.exit("erro: --start é obrigatório (ou use --check-coverage para sondar a fonte).")
    if not (a.baseline_days or a.baseline_end):
        sys.exit("erro: informe --baseline-days N ou --baseline-end DATA (ou use --check-coverage).")
    full = TimeRange.resolve(start=a.start, end=a.end)
    start, end = full.start, full.end
    if a.baseline_end:
        bl_end = _parse_day(a.baseline_end)
    else:
        bl_end = start + dt.timedelta(days=a.baseline_days)
    if not (start < bl_end < end):
        sys.exit(f"erro: precisa de start < baseline-end < end "
                 f"(start={start.isoformat()}, baseline-end={bl_end.isoformat()}, end={end.isoformat()})")

    # --- valida o timeframe presente na fonte ANTES de ingerir (best-effort) ---
    try:
        _coverage_report(src.coverage(),
                         requested=(start.isoformat(), bl_end.isoformat(), end.isoformat()))
    except Exception as e:  # noqa: BLE001
        print(f"[cobertura] (checagem pulada: {e})", file=sys.stderr)

    ddb_path = a.detectiondb or default_detectiondb()
    if not ddb_path:
        sys.exit("erro: detectionDB não encontrada — passe --detectiondb CAMINHO "
                 "(ou defina AWSTH_DETECTIONDB).")

    out = a.out or dt.datetime.now().strftime("hunt-%Y%m%d-%H%M%S")
    os.makedirs(out, exist_ok=True)
    ct_db = os.path.join(out, "cloudtrail.sqlite")
    ud_db = os.path.join(out, "userdb.sqlite")
    vjson = os.path.join(out, "verdict.json")
    vhtml = os.path.join(out, "report.html")

    bl_end_iso = bl_end.isoformat()
    print(f"[hunt] fonte={a.source}  janela total {start.date()} -> {end.date()}", file=sys.stderr)
    print(f"[hunt] baseline [{start.date()} .. {bl_end.date()}]  |  "
          f"observação ]{bl_end.date()} .. {end.date()}]", file=sys.stderr)

    # --- 1) ingerir TUDO [start,end] -> cloudtrailDB ---
    es = EventStore(ct_db)
    n = es.add(src.fetch(full, principal=None))
    print(f"[hunt] cloudtrailDB: +{n} eventos (total={es.count()}) -> {ct_db}", file=sys.stderr)
    if es.count() == 0:
        sys.exit("erro: nenhum evento ingerido — confira a fonte/janela.")

    # --- 2) baseline (userDB) só com [start, baseline-end] ---
    bs = BaselineStore(ud_db)
    stats = bs.build_from_events(es.iter_events(start=start.isoformat(), end=bl_end_iso))
    print(f"[hunt] userDB baseline: {stats['principals']} principals, "
          f"{stats['events']} eventos -> {ud_db}", file=sys.stderr)

    # --- 3) veredito sobre a observação ]baseline-end, end] ---
    ddb = DetectionDB.load(ddb_path)
    # ignore-list de principals (arquivo): --ignore-file > env > config/ignore_principals.txt
    ignore_path = (a.ignore_file or os.environ.get("AWSTH_IGNORE_FILE")
                   or ("config/ignore_principals.txt"
                       if os.path.exists("config/ignore_principals.txt") else None))
    ignored = load_ignore_patterns(ignore_path) if ignore_path else []
    if ignored:
        print(f"[hunt] ignore-list: {len(ignored)} padrão(ões) de {ignore_path}", file=sys.stderr)
    excl_principals = _flat(a.exclude_principal) + ignored
    verdicts = run_verdict(es, bs, ddb, obs_start=bl_end_iso, obs_end=end.isoformat(),
                           exclude_principals=excl_principals,
                           exclude_roles=_flat(a.exclude_role))

    # --- 4) saídas ---
    with open(vjson, "w", encoding="utf-8") as fh:
        json.dump([v.to_dict() for v in verdicts], fh, indent=2, ensure_ascii=False)
    meta = {"detection_count": len(ddb),
            "obs_window": f"{bl_end_iso} -> {end.isoformat()}"}
    with open(vhtml, "w", encoding="utf-8") as fh:
        fh.write(render_html(verdicts, meta))
    es.close(); bs.close()

    if a.graphs:
        gdir = os.path.join(out, "graphs")
        bg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "build_graphs.py")
        if os.path.exists(bg):
            subprocess.run([sys.executable, bg, "--verdict", vjson, "--out", gdir], check=False)
            print(f"[hunt] grafos -> {gdir}", file=sys.stderr)
        else:
            print("[hunt] aviso: scripts/build_graphs.py não encontrado; pulei --graphs", file=sys.stderr)

    # --- 5) resumo de triagem no terminal ---
    print(f"\n=== {len(verdicts)} principal(is) com SINAL na observação "
          f"(detectionDB={len(ddb)} ações) ===")
    if not verdicts:
        print("  nenhum sinal — observação não desviou do baseline.")
    for v in verdicts[:a.top]:
        d = v.to_dict()
        ips = ",".join(d.get("new_ips") or []) or "—"
        regs = ",".join(d.get("new_regions") or []) or "—"
        acts = ",".join(x["action"] for x in (d.get("anomalous_actions") or [])[:4]) or "—"
        print(f"  {v.signal_score:.2f} [{v.risk:<8}] {v.principal:<38} "
              f"táticas={','.join(v.tactics) or '—'}")
        print(f"        IPs novos: {ips} | regiões novas: {regs} | ações: {acts}")
    print(f"\nSaída: {out}/  (verdict.json · report.html · cloudtrail.sqlite · userdb.sqlite)")
    print(f"Relatório: abra {vhtml}")


def _flat(values):
    out = []
    for v in values or []:
        out.extend(x.strip() for x in str(v).split(",") if x.strip())
    return out


if __name__ == "__main__":
    main()
