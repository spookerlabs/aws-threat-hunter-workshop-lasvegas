"""CLI ``awsth`` — AWS Threat Hunter.

Subcomandos (cada um é uma ferramenta lógica independente):

  awsth cloudtraildb  ...   # ingere eventos -> cloudtrailDB (sqlite)
  awsth userdb        ...   # baseline por principal -> userDB (sqlite)
  awsth principals    ...   # lista principals de um DB
  awsth verdict       ...   # diff + detectionDB -> relatório HTML/JSON

Fontes comuns a userdb/cloudtraildb: --source {lookup,opensearch,athena,json}
Tempo comum: --days N  |  --start YYYY-MM-DD [--end YYYY-MM-DD]
Seleção comum: --principal NOME | --list-principals | --all
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .timerange import TimeRange
from .store import EventStore, BaselineStore
from .detectiondb import DetectionDB
from .sources.base import build_source


# ---------------------------------------------------------------------------
# helpers de argumentos compartilhados
# ---------------------------------------------------------------------------

def add_source_args(p: argparse.ArgumentParser):
    p.add_argument("--source", choices=["lookup", "opensearch", "athena", "json"],
                   required=True, help="Fonte dos eventos CloudTrail.")
    # lookup / athena (AWS)
    p.add_argument("--region", help="Região AWS (lookup/athena).")
    p.add_argument("--profile", help="Profile AWS (lookup/athena).")
    p.add_argument("--read-only", dest="read_only", action="store_true", default=None,
                   help="lookup: apenas eventos ReadOnly=true.")
    p.add_argument("--no-read-only", dest="read_only", action="store_false",
                   help="lookup: apenas eventos ReadOnly=false (mutações).")
    # json
    p.add_argument("--json-file", help="json: caminho do export (.json/.jsonl).")
    # opensearch
    p.add_argument("--os-host"); p.add_argument("--os-index")
    p.add_argument("--os-user"); p.add_argument("--os-password",
                   help="Senha; se omitida, usa env AWSTH_OS_PASSWORD.")
    p.add_argument("--os-port", type=int, default=443)
    p.add_argument("--os-time-field", default="eventTime")
    p.add_argument("--os-event-path", default=None,
                   help="Caminho do registro dentro do _source (ex.: aws.cloudtrail).")
    p.add_argument("--os-no-verify", action="store_true",
                   help="Não verificar certificados TLS.")
    p.add_argument("--os-no-ssl", action="store_true",
                   help="OpenSearch sem TLS (ex.: cluster local na porta 9200).")
    # athena
    p.add_argument("--athena-db"); p.add_argument("--athena-table")
    p.add_argument("--workgroup", default="primary")
    p.add_argument("--athena-output", help="s3://... para resultados do Athena.")


def add_time_args(p: argparse.ArgumentParser):
    g = p.add_argument_group("intervalo de tempo")
    g.add_argument("--days", type=float, help="Últimos N dias a partir de agora.")
    g.add_argument("--start", help="Início (YYYY-MM-DD ou ISO).")
    g.add_argument("--end", help="Fim (YYYY-MM-DD ou ISO; default=agora).")


def add_principal_args(p: argparse.ArgumentParser):
    g = p.add_mutually_exclusive_group()
    g.add_argument("--principal", help="Processa apenas este principal.")
    g.add_argument("--all", action="store_true", help="Processa todos os principals.")
    g.add_argument("--list-principals", action="store_true",
                   help="Lista os principals encontrados e sai.")


def make_source(a: argparse.Namespace):
    if a.source == "json":
        if not a.json_file:
            sys.exit("erro: --source json exige --json-file")
        return build_source("json", path=a.json_file)
    if a.source == "lookup":
        return build_source("lookup", region=a.region, profile=a.profile,
                            read_only=a.read_only)
    if a.source == "athena":
        if not (a.athena_db and a.athena_table):
            sys.exit("erro: --source athena exige --athena-db e --athena-table")
        return build_source("athena", database=a.athena_db, table=a.athena_table,
                            region=a.region, profile=a.profile,
                            workgroup=a.workgroup, output_location=a.athena_output)
    if a.source == "opensearch":
        pwd = a.os_password or os.environ.get("AWSTH_OS_PASSWORD") or ""
        if not (a.os_host and a.os_index):
            sys.exit("erro: --source opensearch exige --os-host e --os-index "
                     "(auth opcional: --os-user/--os-password; local sem TLS: --os-no-ssl)")
        return build_source("opensearch", host=a.os_host, index=a.os_index,
                            username=a.os_user or "", password=pwd, port=a.os_port,
                            use_ssl=not a.os_no_ssl, verify_certs=not a.os_no_verify,
                            time_field=a.os_time_field, event_path=a.os_event_path)
    sys.exit(f"fonte inválida: {a.source}")


def resolve_principal_filter(a: argparse.Namespace):
    """Retorna o nome do principal a filtrar na fonte (ou None p/ todos)."""
    return a.principal if getattr(a, "principal", None) else None


# ---------------------------------------------------------------------------
# subcomandos
# ---------------------------------------------------------------------------

def cmd_cloudtraildb(a):
    tr = TimeRange.resolve(days=a.days, start=a.start, end=a.end)
    src = make_source(a)
    pfilter = resolve_principal_filter(a)
    print(f"[cloudtraildb] fonte={src.name} janela={tr}", file=sys.stderr)

    if a.list_principals:
        seen = {}
        for ev in src.fetch(tr, principal=pfilter):
            k = (ev.principal, ev.principal_type)
            seen[k] = seen.get(k, 0) + 1
        print(f"{'PRINCIPAL':<45} {'TIPO':<16} EVENTOS")
        for (p, t), n in sorted(seen.items(), key=lambda kv: kv[1], reverse=True):
            print(f"{p:<45} {t:<16} {n}")
        return

    store = EventStore(a.db)
    inserted = store.add(src.fetch(tr, principal=pfilter))
    print(f"[cloudtraildb] +{inserted} eventos (total={store.count()}) -> {a.db}")
    store.close()


def cmd_userdb(a):
    tr = TimeRange.resolve(days=a.days, start=a.start, end=a.end)
    pfilter = resolve_principal_filter(a)

    # origem dos eventos: cloudtrailDB existente OU fonte direta
    if a.from_cloudtraildb:
        es = EventStore(a.from_cloudtraildb)
        if a.list_principals:
            print(f"{'PRINCIPAL':<45} {'TIPO':<16} EVENTOS")
            for p in es.list_principals():
                print(f"{p['principal']:<45} {p['principal_type'] or '':<16} {p['n']}")
            es.close(); return
        events = es.iter_events(principal=pfilter,
                                start=tr.start.isoformat(), end=tr.end.isoformat())
        bs = BaselineStore(a.db)
        stats = bs.build_from_events(events, window=(tr.start.isoformat(), tr.end.isoformat()))
        es.close()
    else:
        src = make_source(a)
        if a.list_principals:
            seen = {}
            for ev in src.fetch(tr, principal=pfilter):
                k = (ev.principal, ev.principal_type)
                seen[k] = seen.get(k, 0) + 1
            print(f"{'PRINCIPAL':<45} {'TIPO':<16} EVENTOS")
            for (p, t), n in sorted(seen.items(), key=lambda kv: kv[1], reverse=True):
                print(f"{p:<45} {t:<16} {n}")
            return
        bs = BaselineStore(a.db)
        stats = bs.build_from_events((ev.as_row() for ev in src.fetch(tr, principal=pfilter)),
                                     window=(tr.start.isoformat(), tr.end.isoformat()))

    print(f"[userdb] baseline construído: {stats['principals']} principals, "
          f"{stats['events']} eventos, {stats['actions']} pares principal-ação -> {a.db}")
    bs.close()


def cmd_principals(a):
    es = EventStore(a.db)
    print(f"{'PRINCIPAL':<45} {'TIPO':<16} {'EVENTOS':>8}  PRIMEIRO -> ÚLTIMO")
    for p in es.list_principals():
        print(f"{p['principal']:<45} {p['principal_type'] or '':<16} {p['n']:>8}  "
              f"{p['first_seen']} -> {p['last_seen']}")
    es.close()


def cmd_inspect(a):
    from .geo import Geo
    from .inspect import compare_gain, inspect_cloudtraildb, inspect_diffdb, inspect_userdb
    geo = Geo.load(getattr(a, "geo_overrides", None))
    out = getattr(a, "out", None)
    ddb = DetectionDB.load(a.detectiondb) if getattr(a, "detectiondb", None) else None
    if a.target == "userdb":
        if not a.userdb:
            sys.exit("erro: inspect userdb exige --userdb.")
        bs = BaselineStore(a.userdb)
        # opcional: com --cloudtraildb o relatório ganha a aba "sem baseline"
        trail = EventStore(a.cloudtraildb) if getattr(a, "cloudtraildb", None) else None
        inspect_userdb(bs, principal=a.principal, top=a.top, geo=geo, out=out, ddb=ddb,
                       actions_filter=(a.action or None), tactic_filter=a.tactic,
                       match_mode=a.match, trail_store=trail)
        if trail is not None:
            trail.close()
        bs.close()
    elif a.target == "cloudtraildb":
        if not a.cloudtraildb:
            sys.exit("erro: inspect cloudtraildb exige --cloudtraildb.")
        es = EventStore(a.cloudtraildb)
        inspect_cloudtraildb(es, top=a.top, geo=geo, out=out, ddb=ddb)
        es.close()
    elif a.target == "diffdb":
        miss = [f for f, v in (("--cloudtraildb", a.cloudtraildb), ("--userdb", a.userdb),
                               ("--detectiondb", a.detectiondb)) if not v]
        if miss:
            sys.exit("erro: inspect diffdb exige " + ", ".join(miss) + ".")
        es = EventStore(a.cloudtraildb)
        bs = BaselineStore(a.userdb)
        inspect_diffdb(es, bs, ddb, obs_start=a.obs_start, obs_end=a.obs_end,
                       out=out, top=a.top,
                       exclude_principals=a.exclude_principal, exclude_roles=a.exclude_role, show_sso_roles=a.show_sso_roles)
        es.close()
        bs.close()
    elif a.target == "gain":
        miss = [f for f, v in (("--cloudtraildb", a.cloudtraildb), ("--userdb", a.userdb),
                               ("--detectiondb", a.detectiondb), ("--obs-start", a.obs_start),
                               ("--obs-end", a.obs_end)) if not v]
        if miss:
            sys.exit(f"erro: inspect gain exige {', '.join(miss)}.")
        es, bs = EventStore(a.cloudtraildb), BaselineStore(a.userdb)
        ddb = DetectionDB.load(a.detectiondb)
        compare_gain(es, bs, ddb, obs_start=a.obs_start, obs_end=a.obs_end,
                     exclude_principals=_split(a.exclude_principal),
                     exclude_roles=_split(a.exclude_role), top=a.top)
        es.close()
        bs.close()


def cmd_verdict(a):
    es = EventStore(a.cloudtraildb)
    bs = BaselineStore(a.userdb)
    ddb = DetectionDB.load(a.detectiondb)

    obs_start = obs_end = None
    if a.obs_days or a.obs_start or a.obs_end:
        tr = TimeRange.resolve(days=a.obs_days, start=a.obs_start, end=a.obs_end)
        obs_start, obs_end = tr.start.isoformat(), tr.end.isoformat()

    excl_p = _split(a.exclude_principal)
    excl_r = _split(a.exclude_role)

    from .verdict import run_verdict, render_html
    verdicts = run_verdict(
        es, bs, ddb, obs_start=obs_start, obs_end=obs_end,
        only_principal=a.principal,
        exclude_principals=excl_p, exclude_roles=excl_r,
        tools_enabled=not a.no_tools, tool_sig_path=a.tool_signatures,
        show_sso_roles=a.show_sso_roles,
    )

    meta = {
        "detection_count": len(ddb),
        "obs_window": f"{obs_start or 'início'} -> {obs_end or 'agora'}",
    }
    print(f"[verdict] {len(verdicts)} principal(is) com sinal "
          f"(detectionDB={len(ddb)} ações). Top:", file=sys.stderr)
    for v in verdicts[:10]:
        print(f"  {v.signal_score:.2f} [{v.risk:<8}] {v.principal:<35} "
              f"taticas={','.join(v.tactics) or '—'}", file=sys.stderr)

    from .geo import Geo
    geo = Geo.load(getattr(a, "geo_overrides", None))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(render_html(verdicts, meta, geo=geo))
        print(f"[verdict] relatório HTML -> {a.out}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump([v.to_dict() for v in verdicts], fh, indent=2, ensure_ascii=False)
        print(f"[verdict] JSON -> {a.json}")
    if not a.out and not a.json:
        json.dump([v.to_dict() for v in verdicts], sys.stdout, indent=2, ensure_ascii=False)
    es.close(); bs.close()


def _split(values):
    out = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------

def cmd_trace(a):
    from .trace import (build_chain, summarize, render_text, render_html,
                        trace_from_key, render_key_text)
    es = EventStore(a.cloudtraildb)
    events = [dict(e) if not isinstance(e, dict) else e
              for e in es.iter_events()]
    evs = []
    for e in events:
        evs.append(e if isinstance(e, dict) else {k: e[k] for k in e.keys()})

    # ── modo PIVÔ POR CHAVE (AKIA/ASIA) ──
    if a.key:
        info, chain, principal = trace_from_key(evs, a.key)
        print(render_key_text(a.key, info, chain, principal), file=sys.stderr)
        if a.json:
            import json as _j
            info2 = dict(info); info2.pop("used_events", None)
            with open(a.json, "w") as fh:
                _j.dump({"key": a.key, "info": info2, "chain": chain,
                         "principal": principal}, fh, indent=2, default=str)
            print(f"[trace] JSON -> {a.json}", file=sys.stderr)
        if a.out and principal:
            summ = summarize(evs, principal)
            with open(a.out, "w") as fh:
                fh.write(render_html(principal, chain, summ,
                                     key_info=info, access_key=a.key))
            print(f"[trace] HTML -> {a.out}", file=sys.stderr)
        return

    # ── modo PIVÔ POR PRINCIPAL (padrão) ──
    chain = build_chain(evs, a.principal)
    summ = summarize(evs, a.principal)
    print(render_text(a.principal, chain, summ), file=sys.stderr)

    if a.out:
        with open(a.out, "w") as fh:
            fh.write(render_html(a.principal, chain, summ))
        print(f"[trace] HTML -> {a.out}", file=sys.stderr)
    if a.json:
        import json as _j
        with open(a.json, "w") as fh:
            _j.dump({"principal": a.principal, "summary": summ, "chain": chain},
                    fh, indent=2, default=str)
        print(f"[trace] JSON -> {a.json}", file=sys.stderr)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="awsth", description="AWS Threat Hunter — toolkit granular de threat hunting.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # cloudtraildb
    p = sub.add_parser("cloudtraildb", help="Ingerir eventos -> cloudtrailDB.")
    p.add_argument("--db", default="cloudtrail.sqlite", help="Arquivo SQLite de saída.")
    add_source_args(p); add_time_args(p); add_principal_args(p)
    p.set_defaults(func=cmd_cloudtraildb)

    # userdb
    p = sub.add_parser("userdb", help="Construir baseline por principal -> userDB.")
    p.add_argument("--db", default="userdb.sqlite", help="Arquivo SQLite de saída.")
    p.add_argument("--from-cloudtraildb",
                   help="Construir a partir de um cloudtrailDB já ingerido.")
    add_source_args_optional(p); add_time_args(p); add_principal_args(p)
    p.set_defaults(func=cmd_userdb)

    # principals
    p = sub.add_parser("principals", help="Listar principals de um DB.")
    p.add_argument("--db", required=True)
    p.set_defaults(func=cmd_principals)

    # verdict
    p = sub.add_parser("verdict", help="diff + detectionDB -> veredito (HTML/JSON).")
    p.add_argument("--cloudtraildb", required=True, help="cloudtrailDB com a observação.")
    p.add_argument("--userdb", required=True, help="userDB com o baseline.")
    p.add_argument("--detectiondb", required=True, help="CSV do detectionDB.")
    p.add_argument("--obs-days", type=float, help="Janela de observação: últimos N dias.")
    p.add_argument("--obs-start"); p.add_argument("--obs-end")
    p.add_argument("--principal", help="Avaliar apenas este principal.")

    p.add_argument("--exclude-principal", action="append",
                   help="Excluir principal (glob; repetível ou separado por vírgula).")
    p.add_argument("--exclude-role", action="append",
                   help="Excluir role AssumedRole (glob; repetível).")
    p.add_argument("--out", help="Saída HTML.")
    p.add_argument("--geo-overrides",
                   help="CSV de overrides IP/CIDR->país (país de origem no report).")
    p.add_argument("--no-tools", action="store_true",
                   help="Não marcar ferramentas ofensivas prováveis (fingerprint é só dica).")
    p.add_argument("--show-sso-roles", action="store_true",
                   help="Listar também a role AWSReservedSSO_ agregada (padrão: só os usuários "
                        "do Identity Center, cada um com 'via <permission set>').")
    p.add_argument("--tool-signatures",
                   help="Catálogo JSON de assinaturas de ferramentas (padrão: config/tool_signatures.json).")
    p.add_argument("--json", help="Saída JSON.")
    p.set_defaults(func=cmd_verdict)

    # inspect
    p = sub.add_parser("inspect",
                       help="Mostrar a composição do userDB/cloudtrailDB, o desvio do "
                            "diffDB, ou o ganho vs. detectionDB sozinho.")
    p.add_argument("target", choices=["userdb", "cloudtraildb", "diffdb", "gain"],
                   help="O que inspecionar.")
    p.add_argument("--userdb", help="userDB (para userdb/gain).")
    p.add_argument("--cloudtraildb", help="cloudtrailDB (para cloudtraildb/gain).")
    p.add_argument("--detectiondb", help="CSV do detectionDB (para diffdb/gain).")
    p.add_argument("--obs-start", help="Início da observação (para diffdb/gain).")
    p.add_argument("--obs-end", help="Fim da observação (para diffdb/gain).")
    p.add_argument("--principal", help="Filtrar um principal (userdb).")
    p.add_argument("--action", action="append", metavar="ACT",
                   help="userdb: filtra principals que tem esta acao no baseline. "
                        "Aceita glob (iam:Create*) e pode repetir.")
    p.add_argument("--tactic", metavar="TACTIC",
                   help="userdb: filtra principals com esta tatica MITRE no baseline "
                        "(PrivilegeEscalation, Persistence, CredentialAccess, ...)")
    p.add_argument("--match", choices=["all", "any"], default="all",
                   help="userdb: com multiplos --action, exigir todos (all) ou qualquer um (any).")
    p.add_argument("--top", type=int, default=12, help="Quantos itens nas listas.")
    p.add_argument("--out", help="Escrever relatório HTML (userdb/cloudtraildb/diffdb).")
    p.add_argument("--geo-overrides",
                   help="CSV de overrides IP/CIDR->país p/ geolocalização offline.")
    p.add_argument("--exclude-principal", action="append", default=[])
    p.add_argument("--exclude-role", action="append", default=["AWSServiceRole*"])
    p.add_argument("--show-sso-roles", action="store_true",
                   help="diffdb: listar também a role AWSReservedSSO_ agregada (padrão: só os "
                        "usuários do Identity Center, cada um com 'via <permission set>').")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("trace",
                       help="Timeline reverso: do finding (ou chave AKIA/ASIA) até a raiz.")
    p.add_argument("--cloudtraildb", required=True, help="cloudtrailDB (sqlite).")
    p.add_argument("--principal", default=None, help="o finding final (ex: backup-svc-account).")
    p.add_argument("--key", default=None, help="pivô por chave de acesso (AKIA.../ASIA...).")
    p.add_argument("--out", default=None, help="saída HTML do timeline.")
    p.add_argument("--json", default=None, help="saída JSON da cadeia.")
    p.set_defaults(func=cmd_trace)

    return parser


def add_source_args_optional(p):
    """Como add_source_args, porém --source não é obrigatório (userdb pode usar
    --from-cloudtraildb)."""
    p.add_argument("--source", choices=["lookup", "opensearch", "athena", "json"],
                   default=None)
    p.add_argument("--region"); p.add_argument("--profile")
    p.add_argument("--read-only", dest="read_only", action="store_true", default=None)
    p.add_argument("--no-read-only", dest="read_only", action="store_false")
    p.add_argument("--json-file")
    p.add_argument("--os-host"); p.add_argument("--os-index")
    p.add_argument("--os-user"); p.add_argument("--os-password")
    p.add_argument("--os-port", type=int, default=443)
    p.add_argument("--os-time-field", default="eventTime")
    p.add_argument("--os-event-path", default=None)
    p.add_argument("--os-no-verify", action="store_true")
    p.add_argument("--os-no-ssl", action="store_true")
    p.add_argument("--athena-db"); p.add_argument("--athena-table")
    p.add_argument("--workgroup", default="primary")
    p.add_argument("--athena-output")


def main(argv=None):
    args = build_parser().parse_args(argv)
    # validação: userdb precisa de uma origem
    if args.cmd == "userdb" and not args.from_cloudtraildb and not args.source:
        sys.exit("erro: userdb exige --from-cloudtraildb OU --source ...")
    args.func(args)


if __name__ == "__main__":
    main()
