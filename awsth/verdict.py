"""Módulo de Veredito: junta userDB + cloudtrailDB + detectionDB.

Expõe ``run_verdict`` (usado pela CLI e pelo notebook) e ``render_html``,
que gera um relatório autossuficiente com timeline e ranking — a "app" que
funciona sem servidor Jupyter.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Optional

from .store import EventStore, BaselineStore, role_actor, build_assume_map
from .detectiondb import DetectionDB
from . import charts as _ch
from ._flow_js import FLOW_JS
from .diffdb import W_COV, W_DEV, W_SEV, PrincipalVerdict, analyze_principal, is_excluded
from .events import accounts_of
from .geo import INTERNAL, UNKNOWN, Geo, flag
from .tools import load_tool_signatures, match_tools

RISK_COLORS = {
    "Critical": "#b3123a", "High": "#d4572a", "Medium": "#c79100",
    "Low": "#3a7bbf", "Info": "#6b7280",
}


def _obs_xaccts(events) -> set[str]:
    """Contas destino cross-account presentes nos eventos de observação."""
    out: set[str] = set()
    for ev in events:
        raw = ev.get("raw") if isinstance(ev, dict) else None
        if not raw:
            continue
        try:
            _s, dst, cross = accounts_of(json.loads(raw))
            if cross and dst:
                out.add(dst)
        except (ValueError, TypeError):
            pass
    return out


def run_verdict(
    event_store: EventStore,
    baseline_store: BaselineStore,
    detection_db: DetectionDB,
    obs_start: Optional[str] = None,
    obs_end: Optional[str] = None,
    only_principal: Optional[str] = None,
    exclude_principals: Optional[list[str]] = None,
    exclude_roles: Optional[list[str]] = None,
    tools_enabled: bool = True,
    tool_sig_path: Optional[str] = None,
    show_sso_roles: bool = False,
) -> list[PrincipalVerdict]:
    exclude_principals = exclude_principals or []
    exclude_roles = exclude_roles or []

    # Principais presentes na janela de observação.
    obs_principals = event_store.list_principals()
    verdicts: list[PrincipalVerdict] = []
    # catálogo de ferramentas ofensivas (flag de contexto, NÃO entra no score)
    tool_sigs = load_tool_signatures(tool_sig_path) if tools_enabled else []
    # Identity Center E roles assumidas via AssumeRole: acumula eventos de cada
    # PESSOA across todas as roles que ela assumiu, p/ analisá-la UMA vez. Antes
    # isto só valia p/ SSO; agora vale p/ qualquer role com ator conhecido, então
    # 'carol' que assumiu power-user-role vira o finding, com 'via power-user-role'.
    sso_events: dict[str, list] = {}
    sso_permsets: dict[str, set] = {}

    # mapa role->ator dos eventos AssumeRole na janela (o vínculo robusto).
    # Varre a observação inteira uma vez; barato e resolve carol->role.
    _all_obs = list(event_store.iter_events(start=obs_start, end=obs_end))
    assume_map = build_assume_map(_all_obs)

    for p in obs_principals:
        principal = p["principal"]
        ptype = p["principal_type"] or ""
        if only_principal and principal != only_principal:
            continue
        if is_excluded(principal, ptype, exclude_principals, exclude_roles):
            continue

        obs_events = list(event_store.iter_events(
            principal=principal, start=obs_start, end=obs_end))
        if not obs_events:
            continue

        is_sso_role = principal.startswith("AWSReservedSSO_")
        # Uma role assumida com ATOR conhecido (SSO, ou AssumeRole/session name)
        # é atribuída à PESSOA — mesmo princípio do Identity Center. A role some
        # do topo e a pessoa vira o finding, com 'via <role>'. show_sso_roles
        # reativa a role agregada.
        # IMPORTANTE: resolve o ator POR EVENTO — o mesmo ARN de role carrega
        # sessões de pessoas diferentes (heitor e larissa na mesma role), e o
        # session name está em cada evento, não no primeiro.
        is_role = ptype in ("AssumedRole", "assumed-role") or is_sso_role
        orig_obs_events = obs_events
        if is_role and not show_sso_roles:
            # separa por evento: os que têm ATOR (pessoa) vão para a pessoa; os
            # sem ator (role de serviço, sessão = instância) SEGUEM na role. Assim
            # carol via-role vira 'carol', mas lambda-api-role (sessão automática)
            # permanece como a role — sem sumir do report.
            role_events = []
            for ev in obs_events:
                actor = role_actor(principal, ev.get("principal_arn"), assume_map)
                if actor and actor != principal:
                    sso_events.setdefault(actor, []).append(ev)
                    sso_permsets.setdefault(actor, set()).add(principal)
                else:
                    role_events.append(ev)
            if not role_events:
                continue          # 100% atribuído às pessoas -> pula a role
            obs_events = role_events   # a role segue só com o que sobrou

        in_baseline = baseline_store.has_principal(principal)
        base_actions = baseline_store.known_actions(principal) if in_baseline else {}
        base_regions = set(baseline_store.known_attrs(principal, "region")) if in_baseline else set()
        base_ips = set(baseline_store.known_attrs(principal, "ip")) if in_baseline else set()

        v = analyze_principal(
            principal=principal,
            principal_type=ptype,
            baseline_actions=base_actions,
            baseline_regions=base_regions,
            baseline_ips=base_ips,
            obs_events=obs_events,
            detection_db=detection_db,
            new_principal=not in_baseline,
        )
        if v is not None:
            v.tools = match_tools(obs_events, tool_sigs)
            v.xaccts = sorted(_obs_xaccts(obs_events))
            verdicts.append(v)

        # com show_sso_roles: a role É listada acima, mas ainda queremos a PESSOA
        # como finding próprio. Reprocessa os eventos ORIGINAIS (não os filtrados).
        if is_role and show_sso_roles:
            for ev in orig_obs_events:
                actor = role_actor(principal, ev.get("principal_arn"), assume_map)
                if actor and actor != principal:
                    sso_events.setdefault(actor, []).append(ev)
                    sso_permsets.setdefault(actor, set()).add(principal)

    # analisa cada PESSOA por trás de roles UMA vez (todas as roles que assumiu).
    # O tipo do finding distingue a origem: Identity Center vs role assumida.
    for su, evs in sso_events.items():
        if only_principal and su != only_principal:
            continue
        # a pessoa é de SSO se QUALQUER role dela é AWSReservedSSO_
        from_sso = any(r.startswith("AWSReservedSSO_") for r in sso_permsets[su])
        person_type = "IdentityCenterUser" if from_sso else "AssumeRoleUser"
        in_bl = baseline_store.has_principal(su)
        vu = analyze_principal(
            principal=su,
            principal_type=person_type,
            baseline_actions=baseline_store.known_actions(su) if in_bl else {},
            baseline_regions=(set(baseline_store.known_attrs(su, "region")) if in_bl else set()),
            baseline_ips=(set(baseline_store.known_attrs(su, "ip")) if in_bl else set()),
            obs_events=evs,
            detection_db=detection_db,
            new_principal=not in_bl,
        )
        if vu is not None:
            vu.tools = match_tools(evs, tool_sigs)
            vu.permset = ", ".join(sorted(sso_permsets[su]))  # todas as roles que ele assumiu
            vu.xaccts = sorted(_obs_xaccts(evs))
            verdicts.append(vu)

    verdicts.sort(key=lambda v: v.signal_score, reverse=True)
    return verdicts


# ---------------------------------------------------------------------------
# Relatório HTML
# ---------------------------------------------------------------------------

def _esc(s) -> str:
    return html.escape(str(s))


def _pretty_raw(raw) -> str:
    """JSON bruto do CloudTrail, formatado para o drill-down. Vazio se não houver."""
    if not raw:
        return ""
    try:
        return json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
    except Exception:
        return str(raw)


_FCLS = {"PrivilegeEscalation": "pe", "Persistence": "pers", "CredentialAccess": "cred",
         "Discovery": "disc", "Exfiltration": "exfil", "DefenseEvasion": "evas",
         "ResourceExposure": "disc", "DataAccess": "cred", "LateralMovement": "exfil"}
_FCOLOR = {"pe": "#F0663A", "pers": "#8B7BF0", "cred": "#F4B740", "disc": "#2DD4BF",
           "exfil": "#e5484d", "evas": "#F4B740", "other": "#97A3B6"}
_STAGES = [("Acesso inicial", "Initial Access", {"InitialAccess"}, "#F0663A"),
           ("Descoberta", "Discovery", {"Discovery"}, "#2DD4BF"),
           ("Escalada · Credenciais", "Priv. Esc · Credentials",
            {"PrivilegeEscalation", "CredentialAccess"}, "#F4B740"),
           ("Persistência · Evasão", "Persistence · Evasion",
            {"Persistence", "DefenseEvasion"}, "#8B7BF0"),
           ("Exfiltração · Impacto", "Exfiltration · Impact",
            {"Exfiltration", "Impact", "LateralMovement"}, "#e5484d")]


def _ip_origin(geo, ip):
    if not ip:
        return "—"
    code, label = geo.country(ip)
    if code == INTERNAL:
        return label
    if code == UNKNOWN:
        return label or "Público (sem geoIP)"
    return (flag(code) + " " + code).strip()


def _fcls(finding):
    return _FCLS.get((finding or "").split()[0] if finding else "", "other")


def _ts(s):
    try:
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def _svg_timeline(v):
    evs = [(t, ev) for ev in v.timeline if (t := _ts(ev.get("event_time", ""))) is not None]
    if not evs:
        return ""
    evs.sort(key=lambda x: x[0])
    sig = [(t, ev) for t, ev in evs if ev.get("kind") != "recon"]
    n_recon = len(evs) - len(sig)
    # subtítulo com o contexto (total / sinal / recon)
    sub = (f'<div class="muted-note" style="margin-bottom:6px">{len(evs)} eventos na janela · '
           f'<b style="color:var(--coral)">{len(sig)}</b> com sinal · '
           f'{n_recon} leitura/recon (contexto)</div>')
    if not sig:
        return sub + ('<div class="muted-note">Nenhum evento com sinal — só reconhecimento. '
                      'A cadeia de ataque aparece aqui quando houver ações pontuadas.</div>')

    # cadeia de ataque: ações DISTINTAS com sinal, priorizadas por score, em ordem de tempo
    MAX = 14
    best: dict[str, tuple] = {}
    for t, ev in sig:
        act = ev.get("action", "")
        if act not in best or ev.get("score", 0) > best[act][1].get("score", 0):
            best[act] = (t, ev)
    uniq = sorted(best.values(), key=lambda te: -te[1].get("score", 0))[:MAX]
    shown = sorted(uniq, key=lambda te: te[0])
    m = len(shown)
    W, H, padL, padR, baseY = 1040, 200, 74, 74, 150
    innerW = W - padL - padR

    def X(j):
        return padL + ((j / (m - 1)) if m > 1 else 0.5) * innerW

    p = [f'<svg viewBox="0 0 {W} {H}" class="tlsvg" preserveAspectRatio="xMidYMid meet">']
    p.append(f'<line x1="{padL - 34:.0f}" y1="{baseY}" x2="{W - padR + 34:.0f}" y2="{baseY}" class="axis"/>')
    # tempo do primeiro e último evento com sinal (âncoras)
    for px, t, anc in ((padL - 34, shown[0][0], "start"), (W - padR + 34, shown[-1][0], "end")):
        lab = datetime.fromtimestamp(t, tz=timezone.utc).strftime("%H:%M:%S")
        p.append(f'<text x="{px:.0f}" y="{baseY + 22}" text-anchor="{anc}" class="axislab">{lab} UTC</text>')
    levels = [30, 54, 78]
    for j, (t, ev) in enumerate(shown):
        x = X(j)
        cls = _fcls(ev.get("finding", ""))
        col = _FCOLOR[cls]
        r = 4 + min(1.0, ev.get("score", 0)) * 5
        act = (ev.get("action", "") or ev.get("finding", "")).split(":")[-1]
        tm = datetime.fromtimestamp(t, tz=timezone.utc).strftime("%H:%M:%S")
        ly = levels[j % 3]
        anc, lx = "middle", x
        if x < padL + 30:
            anc, lx = "start", x - 4
        elif x > W - padR - 30:
            anc, lx = "end", x + 4
        p.append(f'<line x1="{x:.0f}" y1="{baseY - 7}" x2="{x:.0f}" y2="{ly + 6}" class="labline"/>')
        p.append(f'<circle cx="{x:.0f}" cy="{baseY}" r="{r:.1f}" class="sig" style="fill:{col}">'
                 f'<title>{_esc(act)} · score {ev.get("score", 0):.2f} · {tm} UTC</title></circle>')
        p.append(f'<text x="{lx:.0f}" y="{ly}" text-anchor="{anc}" class="lab">{_esc(act)}</text>')
    p.append("</svg>")
    return sub + "".join(p)


def _killchain(v):
    tac = set(v.tactics)
    cells = []
    for pt, en, s, col in _STAGES:
        on = bool(tac & s)
        if on:
            cells.append(f'<div class="kcs on" style="border-color:{col}">'
                         f'<div class="kcv" style="color:{col}">'
                         f'<span class="pt">{pt}</span><span class="en">{en}</span></div></div>')
        else:
            cells.append('<div class="kcs off"><div class="kcv">'
                         f'<span class="pt">{pt}</span><span class="en">{en}</span></div></div>')
    return '<div class="kc">' + '<div class="kcar">›</div>'.join(cells) + '</div>'


def _context_panel(v, geo):
    """Aba de contexto: detalha o DESVIO (o que é novo vs. baseline)."""
    def grp(head_pt, head_en, body):
        return (f'<div class="ctxg"><div class="ctxh"><span class="pt">{head_pt}</span>'
                f'<span class="en">{head_en}</span></div><div class="ctxb">{body}</div></div>')

    groups = []
    if v.new_principal:
        groups.append(grp(
            "Principal novo", "New principal",
            '<span class="pt">Não existe no baseline — tudo que ele faz é desvio.</span>'
            '<span class="en">Not in the baseline — everything it does is deviation.</span>'))
    if v.new_ips:
        items = "".join(f'<div class="ctxrow"><code>{_esc(ip)}</code>'
                        f'<span class="ctxo">{_esc(_ip_origin(geo, ip))}</span></div>'
                        for ip in v.new_ips[:80])
        groups.append(grp(f"{len(v.new_ips)} IP(s) novo(s)",
                          f"{len(v.new_ips)} new IP(s)", items))
    if v.new_regions:
        items = "".join(f'<span class="ctxpill">{_esc(r)}</span>' for r in v.new_regions)
        groups.append(grp(f"{len(v.new_regions)} região(ões) nova(s)",
                          f"{len(v.new_regions)} new region(s)", items))
    if getattr(v, "new_services", None):
        items = "".join(f'<span class="ctxpill">{_esc(s)}</span>'
                        for s in sorted(v.new_services))
        groups.append(grp(f"{len(v.new_services)} serviço(s) novo(s)",
                          f"{len(v.new_services)} new service(s)", items))
    if getattr(v, "novel_writes", None):
        items = "".join(f'<code class="ctxpill">{_esc(w)}</code>'
                        for w in v.novel_writes[:80])
        groups.append(grp(f"{len(v.novel_writes)} escrita(s) nova(s) fora do catálogo",
                          f"{len(v.novel_writes)} novel write(s) off-catalog", items))
    if getattr(v, "xaccts", None):
        pills = "".join(f'<span class="ctxpill">conta {_esc(x)}</span>' for x in v.xaccts)
        groups.append(grp(
            f"{len(v.xaccts)} conta(s) cross-account",
            f"{len(v.xaccts)} cross-account target(s)",
            '<div style="width:100%;margin-bottom:6px" class="muted-note">'
            '<span class="pt">Contas onde este principal assumiu role (origem ≠ destino). '
            'Flag de contexto — não afeta o Signal.</span>'
            '<span class="en">Accounts where this principal assumed a role. Context flag — '
            'does not affect the Signal.</span></div>' + pills))
    if getattr(v, "tools", None):
        items = "".join(
            '<span class="ctxpill" style="border-color:var(--viol);color:var(--viol)" '
            f'title="{_esc(t["why"])}">🔧 {_esc(t["name"])} · {t["confidence"]:.0%}</span>'
            for t in v.tools)
        groups.append(grp(
            "Ferramentas prováveis <span style='font-weight:400;opacity:.7'>(dica, não prova — "
            "scanners de auditoria disparam igual)</span>",
            "Likely tools <span style='font-weight:400;opacity:.7'>(hint, not proof — audit "
            "scanners trigger the same)</span>", items))
    if not groups:
        groups.append(grp("Sem desvio de contexto", "No context deviation",
                          '<span class="pt">Sem IP/região/serviço/escrita novos — o sinal veio '
                          'só das ações e táticas.</span><span class="en">No new IP/region/'
                          'service/write — signal came from actions and tactics only.</span>'))
    return '<div class="ctx">' + "".join(groups) + '</div>'


def _tactics_row(v):
    base = set(getattr(v, "baseline_tactics", []) or [])
    if not v.tactics:
        return ""
    chips = []
    for t in v.tactics:
        col = _FCOLOR[_fcls(t)]
        if t in base:
            chips.append(
                f'<span class="tacm base"><span class="tdot" style="background:{col}"></span>'
                f'{_esc(t)} <em><span class="pt">já no baseline</span>'
                '<span class="en">in baseline</span></em></span>')
        else:
            chips.append(
                f'<span class="tacm new" style="border-color:{col}">'
                f'<span class="tdot" style="background:{col}"></span>'
                f'<b style="color:{col}">{_esc(t)}</b> '
                '<em class="hot"><span class="pt">NOVO</span><span class="en">NEW</span></em></span>')
    scope = ""
    ptype = getattr(v, "principal_type", "")
    if ptype == "IdentityCenterUser":
        scope = ('<div class="muted-note" style="margin-top:8px"><span class="pt">Baseline deste '
                 'usuário = tudo que ele fez em <b>qualquer</b> permission set. Uma tática pode ser '
                 '"já no baseline" aqui e "nova" na role, se ele a usou por outra role.</span>'
                 '<span class="en">This user\'s baseline = everything they did across <b>any</b> '
                 'permission set. A tactic may be "in baseline" here yet "new" on the role.</span></div>')
    elif str(v.principal).startswith("AWSReservedSSO_"):
        scope = ('<div class="muted-note" style="margin-top:8px"><span class="pt">Baseline desta role '
                 '= só o que foi feito sob <b>esta</b> permission set (somando todos os usuários).'
                 '</span><span class="en">This role\'s baseline = only activity under <b>this</b> '
                 'permission set (all users combined).</span></div>')
    return ('<div class="lbl"><span class="pt">Táticas — novo vs. já no baseline</span>'
            '<span class="en">Tactics — new vs. already in baseline</span></div>'
            f'<div class="tacrow">{"".join(chips)}</div>{scope}')


def _narrative(v, geo):
    tac = ", ".join(v.tactics) or "atividade anômala"
    pt = f'<b>{_esc(v.principal)}</b> disparou sinal de <b>{_esc(tac)}</b>'
    en = f'<b>{_esc(v.principal)}</b> raised a <b>{_esc(tac)}</b> signal'
    if v.new_ips:
        org = ", ".join(sorted({_ip_origin(geo, ip) for ip in v.new_ips}))
        pt += f' a partir de {len(v.new_ips)} IP novo ({_esc(org)})'
        en += f' from {len(v.new_ips)} new IP ({_esc(org)})'
    if getattr(v, "new_services", None):
        pt += f', em {len(v.new_services)} serviços novos'
        en += f', across {len(v.new_services)} new services'
    if getattr(v, "all_attempts", False):
        pt += (' — mas <b>nenhuma ação teve sucesso</b> (só tentativas negadas/'
               'falhas), então a criticidade foi reduzida')
        en += (' — but <b>nothing succeeded</b> (only denied/failed attempts), '
               'so the criticality was reduced')
    return f'<span class="pt">{pt}.</span><span class="en">{en}.</span>'


def _finding_html(i, v, geo):
    color = RISK_COLORS.get(v.risk, "#6b7280")

    sev, cov, dev = v.sev, v.coverage, getattr(v, "deviation", 0.0)
    breakdown = (
        '<div class="bd">'
        f'<div class="bdrow"><span><span class="pt">Severidade TTP</span>'
        f'<span class="en">TTP severity</span> ×{W_SEV:.2f}</span><div class="bar">'
        f'<i style="width:{sev * W_SEV * 100:.0f}%;background:var(--coral)"></i></div><b>{sev:.2f}</b></div>'
        f'<div class="bdrow"><span><span class="pt">Cobertura kill-chain</span>'
        f'<span class="en">kill-chain coverage</span> ×{W_COV:.2f}</span><div class="bar">'
        f'<i style="width:{cov * W_COV * 100:.0f}%;background:var(--amber)"></i></div><b>{cov:.2f}</b></div>'
        f'<div class="bdrow"><span><span class="pt">Desvio do baseline</span>'
        f'<span class="en">baseline deviation</span> ×{W_DEV:.2f}</span><div class="bar">'
        f'<i style="width:{dev * W_DEV * 100:.0f}%;background:var(--teal)"></i></div><b>{dev:.2f}</b></div>'
        f'<div class="bdrow total"><span>Signal</span><div class="bar">'
        f'<i style="width:{min(100, v.signal_score * 100):.0f}%;background:{color}"></i></div>'
        f'<b>{v.signal_score:.2f}</b></div></div>')

    maxsc = max((a.detection_score for a in v.anomalous_actions), default=1) or 1
    # totais de sucesso vs tentativa entre as ações com TTP — o resumo de "erros"
    tot_ok = sum(a.successes for a in v.anomalous_actions)
    tot_try = sum(a.attempts for a in v.anomalous_actions)

    def _atry(a):
        """Selo de tentativa: casou TTP mas nunca teve sucesso (só errorCode)."""
        if a.only_attempts:
            return ('<span class="try" title="Casou TTP mas toda execução falhou '
                    '(errorCode) — tentativa, não sucesso">'
                    + _L2("tentativa", "attempt") + "</span>")
        if a.attempts and a.successes:
            # teve os dois: mostra o split, o sucesso é o que pesa
            return f'<span class="trymix">{a.successes}✓/{a.attempts}✗</span>'
        return ""

    ano = "".join(
        f'<div class="ano"><code>{_esc(a.action)}</code>'
        f'<span class="fc" style="color:{_FCOLOR[_fcls(a.top_finding)]}">{_esc(a.top_finding)}</span>'
        f'{_atry(a)}'
        f'<div class="bar sm"><i style="width:{a.detection_score / maxsc * 100:.0f}%;'
        f'background:{_FCOLOR[_fcls(a.top_finding)]}"></i></div>'
        f'<b>{a.detection_score:.2f}</b><span class="cnt">×{a.count}</span></div>'
        for a in v.anomalous_actions)

    _TIPO = {"recon": '<span class="pt">○ leitura</span><span class="en">○ read</span>',
             "novel-write": '<span class="pt">◐ escrita nova</span><span class="en">◐ new write</span>',
             "novel-perm": '<span class="pt">◑ perm nova</span><span class="en">◑ new perm</span>'}
    DEF = '<span class="pt">● sinal</span><span class="en">● signal</span>'
    tl = []
    for ev in v.timeline:
        k = ev.get("kind", "signal")
        raw_pretty = _pretty_raw(ev.get("raw", ""))
        toggle = ('<button class="jsbtn" title="ver o evento JSON do CloudTrail">'
                  '<span class="car">▸</span> JSON</button>') if raw_pretty else ""
        tl.append(
            f'<tr class="{k}"><td class="jsc">{toggle}</td>'
            f'<td class="mono">{_esc(ev["event_time"])}</td>'
            f'<td class="tipo">{_TIPO.get(k, DEF)}</td><td><code>{_esc(ev["action"])}</code></td>'
            f'<td><span class="find">{_esc(ev["finding"])}</span></td>'
            f'<td class="mono">{_esc(ev.get("source_ip", ""))}</td>'
            f'<td>{_esc(_ip_origin(geo, ev.get("source_ip", "")))}</td>'
            f'<td>{_esc(ev.get("aws_region", ""))}</td>'
            f'<td>{_esc(ev.get("error_code", "") or "—")}</td></tr>')
        if raw_pretty:
            tl.append(f'<tr class="rawrow" hidden><td colspan="9">'
                      f'<pre>{_esc(raw_pretty)}</pre></td></tr>')
    ntl = len(v.timeline)

    legend = (f'<div class="legend"><span><span class="dot" style="background:{color}"></span>'
              '<span class="pt">evento com sinal (tamanho ∝ score · passe o mouse p/ detalhe)</span>'
              '<span class="en">signal event (size ∝ score · hover for detail)</span></span></div>')
    resumo_panel = f'{_killchain(v)}{_tactics_row(v)}'
    context_panel = _context_panel(v, geo)
    timeline_panel = f'{_svg_timeline(v)}{legend}'
    # resumo de execução: quantas ações com TTP tiveram sucesso vs tentativa.
    # Dá ao hunter o quadro num relance, e explica o rebaixamento por tentativa.
    exec_summary = ""
    if tot_ok or tot_try:
        parts = []
        if tot_ok:
            parts.append(f'<span class="ok-c">{tot_ok} '
                         + _L2("sucesso(s)", "success") + "</span>")
        if tot_try:
            parts.append(f'<span class="try-c" title="Ações que casaram TTP mas '
                         'falharam (AccessDenied, throttle, validação...) — tentativas">'
                         f'{tot_try} ' + _L2("tentativa(s) / erro(s)", "attempt(s) / error(s)")
                         + "</span>")
        exec_summary = ' · ' + " · ".join(parts)

    acoes_panel = (
        '<div class="lbl"><span class="pt">Ações anômalas (desvio + TTP)</span>'
        f'<span class="en">Anomalous actions (deviation + TTP)</span> · {v.obs_event_count} '
        '<span class="pt">eventos</span><span class="en">events</span>'
        f'{exec_summary}</div>'
        f'<div class="anolist">{ano or "—"}</div>')
    eventos_panel = (
        '<table><thead><tr><th></th><th><span class="pt">Tempo</span><span class="en">Time</span></th>'
        '<th><span class="pt">Tipo</span><span class="en">Type</span></th><th>Action</th><th>Finding</th>'
        '<th>IP</th><th><span class="pt">País</span><span class="en">Origin</span></th>'
        '<th><span class="pt">Região</span><span class="en">Region</span></th>'
        '<th><span class="pt">Erro</span><span class="en">Error</span></th></tr></thead>'
        f'<tbody>{"".join(tl) or "<tr><td colspan=9>—</td></tr>"}</tbody></table>')

    def _cnt(c):
        return f'<span class="cnt">{c}</span>' if c is not None else ""

    sso_panel = ""
    if v.sso_users:
        smax = v.sso_users[0][1] or 1
        srows = "".join(
            '<div class="ano" style="grid-template-columns:minmax(180px,340px) 1fr 54px">'
            f'<code>{_esc(u)}</code>'
            f'<div class="bar"><i style="width:{min(100, c * 100 // max(1, smax))}%"></i></div>'
            f'<b>{c}</b></div>' for u, c in v.sso_users)
        sso_panel = (
            '<div class="lbl"><span class="pt">Usuários do Identity Center que dispararam '
            'sinal nesta role (role session name)</span>'
            '<span class="en">Identity Center users that triggered on this role</span></div>'
            f'<div class="anolist">{srows}</div>'
            '<div class="muted-note" style="margin-top:10px"><span class="pt">Cada usuário '
            'também é avaliado como <b>finding próprio</b> (tipo IdentityCenterUser, com '
            '<b>via ' + _esc(v.principal) + '</b>) — veja no ranking.</span>'
            '<span class="en">Each user is also scored as its own <b>finding</b> '
            '(IdentityCenterUser) — see the ranking.</span></div>')

    _tabs = [("Resumo", "Summary", None, resumo_panel),
             ("Contexto", "Context", None, context_panel),
             ("Timeline", "Timeline", ntl, timeline_panel),
             ("Ações", "Actions", len(v.anomalous_actions), acoes_panel),
             ("Eventos", "Events", ntl, eventos_panel)]
    if v.sso_users:
        _tabs.insert(1, ("Usuários SSO", "SSO users", len(v.sso_users), sso_panel))
    tabbar = "".join(
        f'<button class="tab{" active" if i == 0 else ""}"><span class="pt">{pt}</span>'
        f'<span class="en">{en}</span>{_cnt(cnt)}</button>'
        for i, (pt, en, cnt, _) in enumerate(_tabs))
    panels = "".join(
        f'<div class="panel{" active" if i == 0 else ""}">{panel}</div>'
        for i, (*_, panel) in enumerate(_tabs))

    tcls = {"IAMUser": "tp-iam", "AssumedRole": "tp-role",
            "IdentityCenterUser": "tp-sso", "AssumeRoleUser": "tp-role"}.get(
                v.principal_type or "", "")
    type_pill = f'<span class="tpill {tcls}">{_esc(v.principal_type or "—")}</span>'
    via = ""
    if v.principal_type in ("IdentityCenterUser", "AssumeRoleUser") and getattr(v, "permset", ""):
        via = f'<span class="via">via {_esc(v.permset)}</span>'
    xflag = ""
    if getattr(v, "xaccts", None):
        xflag = ('<span class="xflag" title="Assumiu role em outra(s) conta(s) — cross-account">'
                 f'⚑ cross-account · {len(v.xaccts)}</span>')

    # selo de "só tentativas": casou TTP mas NADA teve sucesso — sinaliza, mas a
    # criticidade já foi contida no score. É o perfil do sondador/FP.
    aflag = ""
    if getattr(v, "all_attempts", False):
        aflag = ('<span class="aflag" title="Casou TTP mas nenhuma ação teve '
                 'sucesso — só tentativas negadas/falhas">'
                 + _L2("só tentativas", "attempts only") + "</span>")

    # chip de erros/tentativas: visível no header sem abrir a aba. Mostra quantas
    # ações com TTP falharam (AccessDenied, throttle...). Some quando all_attempts
    # já cobre o caso (evita redundância) e quando não há erro nenhum.
    eflag = ""
    _terr = sum(a.attempts for a in v.anomalous_actions)
    if _terr and not getattr(v, "all_attempts", False):
        eflag = ('<span class="eflag" title="Ações que casaram TTP mas falharam '
                 '(AccessDenied, throttle, validação...) — tentativas, não execução">'
                 f'⚠ {_terr} ' + _L2("erro(s)", "error(s)") + "</span>")

    return f'''<section class="finding">
  <div class="fhead">
    <div class="fleft">
      <span class="rank">#{i + 1}</span>
      <span class="bigscore" style="color:{color}">{v.signal_score:.2f}</span>
      <div>
        <div><span class="band" style="background:{color}">{_esc(v.risk)}</span>
          <span class="pname">{_esc(v.principal)}</span>{type_pill}{via}{xflag}{aflag}{eflag}</div>
        <div class="narr">{_narrative(v, geo)}</div>
      </div>
    </div>
    <div class="fright">
      <div class="lbl"><span class="pt">Por que pontuou</span><span class="en">Why it scored</span></div>
      {breakdown}
    </div>
  </div>
  <div class="tabbar">{tabbar}</div>
  <div class="panels">{panels}</div>
</section>'''



def _L2(pt, en):
    return f'<span class="pt">{pt}</span><span class="en">{en}</span>'


def _verdict_stats_panel(verdicts) -> str:
    """Aba Statistics do verdict: bandas, táticas, score e timeline do sinal."""
    from collections import Counter as _C
    band = _C(); tac = _C(); thist = _C()
    by_signal = []
    comp = []
    for v in verdicts:
        band[v.risk] += 1
        for t in v.tactics:
            tac[t] += 1
        by_signal.append((v.principal, round(v.signal_score * 100)))
        comp.append((v.principal, v.sev, v.coverage, v.deviation))
        for ev in v.timeline:
            if ev.get("kind") in ("signal", "novel-perm"):
                t = (ev.get("event_time") or "")[:13]
                if t:
                    thist[t] += 1

    band_colors = {b: RISK_COLORS.get(b, "#6b7280") for b in band}

    def sc(pt, en, inner):
        return '<div class="scard"><h4>' + _L2(pt, en) + "</h4>" + inner + "</div>"

    # componentes do score, por principal (3 barras por finding)
    rows = []
    for p, sev, cov, dev in sorted(comp, key=lambda r: -(r[1] + r[2] + r[3]))[:8]:
        rows.append(
            f'<div class="cmp"><div class="cmpn">{_ch.esc(p)}</div>'
            + _ch.bars([(_L2("severidade (S)", "severity (S)"), round(sev * 100)),
                        (_L2("cobertura (B)", "coverage (B)"), round(cov * 100)),
                        (_L2("desvio (D)", "deviation (D)"), round(dev * 100))],
                       "var(--teal)", maxn=3, unit="%", html_labels=True)
            + "</div>")
    cmp_html = "".join(rows) or '<div class="muted-note">—</div>'

    grid = ('<div class="sgrid">'
            + sc("Achados por banda de risco", "Findings by risk band",
                 _ch.bars(list(band.items()), "var(--coral)", colormap=band_colors))
            + sc("Achados por tática (MITRE)", "Findings by tactic (MITRE)",
                 _ch.bars(list(tac.items()), colormap=_ch.TACTIC_COLOR))
            + sc("Signal score por principal", "Signal score per principal",
                 _ch.bars(by_signal, "var(--amber)", unit="%"))
            + sc("Componentes do score", "Score components", cmp_html)
            + "</div>")

    th = _ch.rebucket(list(thist.items()))
    if th:
        grid += ('<div class="scard" style="margin-top:20px"><h4>'
                 + _L2("Eventos de sinal ao longo do tempo", "Signal events over time")
                 + "</h4>" + _ch.timeline(th) + "</div>")
    return grid


def _verdict_flow_panel(verdicts) -> str:
    """Aba 'Fluxo do ataque': Sankey interativo Principal -> Tática -> Ação.

    Emite os dados como JSON e deixa um container que o JS (FLOW_JS) desenha
    e torna interativo: clicar num nó isola seu caminho, o × remove o nó, e
    dá pra arrastar os nós. A espessura das arestas é o volume de eventos
    (AnomalousAction.count). Tudo roda no HTML estático, sem servidor.

    A tabela diz QUEM e QUANTO; o grafo diz o CAMINHO — incluindo o elo
    'assumes' (quem assumiu uma role -> a role), que a tabela esconde.
    """
    if not verdicts:
        return ('<div class="muted-note">'
                + _L2("Sem achados para desenhar.", "No findings to graph.") + "</div>")

    vs = verdicts[:8]
    # resolve cor de tática (as vars CSS não servem no JS de canvas/SVG dinâmico,
    # então mando o valor concreto quando é var, senão o hex direto)
    tac_hex = {
        "Discovery": "#2db7a3", "DataAccess": "#e0a800", "PrivilegeEscalation": "#e5484d",
        "Persistence": "#8b5cf6", "CredentialAccess": "#f0663a", "DefenseEvasion": "#8b7bf0",
        "Exfiltration": "#e5484d", "ResourceExposure": "#2dd4bf", "Execution": "#f4b740",
        "InitialAccess": "#f0663a", "Impact": "#e5484d", "Collection": "#f4b740",
    }

    nodes = []          # {id, kind, label, color, score?, risk?}
    links = []          # {source, target, value, color}
    seen = set()

    def add_node(nid, kind, label, color, **extra):
        if nid in seen:
            return
        seen.add(nid)
        n = {"id": nid, "kind": kind, "label": label, "color": color}
        n.update(extra)
        nodes.append(n)

    assumers = []
    role_nodes = []
    for vi, v in enumerate(vs):
        # id inclui o índice do finding: a mesma pessoa pode aparecer como
        # sessões distintas (carol IAMUser direta E carol via role), e queremos
        # os DOIS nós — o hunter liga os rastros. Sem isso um engoliria o outro.
        pid = "P:%d:%s" % (vi, v.principal)
        col = RISK_COLORS.get(v.risk, "#6b7280")
        # 'via <role>' quando a pessoa agiu através de uma role assumida — o mesmo
        # vínculo que o finding mostra, agora visível no nó do grafo.
        via_role = ""
        if v.principal_type in ("IdentityCenterUser", "AssumeRoleUser"):
            via_role = getattr(v, "permset", "") or ""
        add_node(pid, "principal", v.principal, col,
                 score=round(v.signal_score, 2), risk=v.risk,
                 ptype=v.principal_type, via=via_role)
        if v.principal_type in ("AssumedRole", "assumed-role"):
            role_nodes.append(v.principal)
        # volume por tática = soma dos counts das ações daquela tática
        tac_vol: dict[str, int] = {}
        for a in v.anomalous_actions:
            tf = a.top_finding or (a.findings[0] if a.findings else "")
            if tf:
                tac_vol[tf] = tac_vol.get(tf, 0) + max(1, a.count)
        for t in v.tactics:
            tid = "T:" + t
            add_node(tid, "tactic", t, tac_hex.get(t, "#8a94a6"))
            links.append({"source": pid, "target": tid,
                          "value": tac_vol.get(t, 1), "color": tac_hex.get(t, "#8a94a6")})
        for a in v.anomalous_actions[:6]:
            aid = "A:" + a.action
            tf = a.top_finding or (a.findings[0] if a.findings else "")
            col_a = tac_hex.get(tf, "#8a94a6")
            add_node(aid, "action", a.action, col_a)
            if tf:
                links.append({"source": "T:" + tf, "target": aid,
                              "value": max(1, a.count), "color": col_a})
            if "assumerole" in a.action.lower():
                assumers.append(pid)

    # elo assumes: só quando a role ainda aparece como nó próprio (raro agora —
    # a atividade da role vira a PESSOA, que já leva 'via <role>' no rótulo).
    # Mantido p/ o caso show_sso_roles ou role sem ator resolvível.
    assume_links = []
    pid_by_name = {}
    for n in nodes:
        if n["kind"] == "principal":
            pid_by_name.setdefault(n["label"], n["id"])
    for src_pid in set(assumers):
        for rn in role_nodes:
            tgt = pid_by_name.get(rn)
            if tgt and tgt != src_pid:
                assume_links.append({"source": src_pid, "target": tgt})
                break

    data = {"nodes": nodes, "links": links, "assumes": assume_links,
            "cols": {"principal": _strip_L("Principal", "Principal"),
                     "tactic": _strip_L("Tática", "Tactic"),
                     "action": _strip_L("Ação", "Action")}}

    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    legend = ('<div class="flowlegend">'
              + _L2("Espessura = volume de eventos. Clique num nó para isolar seu "
                    "caminho; use o × para remover; arraste para reposicionar. A "
                    "linha tracejada <b>assumes</b> liga quem assumiu uma role à role.",
                    "Thickness = event volume. Click a node to isolate its path; use "
                    "the × to remove it; drag to reposition. The dashed <b>assumes</b> "
                    "line links whoever assumed a role to the role.")
              + "</div>")
    controls = ('<div class="flowctl">'
                '<button class="flowbtn" data-flow="reset">'
                + _L2("Restaurar", "Reset") + "</button>"
                '<button class="flowbtn" data-flow="fit">'
                + _L2("Ajustar", "Fit") + "</button></div>")
    return ('<div class="flowwrap" id="flowwrap">'
            + controls
            + '<div class="flowhost" id="flowhost"></div>'
            + f'<script type="application/json" id="flowdata">{payload}</script>'
            + "</div>" + legend)


def _strip_L(pt, en):
    """Rótulo bilíngue p/ JSON: manda os dois, o JS escolhe pelo idioma ativo."""
    return {"pt": pt, "en": en}


def render_html(verdicts: list[PrincipalVerdict], meta: Optional[dict] = None,
                geo: "Geo | None" = None) -> str:
    meta = meta or {}
    geo = geo or Geo()
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total = len(verdicts)
    by_band: dict[str, int] = {}
    for v in verdicts:
        by_band[v.risk] = by_band.get(v.risk, 0) + 1
    border = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    band_chips = "".join(
        f'<span class="chip" style="background:{RISK_COLORS.get(b, "#6b7280")}">{_esc(b)}: {n}</span>'
        for b, n in sorted(by_band.items(), key=lambda kv: border.get(kv[0], 9))) or "—"

    findings = "".join(_finding_html(i, v, geo) for i, v in enumerate(verdicts)) or (
        '<p class="sub"><span class="pt">Nenhum sinal acima do limiar.</span>'
        '<span class="en">No signal above threshold.</span></p>')

    statrow = (
        '<div class="statrow">'
        f'<div class="stat"><div class="snum" style="color:var(--coral)">{total}</div>'
        '<div class="slab"><span class="pt">achado(s) com sinal</span>'
        '<span class="en">finding(s) with signal</span></div></div>'
        f'<div class="stat wide"><div class="slab"><span class="pt">janela de observação</span>'
        f'<span class="en">observation window</span></div>'
        f'<div class="swin">{_esc(meta.get("obs_window", "—"))}</div>'
        f'<div class="chips">{band_chips}</div></div></div>')

    CSS = r"""
:root{--bg:#0E1117;--panel:#161C26;--panel2:#1B2331;--line:#2B3546;--txt:#EAEEF5;--mut:#97A3B6;
  --code:#0A0E14;--coral:#F0663A;--teal:#2DD4BF;--amber:#F4B740;--viol:#8B7BF0;--recon:#5b6472;
  --serif:"Charter","Bitstream Charter",Georgia,"Times New Roman",serif}
body.theme-light{--bg:#fff;--panel:#f6f8fa;--panel2:#fff;--line:#d8dee4;--txt:#1f2328;--mut:#59636e;--code:#eef1f5;--recon:#8a93a3}
body.lang-pt .en{display:none}body.lang-en .pt{display:none}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);transition:background .15s,color .15s;
  font:14px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
header{padding:26px 32px 20px;border-bottom:1px solid var(--line);position:relative;
  max-width:1440px;margin:0 auto;box-sizing:border-box;
  background:radial-gradient(900px 380px at 88% -40%,rgba(240,102,58,.10),transparent 60%)}
h1{margin:0;font-family:var(--serif);font-size:30px;font-weight:700;letter-spacing:-.3px}
h1 .k{color:var(--coral)}
.sub{color:var(--mut);font-size:13px;margin-top:4px}
.tabbar{display:flex;gap:2px;flex-wrap:wrap;margin:8px 0 0;border-bottom:1px solid var(--line)}
.tab{background:transparent;border:0;border-bottom:2px solid transparent;color:var(--mut);padding:8px 13px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;margin-bottom:-1px}
.tab:hover{color:var(--txt)}
.tab.active{color:var(--txt);border-bottom-color:var(--teal)}
.tab .cnt{color:var(--mut);font-size:11px;margin-left:6px;background:var(--code);border-radius:999px;padding:1px 7px;font-variant-numeric:tabular-nums}
.tab.active .cnt{color:var(--teal)}
.panel{display:none;padding-top:14px}
.panel.active{display:block}
.toggles{position:absolute;top:22px;right:32px;display:flex;gap:10px}
.toggle{display:inline-flex;border:1px solid var(--line);border-radius:999px;overflow:hidden}
.toggle button{background:transparent;color:var(--mut);border:0;padding:5px 11px;font:inherit;font-size:12px;font-weight:600;cursor:pointer}
.toggle button.active{background:var(--coral);color:#fff}.toggle.theme button.active{background:#6ea8fe}
main{padding:24px 32px;max-width:1440px;margin:0 auto}
.statrow{display:flex;gap:14px;margin-bottom:22px;flex-wrap:wrap}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 20px;min-width:150px}
.stat.wide{flex:1;min-width:300px}
.snum{font-family:var(--serif);font-size:40px;font-weight:700;line-height:1}
.slab{color:var(--mut);font-size:12px;margin-top:6px;text-transform:uppercase;letter-spacing:.5px}
.swin{font-family:ui-monospace,Menlo,monospace;font-size:13px;margin:6px 0 10px}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{color:#fff;padding:3px 11px;border-radius:999px;font-size:12px;font-weight:700}
.finding{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px 24px;margin-bottom:18px}
.fhead{display:grid;grid-template-columns:1fr 360px;gap:28px;align-items:start}
@media(max-width:820px){.fhead{grid-template-columns:1fr}}
.fleft{display:flex;align-items:center;gap:18px}
.rank{color:var(--mut);font-weight:700}
.bigscore{font-family:var(--serif);font-size:66px;font-weight:700;line-height:.9;font-variant-numeric:tabular-nums}
.band{color:#fff;padding:3px 10px;border-radius:7px;font-size:12px;font-weight:800;letter-spacing:.5px;vertical-align:middle}
.pname{font-weight:700;font-size:18px;margin-left:6px}.ptype{color:var(--mut);font-size:12px;margin-left:6px}
.tpill{display:inline-block;font-size:10px;font-weight:700;padding:2px 8px;border-radius:6px;
  margin-left:9px;border:1px solid var(--line);background:var(--code);vertical-align:2px;
  text-transform:uppercase;letter-spacing:.3px}
.tp-iam{color:var(--teal);border-color:var(--teal)}
.tp-role{color:#7aa2ff;border-color:#3a5bbf}
.tp-sso{color:#b58cff;border-color:#7a52c0}
.via{color:var(--mut);font-size:12px;margin-left:8px;font-family:ui-monospace,Menlo,monospace}
.xflag{display:inline-block;margin-left:9px;font-size:11px;font-weight:700;padding:2px 9px;
  border-radius:6px;color:var(--amber);border:1px solid var(--amber);
  background:color-mix(in srgb,var(--amber) 12%,transparent);vertical-align:2px}
.aflag{display:inline-block;margin-left:9px;font-size:11px;font-weight:700;padding:2px 9px;
  border-radius:6px;color:var(--mut);border:1px solid var(--mut);
  background:color-mix(in srgb,var(--mut) 10%,transparent);vertical-align:2px}
.eflag{display:inline-block;margin-left:9px;font-size:11px;font-weight:700;padding:2px 9px;
  border-radius:6px;color:var(--amber);border:1px solid var(--amber);
  background:color-mix(in srgb,var(--amber) 10%,transparent);vertical-align:2px}
.ok-c{color:var(--teal);font-weight:600}
.try-c{color:var(--amber);font-weight:600}
.try{display:inline-block;margin-left:8px;font-size:10px;font-weight:600;padding:1px 7px;
  border-radius:5px;color:var(--mut);border:1px solid var(--line);
  background:color-mix(in srgb,var(--mut) 8%,transparent)}
.trymix{margin-left:8px;font-size:10px;color:var(--mut);font-family:ui-monospace,Menlo,monospace}
.muted-note{color:var(--mut);font-size:12px}
.narr{font-family:var(--serif);font-size:18px;line-height:1.35;margin-top:8px;color:var(--txt);max-width:720px}
.narr b{font-weight:700}
.fright{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.lbl{font-size:11px;color:var(--mut);text-transform:uppercase;letter-spacing:.8px;margin:20px 0 10px;font-weight:700}
.fright .lbl{margin:0 0 10px}
.bd{display:flex;flex-direction:column;gap:9px}
.bdrow{display:grid;grid-template-columns:186px 1fr 44px;align-items:center;gap:10px;font-size:12.5px}
.bdrow span{color:var(--mut)}.bdrow b{text-align:right;font-variant-numeric:tabular-nums}
.bdrow.total span,.bdrow.total b{color:var(--txt);font-weight:800}
.bar{height:10px;background:var(--code);border-radius:6px;overflow:hidden}.bar.sm{height:7px}
.bar>i{display:block;height:100%;border-radius:6px}
.kc{display:flex;align-items:stretch;gap:0;margin-top:18px}
.kcs{flex:1;text-align:center;padding:11px 6px;border:1px solid var(--line);border-radius:11px;background:var(--panel2)}
.kcs.off{opacity:.4}.kcs.on{background:rgba(255,255,255,.02)}
.kcv{font-family:var(--serif);font-weight:700;font-size:15px;line-height:1.2}
.kct{font-size:9.5px;color:var(--mut);letter-spacing:.6px;margin-top:3px}
.kcar{display:flex;align-items:center;color:var(--mut);padding:0 7px;font-size:18px}
.ctx{display:flex;flex-direction:column;gap:14px;margin-top:4px}
.ctxg{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:13px 16px}
.ctxh{font-size:12px;font-weight:700;color:var(--txt);margin-bottom:9px}
.ctxb{display:flex;flex-wrap:wrap;gap:7px}
.ctxrow{display:inline-flex;align-items:center;gap:8px;background:var(--code);border:1px solid var(--line);
  border-radius:8px;padding:5px 10px;font-size:12.5px}
.ctxrow code{font-family:ui-monospace,Menlo,monospace}
.ctxo{color:var(--mut);font-size:11px}
.ctxpill{display:inline-block;background:var(--code);border:1px solid var(--line);border-radius:8px;
  padding:5px 10px;font-size:12px;font-family:ui-monospace,Menlo,monospace}
.flags{display:flex;gap:7px;flex-wrap:wrap;margin-top:16px}
.tacrow{display:flex;gap:8px;flex-wrap:wrap}
.tacm{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);border-radius:999px;padding:4px 12px;font-size:13px}
.tacm .tdot{width:9px;height:9px;border-radius:50%}
.tacm em{font-style:normal;font-size:10px;font-weight:800;letter-spacing:.5px;text-transform:uppercase;color:var(--mut)}
.tacm.new{border-width:1.5px}.tacm.new em.hot{color:var(--coral)}
.tacm.base{opacity:.66}
.flag{background:var(--code);border:1px solid var(--line);border-radius:999px;padding:3px 11px;font-size:12px}
.flag.hot{border-color:var(--coral);color:#f3a085}
.tlsvg{width:100%;height:auto;background:var(--panel2);border:1px solid var(--line);border-radius:12px}
.tlsvg .axis{stroke:var(--line)}.tlsvg .axislab{fill:var(--mut);font:10px sans-serif}
.tlsvg .recon{fill:var(--recon);opacity:.8}.tlsvg .sig{opacity:.95}
.tlsvg .labline{stroke:var(--line)}.tlsvg .lab{fill:var(--txt);font:600 11px ui-monospace,Menlo,monospace}
.flowwrap{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px;margin-top:6px;position:relative}
.flowctl{display:flex;gap:8px;justify-content:flex-end;margin-bottom:4px}
.flowbtn{background:var(--panel);border:1px solid var(--line);color:var(--mut);
  font:600 11px sans-serif;padding:5px 12px;border-radius:7px;cursor:pointer}
.flowbtn:hover{color:var(--txt);border-color:var(--mut)}
.flowhost{width:100%;overflow-x:auto}
.flowsvg2{width:100%;min-width:720px;height:auto;display:block;touch-action:none}
.flowsvg2 .flowcol{fill:var(--mut);font:600 11px sans-serif;text-transform:uppercase;letter-spacing:.05em}
.flowsvg2 .flownode{fill:var(--txt);font:600 12px ui-monospace,Menlo,monospace}
.flowsvg2 .flowscore{font:700 12px sans-serif}
.flowsvg2 .flowvia{fill:var(--mut);font:italic 10px sans-serif}
.flowsvg2 .flowtac{font:700 11px sans-serif}
.flowsvg2 .flowact{fill:var(--mut);font:11px ui-monospace,Menlo,monospace}
.flowsvg2 .flowedge{fill:var(--coral);font:italic 600 10px sans-serif}
.flowsvg2 .fx{opacity:0;transition:opacity .15s}
.flowsvg2 .fnode:hover .fx{opacity:1}
.flowsvg2 .fxt{fill:var(--mut);font:700 11px sans-serif}
.flowsvg2 .fnode:hover .fxt{fill:var(--coral)}
.flowlegend{color:var(--mut);font-size:12px;margin-top:12px;line-height:1.6}
.legend{color:var(--mut);font-size:12px;margin:8px 2px 0;display:flex;gap:18px}
.legend .dot{display:inline-block;width:9px;height:9px;border-radius:50%;vertical-align:middle;margin-right:5px}
.legend .dot.recon{background:var(--recon)}
.anolist{display:flex;flex-direction:column;gap:2px}
.ano{display:grid;grid-template-columns:230px 150px 1fr 42px 40px;align-items:center;gap:12px;padding:7px 4px;border-bottom:1px solid var(--line)}
.ano code{background:var(--code);padding:2px 6px;border-radius:4px;font-size:12px}
.ano .fc{font-size:12px;font-weight:600}.ano b{text-align:right;font-variant-numeric:tabular-nums}
.ano .cnt{color:var(--mut);font-size:12px;text-align:right}
@media(max-width:680px){.ano{grid-template-columns:1fr 60px}.ano .fc,.ano .bar{display:none}}
.raw{margin-top:16px}
.raw summary{cursor:pointer;color:var(--mut);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px}
table{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:10px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.5px}
td.mono,code{font-family:ui-monospace,Menlo,monospace}
code{background:var(--code);padding:1px 5px;border-radius:4px;font-size:12px}
.find{font-size:12px;color:var(--amber)}
tr.recon td{color:var(--mut)}td.tipo{white-space:nowrap;font-size:11px;font-weight:600}
tr.signal td.tipo{color:var(--coral)}tr.novel-write td.tipo{color:var(--amber)}tr.novel-perm td.tipo{color:#d4663a}
td.jsc{width:1%;white-space:nowrap;padding:4px 6px}
.jsbtn{cursor:pointer;background:none;border:1px solid var(--line);border-radius:5px;color:var(--mut);
  font:inherit;font-size:10.5px;font-weight:700;letter-spacing:.4px;padding:2px 7px;line-height:1.3}
.jsbtn:hover{color:var(--ink);border-color:var(--mut)}
.jsbtn .car{display:inline-block;transition:transform .15s}
.jsbtn.open .car{transform:rotate(90deg)}
tr.rawrow>td{padding:0;border-bottom:1px solid var(--line)}
tr.rawrow pre{margin:0;padding:11px 13px;max-height:360px;overflow:auto;background:var(--code);
  border-left:2px solid var(--coral);font-family:ui-monospace,Menlo,monospace;font-size:11.5px;
  line-height:1.45;color:var(--ink);white-space:pre;tab-size:2}
.cmp{margin-bottom:14px}
.cmp:last-child{margin-bottom:0}
.cmpn{font-family:ui-monospace,Menlo,monospace;font-size:12px;font-weight:600;margin-bottom:5px;
  color:var(--txt)}
.cmp .brow{grid-template-columns:110px 1fr 44px}
""" + _ch.CHART_CSS

    JS = _ch.CHART_JS + r"""
const body=document.body;
function persist(k,v){try{localStorage.setItem(k,v)}catch(e){}}
function read(k){try{return localStorage.getItem(k)}catch(e){return null}}
function setLang(l){body.classList.remove('lang-pt','lang-en');body.classList.add('lang-'+l);
  document.documentElement.lang=(l==='pt'?'pt-BR':'en');
  document.querySelectorAll('.toggle.lang button').forEach(b=>b.classList.toggle('active',b.dataset.lang===l));persist('ath-lang',l)}
function setTheme(t){body.classList.remove('theme-dark','theme-light');body.classList.add('theme-'+t);
  document.querySelectorAll('.toggle.theme button').forEach(b=>b.classList.toggle('active',b.dataset.theme===t));persist('ath-theme',t)}
document.querySelectorAll('.toggle.lang button').forEach(b=>b.addEventListener('click',()=>setLang(b.dataset.lang)));
document.querySelectorAll('.toggle.theme button').forEach(b=>b.addEventListener('click',()=>setTheme(b.dataset.theme)));
/* default EN + light: o workshop é em inglês, e tema escuro some no projetor.
   A escolha do usuário ainda persiste em localStorage. Antes isto autodetectava
   navigator.language e caía em PT em qualquer navegador não-inglês. */
setLang(read('ath-lang')||'en');
setTheme(read('ath-theme')||'light');
document.querySelectorAll('.jsbtn').forEach(function(b){
  b.addEventListener('click',function(){
    var raw=b.closest('tr')&&b.closest('tr').nextElementSibling;
    if(raw&&raw.classList.contains('rawrow')){
      if(raw.hasAttribute('hidden')){raw.removeAttribute('hidden');b.classList.add('open');}
      else{raw.setAttribute('hidden','');b.classList.remove('open');}
    }
  });
});
document.addEventListener('click',function(e){
  var t=e.target.closest('.tab'); if(!t) return;
  var bar=t.parentElement, sec=bar.parentElement, tabs=[].slice.call(bar.children), i=tabs.indexOf(t);
  var panels=sec.querySelector('.panels'); if(!panels) return;
  var ps=panels.children;
  for(var k=0;k<tabs.length;k++){tabs[k].classList.toggle('active',k===i);
    if(ps[k])ps[k].classList.toggle('active',k===i);}
});
""" + FLOW_JS

    header = (
        '<header><div class="toggles">'
        '<span class="toggle lang"><button data-lang="pt">PT-BR</button>'
        '<button data-lang="en" class="active">EN</button></span>'
        '<span class="toggle theme"><button data-theme="dark">Dark</button>'
        '<button data-theme="light" class="active">Light</button></span></div>'
        '<h1>AWS Threat Hunter <span class="k">·</span> '
        '<span class="pt">Veredito</span><span class="en">Verdict</span></h1>'
        f'<div class="sub"><span class="pt">Gerado em</span><span class="en">Generated</span> {generated}</div>'
        '</header>')

    return ('<!DOCTYPE html>\n<html lang="pt-BR"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>AWS Threat Hunter — Veredito</title><style>' + CSS + '</style></head>'
            '<body class="lang-en theme-light">' + header + '<main>' + statrow
            + '<div class="toptabs">'
            + '<button class="toptab active" data-tp="tp-find">'
            + _L2("Achados", "Findings") + '</button>'
            + '<button class="toptab" data-tp="tp-flow">'
            + _L2("Fluxo do ataque", "Attack flow") + '</button>'
            + '<button class="toptab" data-tp="tp-stats">'
            + _L2("Estatísticas", "Statistics") + '</button></div>'
            + '<div class="toppanel active" id="tp-find">' + findings + '</div>'
            + '<div class="toppanel" id="tp-flow">' + _verdict_flow_panel(verdicts) + '</div>'
            + '<div class="toppanel" id="tp-stats">' + _verdict_stats_panel(verdicts) + '</div>'
            + '</main><script>' + JS + '</script></body></html>')
