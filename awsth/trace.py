"""Timeline reverso: dado um finding (principal), reconstrói PRA TRÁS a cadeia
de origem — quem o criou, quem criou/assumiu o criador, até a raiz humana.

É a investigação de IR automatizada: começa no IOC final e puxa o fio pelos
eventos de origem (CreateUser, CreateRole, CreateAccessKey, AssumeRole).
"""
from __future__ import annotations
import json, html
from collections import defaultdict

# Eventos que ESTABELECEM ORIGEM: ligam um principal/recurso-alvo a quem o
# criou/modificou. Cada um lê o requestParameters certo. Cobre as ações de
# Persistence e PrivilegeEscalation do detectionDB que criam ou dão poder a um
# alvo nomeado (um novo ator ou um recurso que executa código).
#
# categorias:
#   IDENTITY  — cria/altera um principal (user, role, grupo, MFA, senha)
#   COMPUTE   — cria um recurso que EXECUTA código com uma role (backdoor de execução)
#   GRANT     — concede permissão a um principal existente (privesc no lugar)
ORIGIN_EVENTS = {
    # ---- IDENTITY: cria ou toma controle de um principal ----
    "CreateUser":              ("userName", "IDENTITY"),
    "CreateRole":              ("roleName", "IDENTITY"),
    "CreateAccessKey":         ("userName", "IDENTITY"),
    "CreateLoginProfile":      ("userName", "IDENTITY"),
    "UpdateLoginProfile":      ("userName", "IDENTITY"),
    "ChangePassword":          ("userName", "IDENTITY"),
    "CreateServiceLinkedRole": ("roleName", "IDENTITY"),
    "CreateVirtualMFADevice":  ("virtualMFADeviceName", "IDENTITY"),
    "EnableMFADevice":         ("userName", "IDENTITY"),
    "ResyncMFADevice":         ("userName", "IDENTITY"),
    # ---- GRANT: concede poder a um principal (privesc no lugar) ----
    "PutUserPolicy":           ("userName", "GRANT"),
    "PutRolePolicy":           ("roleName", "GRANT"),
    "PutGroupPolicy":          ("groupName", "GRANT"),
    "AttachUserPolicy":        ("userName", "GRANT"),
    "AttachRolePolicy":        ("roleName", "GRANT"),
    "AttachGroupPolicy":       ("groupName", "GRANT"),
    "AddUserToGroup":          ("userName", "GRANT"),
    "CreatePolicyVersion":     ("policyArn", "GRANT"),
    "SetDefaultPolicyVersion": ("policyArn", "GRANT"),
    "UpdateAssumeRolePolicy":  ("roleName", "GRANT"),
    "PassRole":                ("roleName", "GRANT"),
    # ---- COMPUTE: cria um recurso que EXECUTA com uma role (backdoor de execução) ----
    "RunInstances":            ("instancesSet", "COMPUTE"),
    "CreateFunction":          ("functionName", "COMPUTE"),
    "UpdateFunctionCode":      ("functionName", "COMPUTE"),
    "CreateService":           ("serviceName", "COMPUTE"),
    "UpdateService":           ("serviceName", "COMPUTE"),
    "RegisterTaskDefinition":  ("family", "COMPUTE"),
    "RunTask":                 ("taskDefinition", "COMPUTE"),
    "CreateDevEndpoint":       ("endpointName", "COMPUTE"),
    "CreateStack":             ("stackName", "COMPUTE"),
    "CreateStackSet":          ("stackSetName", "COMPUTE"),
    "CreateNotebookInstance":  ("notebookInstanceName", "COMPUTE"),
    "StartAutomationExecution":("documentName", "COMPUTE"),
    "CreateActivation":        ("defaultInstanceName", "COMPUTE"),
    "RegisterManagedInstance": ("", "COMPUTE"),
    # ---- SSM: execução remota em instância (lateral/execução) ----
    "SendCommand":             ("instanceIds", "COMPUTE"),
    "StartSession":            ("target", "COMPUTE"),
    "CreateDocument":          ("name", "COMPUTE"),
    "UpdateDocument":          ("name", "COMPUTE"),
}

# param de cada evento (retrocompat com o resto do módulo)
_PARAM = {k: v[0] for k, v in ORIGIN_EVENTS.items()}
_CATEGORY = {k: v[1] for k, v in ORIGIN_EVENTS.items()}

def _actor(ev):
    """Quem realizou a ação."""
    if ev.get("principal"):
        return ev["principal"]
    arn = ev.get("principal_arn") or ""
    if "assumed-role/" in arn:
        return arn.split("assumed-role/")[1].split("/")[-1]
    return arn.split("/")[-1] or ev.get("principal_type", "?")

def _raw(ev):
    r = ev.get("raw")
    if not r:
        return {}
    try:
        return json.loads(r) if isinstance(r, str) else r
    except Exception:
        return {}

def _target(ev):
    """O que foi criado/tocado (o alvo da ação de origem)."""
    name = ev.get("event_name")
    param = _PARAM.get(name)
    if param is None:
        return None
    rp = _raw(ev).get("requestParameters") or {}
    re_ = _raw(ev).get("responseElements") or {}
    # campos simples (a maioria)
    if param and param in rp:
        val = rp[param]
        if isinstance(val, str):
            return val.split("/")[-1] if "arn:" in val or "/" in val else val
    # campos compostos / recursos que nascem no responseElements
    if name == "RunInstances":
        items = (re_.get("instancesSet") or {}).get("items") or []
        return items[0].get("instanceId") if items else "ec2-instance"
    if name in ("CreateFunction", "UpdateFunctionCode"):
        return rp.get("functionName") or re_.get("functionName")
    if name == "SendCommand":
        ids = rp.get("instanceIds") or []
        return ids[0] if ids else "ssm-target"
    if name == "StartSession":
        return rp.get("target")
    if name in ("CreateService", "UpdateService"):
        return rp.get("serviceName") or (re_.get("service") or {}).get("serviceName")
    if name == "RegisterTaskDefinition":
        return rp.get("family")
    if name == "RunTask":
        td = rp.get("taskDefinition", "")
        return td.split("/")[-1].split(":")[0] if td else "ecs-task"
    if name in ("CreateStack", "CreateStackSet"):
        return rp.get("stackName") or rp.get("stackSetName")
    if name == "CreateNotebookInstance":
        return rp.get("notebookInstanceName")
    # fallback: tenta o param bruto mesmo sem match acima
    v = rp.get(param) if param else None
    return v if isinstance(v, str) else None

def _session(ev):
    """Extrai o session-name do arn de uma role assumida (ex: carol-sess)."""
    arn = ev.get("principal_arn") or ""
    if "assumed-role/" in arn:
        parts = arn.split("assumed-role/")[1].split("/")
        return parts[-1] if len(parts) > 1 else None
    return None

def _role_name(ev):
    """Nome da role de uma sessão assumida."""
    arn = ev.get("principal_arn") or ""
    if "assumed-role/" in arn:
        return arn.split("assumed-role/")[1].split("/")[0]
    return None

def build_chain(events, principal, max_depth=10):
    """Caminha pra trás: cadeia de quem criou `principal`, cronológica."""
    evs = list(events)
    created_by = defaultdict(list)
    assumes = []
    # mapa: role-name -> quem a assumiu (via AssumeRole roleArn)
    role_assumers = defaultdict(list)
    for e in evs:
        if e.get("event_name") in ORIGIN_EVENTS and _target(e):
            created_by[_target(e)].append(e)
        if e.get("event_name") == "AssumeRole":
            assumes.append(e)
            role_arn = (_raw(e).get("requestParameters") or {}).get("roleArn", "")
            if role_arn:
                rn = role_arn.split("/")[-1]
                role_assumers[rn].append(e)

    chain, seen = [], set()

    def walk(p, depth):
        if p in seen or depth > max_depth:
            return
        seen.add(p)
        # 1) criações de p por OUTRO ator
        for o in sorted(created_by.get(p, []), key=lambda e: e.get("event_time","")):
            creator = _actor(o)
            sess = _session(o)          # se o criador é uma sessão, mostra a sessão
            creator_label = sess or creator
            role = _role_name(o)        # e a role por trás
            if creator_label == p:
                continue
            chain.append({"target": p, "creator": creator_label,
                          "event": o["event_name"], "time": o.get("event_time",""),
                          "creator_ip": o.get("source_ip",""), "via_role": role,
                          "category": _CATEGORY.get(o["event_name"], "")})
            # rastreia quem assumiu essa role (liga sessão -> humano)
            linked = False
            if role and role in role_assumers:
                ar = min(role_assumers[role], key=lambda e: e.get("event_time",""))
                human = _actor(ar)
                if human != p and human not in seen:
                    chain.append({"target": creator_label, "creator": human,
                                  "event": "AssumeRole", "time": ar.get("event_time",""),
                                  "creator_ip": ar.get("source_ip",""), "via_role": role})
                    walk(human, depth+1)
                    linked = True
            # fallback: roleArn vazio (comum em logs reais) — liga a sessão ao
            # humano pelo nome (carol-sess -> carol) via AssumeRole desse ator
            if not linked and sess:
                base = sess.rsplit("-", 1)[0]  # carol-sess -> carol
                cand = [a for a in assumes if _actor(a) == base]
                if cand:
                    ar = min(cand, key=lambda e: e.get("event_time",""))
                    human = _actor(ar)
                    if human != creator_label and human not in seen:
                        chain.append({"target": creator_label, "creator": human,
                                      "event": "AssumeRole", "time": ar.get("event_time",""),
                                      "creator_ip": ar.get("source_ip",""), "via_role": role})
                        walk(human, depth+1)
                        linked = True
            if not linked:
                walk(creator_label, depth+1)

    walk(principal, 0)
    chain.sort(key=lambda l: l["time"])
    return chain

def render_key_text(access_key, info, chain, principal):
    L = []
    L.append("="*70)
    L.append(f"  PIVÔ POR CHAVE — {access_key}")
    L.append("="*70)
    kind = "temporária (STS)" if access_key.startswith("ASIA") else "de longo prazo (IAM)"
    L.append(f"\n  🔑 {access_key}  [{kind}]")
    L.append(f"     principal: {info.get('principal') or info.get('created_for') or '?'}"
             f" ({info.get('principal_type') or '?'})")
    if info.get("used_events"):
        L.append(f"     usada em {len(info['used_events'])} eventos "
                 f"({info.get('first_used','?')[:16]} → {info.get('last_used','?')[:16]})")
        L.append(f"     de {len(info['ips'])} IP(s): {info['ips'][:4]}")
        L.append(f"     ações: {info['actions'][:8]}")
    else:
        L.append(f"     ⚠ chave não foi USADA nos logs (só criada, ou uso fora da janela)")
    L.append("")

    # a ORIGEM da chave (quem a criou)
    if info.get("created_by"):
        L.append("  ── ORIGEM DA CHAVE ──")
        L.append(f"  🔨 criada em {info['created_at'][:16]}")
        L.append(f"     por: {info['created_by']}")
        L.append(f"     para o user: {info['created_for']}")
        L.append("")
    else:
        L.append("  ⚠ criação da chave não encontrada nos logs (pré-existente ou externa)")
        L.append("")

    # a CADEIA REVERSA do principal dono da chave
    if chain:
        L.append(f"  ── CADEIA DO PRINCIPAL ({principal}) ──\n")
        for i, k in enumerate(chain):
            arrow = "└─>" if i == len(chain)-1 else "├─>"
            cat = k.get("category","")
            tag = f"[{cat}] " if cat else ""
            L.append(f"  {arrow} {k['time'][:16]}  {k['creator']} {tag}--[{k['event']}]--> {k['target']}")
        L.append(f"\n  🔺 RAIZ: {chain[0]['creator']}")
    L.append("\n"+"="*70)
    return "\n".join(L)


def summarize(events, principal):
    acts = [e for e in events if e.get("principal") == principal or _actor(e) == principal]
    ips = sorted(set(e.get("source_ip","") for e in acts if e.get("source_ip")))
    uas = sorted(set((e.get("user_agent","") or "")[:40] for e in acts if e.get("user_agent")))
    days = sorted(set((e.get("event_time","") or "")[:10] for e in acts if e.get("event_time")))
    return {"events": len(acts), "ips": ips, "uas": uas, "days": days}

# ---------------------------------------------------------------------------
# PIVÔ POR CHAVE DE ACESSO (AKIA/ASIA)
# Numa investigação real você quase nunca começa pelo nome do principal — começa
# por uma CHAVE vazada (achada num repo, num alerta do GuardDuty, num paste).
# Este pivô resolve: chave -> qual principal ela é -> quem a criou -> raiz.
# ---------------------------------------------------------------------------

def _key_in_event(ev):
    """A accessKeyId que ASSINOU este evento (quem usou a chave)."""
    raw = _raw(ev)
    ui = raw.get("userIdentity") or {}
    ak = ui.get("accessKeyId", "")
    # em role assumida, a chave temporária (ASIA) fica no sessionContext/topo
    if not ak and ui.get("type") == "AssumedRole":
        ak = ui.get("accessKeyId", "")
    return ak

def _key_created_in_event(ev):
    """A accessKeyId CRIADA por um CreateAccessKey (o nascimento da chave)."""
    if ev.get("event_name") != "CreateAccessKey":
        return None, None
    re_ = _raw(ev).get("responseElements") or {}
    ak = (re_.get("accessKey") or {})
    return ak.get("accessKeyId"), ak.get("userName")

def resolve_key(events, access_key):
    """Dada uma chave AKIA/ASIA, descobre TUDO sobre ela:
       - qual principal ela é (quem a usou)
       - quando/por quem foi criada (a origem)
       - o que ela fez (as ações)
    Retorna dict com principal, creation-event e atividade."""
    evs = list(events)
    info = {"key": access_key, "principal": None, "principal_type": None,
            "created_by": None, "created_at": None, "created_for": None,
            "used_events": [], "first_used": None, "last_used": None,
            "ips": set(), "actions": set()}

    for e in evs:
        # a chave assinou este evento?
        if _key_in_event(e) == access_key:
            info["used_events"].append(e)
            info["ips"].add(e.get("source_ip",""))
            info["actions"].add(e.get("event_name",""))
            if not info["principal"]:
                info["principal"] = e.get("principal")
            if not info["principal_type"] and e.get("principal_type"):
                info["principal_type"] = e.get("principal_type")
        # a chave nasceu aqui?
        ak, for_user = _key_created_in_event(e)
        if ak == access_key:
            info["created_by"] = _actor(e)
            info["created_at"] = e.get("event_time")
            info["created_for"] = for_user
            # se a chave é ASIA (temporária), o "principal" é o for_user
            if not info["principal"]:
                info["principal"] = for_user

    if info["used_events"]:
        times = sorted(e.get("event_time","") for e in info["used_events"])
        info["first_used"], info["last_used"] = times[0], times[-1]
    info["ips"] = sorted(x for x in info["ips"] if x)
    info["actions"] = sorted(x for x in info["actions"] if x)
    return info

def trace_from_key(events, access_key):
    """Pivô completo: da chave até a raiz da cadeia.
    Retorna (key_info, chain) — a chave resolvida + a cadeia reversa do principal."""
    info = resolve_key(events, access_key)
    principal = info.get("created_for") or info.get("principal")
    chain = build_chain(events, principal) if principal else []
    return info, chain, principal

def render_text(principal, chain, summ):
    L = []
    L.append("="*70)
    L.append(f"  TIMELINE REVERSO — finding: {principal}")
    L.append("="*70)
    L.append(f"\n  🎯 {principal} — {summ['events']} eventos")
    if summ["days"]:
        L.append(f"     janela {summ['days'][0]} → {summ['days'][-1]} ({len(summ['days'])} dias)")
    L.append(f"     IPs ({len(summ['ips'])}): {summ['ips'][:5]}{' ...' if len(summ['ips'])>5 else ''}")
    L.append(f"     ferramentas: {summ['uas'][:3]}")
    L.append("")
    if not chain:
        L.append("  ⚠ sem origem rastreável (pré-existente, credencial externa, ou req vazio)")
    else:
        L.append("  PUXANDO O FIO PRA TRÁS:\n")
        for i, k in enumerate(chain):
            arrow = "└─>" if i == len(chain)-1 else "├─>"
            cat = k.get("category", "")
            tag = f"[{cat}] " if cat else ""
            L.append(f"  {arrow} {k['time']}  {k['creator']} (IP {k['creator_ip']})")
            L.append(f"      {tag}--[{k['event']}]--> {k['target']}\n")
        L.append(f"  🔺 RAIZ: {chain[0]['creator']}  (em {chain[0]['time']})")
    L.append("\n"+"="*70)
    return "\n".join(L)

def render_html(principal, chain, summ, title="Reverse Timeline", key_info=None, access_key=None):
    root = chain[0]["creator"] if chain else "(sem origem)"
    def esc(s): return html.escape(str(s))
    rows = []
    # o finding no topo
    rows.append(f"""<div class="node finding">
      <div class="dot"></div>
      <div class="card">
        <div class="hdr">🎯 {esc(principal)} <span class="tag">FINDING</span></div>
        <div class="meta">{summ['events']} eventos · {len(summ['days'])} dias · {len(summ['ips'])} IP(s)</div>
        <div class="meta">ferramentas: {esc(', '.join(summ['uas'][:2]))}</div>
      </div></div>""")
    for k in chain:
        cat = k.get("category", "")
        cat_html = f'<span class="cat cat-{esc(cat.lower())}">{esc(cat)}</span> ' if cat else ""
        rows.append(f"""<div class="node">
      <div class="dot"></div>
      <div class="card">
        <div class="time">{esc(k['time'])}</div>
        <div class="edge"><b>{esc(k['creator'])}</b> <span class="ip">{esc(k['creator_ip'])}</span></div>
        <div class="act">{cat_html}──[{esc(k['event'])}]──▶ {esc(k['target'])}</div>
      </div></div>""")
    rows.append(f"""<div class="node root">
      <div class="dot"></div>
      <div class="card">
        <div class="hdr">🔺 RAIZ: {esc(root)}</div>
        <div class="meta">o ator original que iniciou a cadeia</div>
      </div></div>""")
    body = "\n".join(rows)
    keypanel = ""
    if key_info and access_key:
        ki = key_info
        kind = "long-lived (IAM)" if str(access_key).startswith("AKIA") else "temporary (STS)"
        used = ki.get("used_events") or []
        ips = sorted(ki.get("ips") or [])
        acts = sorted(ki.get("actions") or [])
        first = used[0].get("event_time", "")[:16] if used else ""
        last = used[-1].get("event_time", "")[:16] if used else ""
        origin = ""
        if ki.get("created_at"):
            origin = (f'<div class="korigin"><b>Key origin</b>'
                      f'<div class="krow">created at <code>{esc(str(ki["created_at"])[:16])}</code></div>'
                      f'<div class="krow">by <code>{esc(ki.get("created_by",""))}</code></div>'
                      f'<div class="krow">for user <code>{esc(ki.get("created_for",""))}</code></div></div>')
        keypanel = f"""<div class="keycard">
  <div class="khdr">🔑 {esc(access_key)} <span class="ktag">{esc(kind)}</span></div>
  <div class="krow">principal <code>{esc(ki.get("principal",""))}</code>
      <span class="ptype">{esc(ki.get("principal_type",""))}</span></div>
  <div class="krow">used in <b>{len(used)}</b> events ({esc(first)} → {esc(last)})</div>
  <div class="krow">from {len(ips)} IP(s): <code>{esc(", ".join(ips[:4]))}</code></div>
  <div class="krow">actions: <code>{esc(", ".join(acts[:10]))}</code></div>
  {origin}
</div>"""

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>{esc(title)} — {esc(principal)}</title>
<style>
:root{{--ink:#15181A;--teal:#3B6762;--red:#A8412C;--mut:#6E7B79;--line:#d8dedd}}
body{{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);background:#f6f8f8;margin:0;padding:32px}}
.wrap{{max-width:760px;margin:0 auto}}
h1{{font-size:20px;margin:0 0 4px}} .sub{{color:var(--mut);margin:0 0 28px}}
.chain{{position:relative;padding-left:28px}}
.chain::before{{content:'';position:absolute;left:7px;top:8px;bottom:8px;width:2px;background:var(--line)}}
.node{{position:relative;margin:0 0 18px}}
.dot{{position:absolute;left:-25px;top:6px;width:12px;height:12px;border-radius:50%;background:var(--teal);border:2px solid #fff;box-shadow:0 0 0 2px var(--teal)}}
.node.finding .dot{{background:var(--red);box-shadow:0 0 0 2px var(--red)}}
.node.root .dot{{background:var(--ink);box-shadow:0 0 0 2px var(--ink)}}
.card{{background:#fff;border:1px solid var(--line);border-radius:10px;padding:12px 16px}}
.hdr{{font-weight:700;font-size:16px}}
.tag{{background:var(--red);color:#fff;font-size:11px;padding:2px 7px;border-radius:6px;margin-left:6px;vertical-align:middle}}
.meta{{color:var(--mut);font-size:13px}}
.time{{color:var(--mut);font-size:12px;font-variant-numeric:tabular-nums}}
.edge{{margin-top:2px}} .ip{{color:var(--mut);font-size:12px;margin-left:6px}}
.act{{color:var(--teal);font-size:13px;margin-top:2px;font-family:ui-monospace,monospace}}
.cat{{font-size:10px;font-weight:700;padding:1px 6px;border-radius:5px;margin-right:6px;font-family:-apple-system,sans-serif}}
.cat-identity{{background:#5F5480;color:#fff}}
.cat-grant{{background:#A6761D;color:#fff}}
.cat-compute{{background:#A8412C;color:#fff}}
.keycard{{background:#fff;border:1px solid var(--line);border-left:3px solid var(--red);
  border-radius:10px;padding:14px 18px;margin:0 0 26px}}
.khdr{{font-weight:700;font-size:16px;font-family:ui-monospace,monospace;margin-bottom:8px}}
.ktag{{background:var(--mut);color:#fff;font-size:11px;padding:2px 7px;border-radius:6px;
  margin-left:6px;vertical-align:middle;font-family:-apple-system,sans-serif}}
.krow{{color:var(--mut);font-size:13px;margin:3px 0}}
.krow code{{color:var(--ink);font-family:ui-monospace,monospace;font-size:12.5px}}
.ptype{{font-size:11px;color:var(--mut)}}
.korigin{{margin-top:10px;padding-top:9px;border-top:1px solid var(--line)}}
.korigin b{{color:var(--red);font-size:11px;letter-spacing:.06em;text-transform:uppercase}}
</style></head><body><div class="wrap">
<h1>Reverse Timeline — {esc(principal)}</h1>
<p class="sub">Origin chain reconstructed, from the finding back to the root · Clavis Security</p>
{keypanel}
<div class="chain">{body}</div>
</div></body></html>"""
