"""diffDB + Signal score: o coração analítico.

Compara a atividade de uma janela de **observação** com o **baseline**
(userDB) de cada principal e cruza os desvios com o detectionDB.

Princípio de alta confiança (do enunciado do workshop): um alerta só importa
quando a ação (a) **desvia** do histórico do principal **e** (b) **casa** com
uma TTP conhecida no detectionDB.

Modelo do Signal score (transparente, em [0,1]) — blend de 3 sub-scores:

    S (severidade) = média das top-3 ações            # densidade de TTP (não só o pico)
    B (cobertura)  = min(1, n_taticas / 5)         # amplitude na kill-chain
    D (desvio)     = min(1, (n_taticas_novas + 0.7*n_ctx_novo + principal_novo) / 5)
    signal = 0.40*S + 0.20*B + 0.40*D

Cada sub-score é 0–1 e contribui de forma visível (o painel "por que pontuou"
mostra as três barras), então o Signal **diferencia** achados em vez de saturar
em 1.0. `n_ctx_novo` soma "primeira vez visto": IP/região/serviço novos e escrita
nova fora do catálogo; `n_taticas_novas` são as táticas do achado que o principal
**não** tinha no baseline (desvio de verdade). Uma **ação de gestão de permissão
nova e fora do detectionDB** (`*Policy`/`AccessKey`/`LoginProfile`) pontua por si
na severidade — preenche lacunas do catálogo sem abrir mão da ideia de desvio.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .detectiondb import DetectionDB
from .events import classify_action
from .store import role_actor, build_assume_map


# ---------------------------------------------------------------------------
# Exclusões
# ---------------------------------------------------------------------------

def _matches_any(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(name, p) or name == p for p in patterns)


def load_ignore_patterns(path: str) -> list[str]:
    """Lê uma ignore-list de principals (um padrão por linha).

    Formato: o **nome do principal como aparece no relatório** (IAMUser → userName;
    AssumedRole → nome da role, não o ARN da sessão), com glob (``ci-*``). Linhas em
    branco e que começam com ``#`` são ignoradas.
    """
    pats: list[str] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line:
                    pats.append(line)
    except OSError:
        return []
    return pats


def is_excluded(principal: str, principal_type: str,
                exclude_principals: Iterable[str],
                exclude_roles: Iterable[str]) -> bool:
    """Exclui se o nome casar com exclude_principals, ou se for AssumedRole
    e casar com exclude_roles. Padrões aceitam glob (``svc-*``)."""
    if exclude_principals and _matches_any(principal, exclude_principals):
        return True
    if exclude_roles and principal_type == "AssumedRole" and _matches_any(principal, exclude_roles):
        return True
    return False


# ---------------------------------------------------------------------------
# Estruturas de resultado
# ---------------------------------------------------------------------------

RISK_BANDS = [
    (0.85, "Critical"),
    (0.65, "High"),
    (0.40, "Medium"),
    (0.15, "Low"),
    (0.0,  "Info"),
]


def risk_band(score: float) -> str:
    for threshold, label in RISK_BANDS:
        if score >= threshold:
            return label
    return "Info"


@dataclass
class AnomalousAction:
    action: str
    count: int
    detection_score: float
    findings: list[str]
    top_finding: str
    first_seen: str
    last_seen: str
    new_to_principal: bool = True
    # sucesso vs tentativa: um evento com errorCode é uma TENTATIVA (o atacante
    # tentou mas falhou — negação, throttle, validação...). Uma ação pode ter as
    # duas contagens (tentada 3×, 1 com sucesso, 2 falhas). "só tentativa" =
    # attempts > 0 e successes == 0: o TTP casou mas nunca executou de fato.
    successes: int = 0
    attempts: int = 0

    @property
    def only_attempts(self) -> bool:
        """Casou TTP mas NUNCA teve sucesso — sinal, porém de menor criticidade."""
        return self.attempts > 0 and self.successes == 0


@dataclass
class PrincipalVerdict:
    principal: str
    principal_type: str
    signal_score: float
    base_signal: float
    risk: str
    new_principal: bool                       # não existia no baseline
    tactics: list[str]                         # cobertura de kill-chain
    anomalous_actions: list[AnomalousAction]
    new_regions: list[str]
    new_ips: list[str]
    obs_event_count: int
    recon_count: int = 0
    new_services: list[str] = field(default_factory=list)   # serviços nunca usados pelo principal
    novel_writes: list[str] = field(default_factory=list)   # ações write novas fora do catálogo
    timeline: list[dict] = field(default_factory=list)
    baseline_tactics: list[str] = field(default_factory=list)  # táticas já presentes no baseline
    sev: float = 0.0          # severidade (pico de TTP)
    coverage: float = 0.0     # cobertura da kill-chain
    deviation: float = 0.0    # desvio do baseline
    sso_users: list = field(default_factory=list)   # (usuário SSO, count) p/ roles AWSReservedSSO_
    tools: list = field(default_factory=list)        # ferramentas ofensivas prováveis (flag, não score)
    permset: str = ""                                # p/ IdentityCenterUser: a role/permission set assumida
    xaccts: list = field(default_factory=list)        # contas cross-account assumidas na observação (flag)
    all_attempts: bool = False   # casou TTP mas NENHUMA ação teve sucesso (só tentativas)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["anomalous_actions"] = [a.__dict__ for a in self.anomalous_actions]
        return d


# ---------------------------------------------------------------------------
# Motor
# ---------------------------------------------------------------------------

# Ações de gestão de permissão NOVAS e fora do catálogo pontuam com este peso
# (preenche lacunas do detectionDB; é deliberadamente modesto — banda Medium isolada).
NOVEL_PERM_SCORE = 0.45


W_SEV, W_COV, W_DEV = 0.40, 0.20, 0.40   # pesos do blend do Signal
_SEV_TOPK = 3   # severidade = média das top-k ações (densidade de TTP, não só o pico)
# Rebaixamento por tentativa (ação que casou TTP mas nunca teve sucesso):
ATTEMPT_SEV_FACTOR = 0.5     # severidade da ação só-tentativa é multiplicada por isto
ALL_ATTEMPTS_CEILING = 0.64  # teto do signal quando NADA teve sucesso (fica < High->
#                              Critical; sinaliza mas com criticidade contida)


def _blend_score(scored_actions: dict[str, float], n_tactics: int,
                 n_new_tactics: int, n_new_ctx: int,
                 new_principal: bool) -> tuple[float, float, float, float]:
    """Signal = 0.4·Severidade + 0.2·Cobertura + 0.4·Desvio (cada sub-score 0–1).

    Severidade = média das top-``_SEV_TOPK`` ações (premia densidade de TTPs fortes,
    não só a pior). Retorna ``(sev, cov, dev, signal)``.
    """
    top = sorted(scored_actions.values(), reverse=True)[:_SEV_TOPK]
    sev = sum(top) / len(top) if top else 0.0            # severidade (densidade de TTP)
    cov = min(1.0, n_tactics / 5.0)                       # amplitude na kill-chain
    dev_pts = n_new_tactics + 0.7 * n_new_ctx + (1.0 if new_principal else 0.0)
    dev = min(1.0, dev_pts / 5.0)                         # desvio comportamental
    signal = W_SEV * sev + W_COV * cov + W_DEV * dev
    return round(sev, 4), round(cov, 4), round(dev, 4), round(signal, 4)


def analyze_principal(
    principal: str,
    principal_type: str,
    baseline_actions: dict[str, dict],     # action -> {count, first_seen, last_seen}
    baseline_regions: set[str],
    baseline_ips: set[str],
    obs_events: list[dict],                # eventos da janela de observação
    detection_db: DetectionDB,
    new_principal: bool = False,
) -> Optional[PrincipalVerdict]:
    """Calcula o veredito de um principal. Retorna None se não há sinal."""
    anomalous: dict[str, AnomalousAction] = {}
    scored: dict[str, float] = {}
    tactics: set[str] = set()
    new_regions: set[str] = set()
    new_ips: set[str] = set()
    timeline: list[dict] = []
    recon: list[dict] = []
    sso_seen: dict[str, int] = {}
    baseline_services = {a.split(":", 1)[0] for a in baseline_actions}
    baseline_tactics: set[str] = set()
    for a in baseline_actions:
        d = detection_db.lookup(a)
        if d:
            baseline_tactics.update(d.findings)
    new_services: set[str] = set()
    novel_writes: set[str] = set()

    for ev in obs_events:
        action = ev["action"]
        is_new_action = action not in baseline_actions
        det = detection_db.lookup(action)

        # contexto novo
        reg, ip = ev.get("aws_region") or "", ev.get("source_ip") or ""
        if reg and reg not in baseline_regions:
            new_regions.add(reg)
        if ip and ip not in baseline_ips:
            new_ips.add(ip)
        svc = action.split(":", 1)[0]
        if svc and svc not in baseline_services:
            new_services.add(svc)
        su = role_actor(principal, ev.get("principal_arn"))  # pessoa por trás da role
        if su and su != principal:
            sso_seen[su] = sso_seen.get(su, 0) + 1

        # Só vira sinal o que DESVIA (novo p/ principal) E casa com TTP.
        if is_new_action and det is not None:
            aa = anomalous.get(action)
            if aa is None:
                aa = AnomalousAction(
                    action=action, count=0, detection_score=det.score,
                    findings=list(det.findings), top_finding=det.top_finding,
                    first_seen=ev["event_time"], last_seen=ev["event_time"],
                )
                anomalous[action] = aa
            aa.count += 1
            # sucesso vs tentativa: QUALQUER errorCode marca a tentativa (negação,
            # throttle, validação, credencial). errorCode vazio = executou.
            if (ev.get("error_code") or "").strip():
                aa.attempts += 1
            else:
                aa.successes += 1
            aa.last_seen = max(aa.last_seen, ev["event_time"])
            aa.first_seen = min(aa.first_seen, ev["event_time"])
            scored[action] = det.score
            tactics.update(det.findings)
            timeline.append({
                "event_time": ev["event_time"],
                "action": action,
                "finding": det.top_finding,
                "score": det.score,
                "aws_region": reg,
                "source_ip": ip,
                "error_code": ev.get("error_code", ""),
                "event_id": ev.get("event_id", ""),
                "user_agent": ev.get("user_agent", ""),
                "raw": ev.get("raw", ""),
                "kind": "signal",
            })
        elif is_new_action:
            # Ação NOVA fora do catálogo. Classificamos para não descartar sinal:
            #   read  -> reconhecimento (contexto, não pontua)
            #   perm  -> gestão de identidade/permissão: PONTUA (preenche lacuna do DB)
            #   write -> mutação relevante: entra como CONTEXTO (não acende sozinha)
            kind = classify_action(action, read_only=ev.get("read_only"))
            base_ev = {
                "event_time": ev["event_time"], "action": action,
                "score": 0.0, "aws_region": reg, "source_ip": ip,
                "error_code": ev.get("error_code", ""),
                "event_id": ev.get("event_id", ""),
                "user_agent": ev.get("user_agent", ""),
                "raw": ev.get("raw", ""),
            }
            if kind == "perm":
                finding = "Gestão de permissão nova (fora do catálogo)"
                aa = anomalous.get(action)
                if aa is None:
                    aa = AnomalousAction(
                        action=action, count=0, detection_score=NOVEL_PERM_SCORE,
                        findings=[finding], top_finding=finding,
                        first_seen=ev["event_time"], last_seen=ev["event_time"],
                    )
                    anomalous[action] = aa
                aa.count += 1
                aa.last_seen = max(aa.last_seen, ev["event_time"])
                aa.first_seen = min(aa.first_seen, ev["event_time"])
                scored[action] = max(scored.get(action, 0.0), NOVEL_PERM_SCORE)
                # NÃO adiciona tática aqui: táticas MITRE vêm SÓ do detectionDB. O novel-perm
                # pontua e flaga "Gestão de permissão nova", mas não reivindica PrivilegeEscalation
                # (a ação não está catalogada — não sabemos a tática de verdade).
                timeline.append({**base_ev, "finding": finding,
                                 "score": NOVEL_PERM_SCORE, "kind": "novel-perm"})
            elif kind == "write":
                novel_writes.add(action)
                timeline.append({**base_ev, "finding": "(escrita nova, fora do catálogo)",
                                 "kind": "novel-write"})
            else:
                recon.append({**base_ev, "finding": "(reconhecimento)", "kind": "recon"})

    if not scored and not new_principal:
        return None

    # --- rebaixamento por TENTATIVA -------------------------------------
    # Uma ação que casou TTP mas nunca teve sucesso (só errorCode) é uma
    # tentativa: ainda é sinal (a conjunção vale), mas de MENOR criticidade —
    # o atacante sondou, não executou. Rebaixa a severidade DESSA ação por um
    # fator, proporcional. Assim o principal cai na medida em que o ataque dele
    # foi só tentativa, sem degrau arbitrário de banda.
    scored_eff = dict(scored)
    for act, aa in anomalous.items():
        if aa.only_attempts and act in scored_eff:
            scored_eff[act] = scored_eff[act] * ATTEMPT_SEV_FACTOR

    # "nunca teve sucesso em NADA": todas as ações com TTP foram só tentativa.
    # É o perfil do frank (FP) e de quem sonda permissões sem conseguir. Sinaliza,
    # mas com teto de criticidade — não pode passar de High por tentativas.
    ttp_actions = [aa for aa in anomalous.values() if aa.attempts or aa.successes]
    all_attempts = bool(ttp_actions) and all(aa.only_attempts for aa in ttp_actions)

    n_new_ctx = len(new_regions) + len(new_ips) + len(new_services) + len(novel_writes)
    n_new_tactics = len(set(tactics) - baseline_tactics)
    sev, cov, dev, signal = _blend_score(
        scored_eff, len(tactics), n_new_tactics, n_new_ctx, new_principal)
    # principal totalmente novo recebe um piso mínimo de atenção
    if new_principal:
        signal = max(signal, 0.15)
    # sem NENHUM sucesso: teto de criticidade (fica sinalizado, mas não Critical)
    if all_attempts:
        signal = min(signal, ALL_ATTEMPTS_CEILING)

    # reconhecimento entra como contexto (limitado p/ não inundar a tabela)
    recon_count = len(recon)
    timeline.extend(recon[:80])
    timeline.sort(key=lambda x: x["event_time"])
    return PrincipalVerdict(
        principal=principal,
        principal_type=principal_type,
        signal_score=signal,
        base_signal=sev,
        risk=risk_band(signal),
        new_principal=new_principal,
        tactics=sorted(tactics),
        baseline_tactics=sorted(baseline_tactics),
        sev=sev,
        coverage=cov,
        deviation=dev,
        anomalous_actions=sorted(anomalous.values(),
                                 key=lambda a: a.detection_score, reverse=True),
        new_regions=sorted(new_regions),
        new_ips=sorted(new_ips),
        new_services=sorted(new_services),
        novel_writes=sorted(novel_writes),
        obs_event_count=len(obs_events),
        recon_count=recon_count,
        timeline=timeline,
        sso_users=sorted(sso_seen.items(), key=lambda kv: -kv[1]),
        all_attempts=all_attempts,
    )


# =====================================================================
# diffDB — o diff "puro" (sem o portão de sinal)
# =====================================================================
@dataclass
class PrincipalDiff:
    """O desvio de UM principal na janela de observação, classificado nos 4 ramos.

    O diffDB NÃO decide: ele isola o que é NOVO e marca o que já bate com o
    detectionDB. Quem aplica a conjunção, pontua e abre o finding é o verdict
    (etapa 5) — por isso aqui falamos em `verdict_candidate`, não em "finding".

    Diferente de analyze_principal(), NÃO descarta quem não tem sinal: é isso que
    permite mostrar 'desviou, mas não vira alerta' — o ponto pedagógico do diffDB.
    """

    principal: str
    principal_type: str
    obs_event_count: int
    new_principal: bool = False
    baseline_action_count: int = 0
    known_events: int = 0                                    # eventos que JÁ eram do baseline
    signal: list = field(default_factory=list)               # (action, count, score, tactic)
    novel_perm: list = field(default_factory=list)           # (action, count)
    novel_write: list = field(default_factory=list)          # (action, count)
    recon: list = field(default_factory=list)                # (action, count)
    new_services: list = field(default_factory=list)
    new_regions: list = field(default_factory=list)
    new_ips: list = field(default_factory=list)
    timehist: list = field(default_factory=list)   # (bucket 'YYYY-MM-DDTHH', n) só dos eventos NOVOS
    sso_permsets: list = field(default_factory=list)  # p/ IdentityCenterUser: 'via <permission set>'

    @property
    def verdict_candidate(self) -> bool:
        """Vai para o verdict (etapa 5) — que é quem decide se abre finding.

        Só ① (desvio ∩ detectionDB) e ② (novel-perm) seguem adiante; ③/④ ficam
        no diff como contexto que alimenta o componente de desvio (D).
        """
        return bool(self.signal or self.novel_perm or self.new_principal)

    @property
    def deviated(self) -> bool:
        return bool(self.signal or self.novel_perm or self.novel_write or self.recon
                    or self.new_services or self.new_regions or self.new_ips)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["verdict_candidate"] = self.verdict_candidate
        return d


def diff_principal(
    principal: str,
    principal_type: str,
    baseline_actions: dict[str, dict],
    baseline_regions: set[str],
    baseline_ips: set[str],
    obs_events: list[dict],
    detection_db: DetectionDB,
    new_principal: bool = False,
) -> PrincipalDiff:
    """Classifica cada evento da observação em um dos 4 ramos do diffDB.

    Usa exatamente as mesmas regras do analyze_principal:
      ① novo + catalogado no detectionDB -> correlacionado (candidato ao verdict, com tática)
      ② novo + perm fora do catálogo     -> novel-perm     (candidato ao verdict, sem tática)
      ③ novo + write fora do catálogo    -> novel-write    (contexto p/ o desvio D)
      ④ novo + read  fora do catálogo    -> recon          (só contexto)
      (não-novo                    -> known, é o baseline se repetindo)
    """
    baseline_services = {a.split(":", 1)[0] for a in baseline_actions}
    sig: dict[str, list] = {}
    perm: dict[str, int] = {}
    write: dict[str, int] = {}
    recon: dict[str, int] = {}
    new_services: set[str] = set()
    new_regions: set[str] = set()
    new_ips: set[str] = set()
    thist: dict[str, int] = {}
    known = 0

    for ev in obs_events:
        action = ev["action"]
        reg, ip = ev.get("aws_region") or "", ev.get("source_ip") or ""
        if reg and reg not in baseline_regions:
            new_regions.add(reg)
        if ip and ip not in baseline_ips:
            new_ips.add(ip)
        svc = action.split(":", 1)[0]
        if svc and svc not in baseline_services:
            new_services.add(svc)

        if action in baseline_actions:
            known += 1
            continue
        t = ev.get("event_time") or ""
        if t:
            thist[t[:13]] = thist.get(t[:13], 0) + 1

        det = detection_db.lookup(action)
        if det is not None:                                  # ① SIGNAL
            e = sig.get(action)
            if e is None:
                sig[action] = [action, 1, det.score, det.top_finding]
            else:
                e[1] += 1
            continue
        kind = classify_action(action, read_only=ev.get("read_only"))
        if kind == "perm":                                   # ② NOVEL-PERM
            perm[action] = perm.get(action, 0) + 1
        elif kind == "write":                                # ③ novel-write
            write[action] = write.get(action, 0) + 1
        else:                                                # ④ recon
            recon[action] = recon.get(action, 0) + 1

    return PrincipalDiff(
        principal=principal,
        principal_type=principal_type,
        obs_event_count=len(obs_events),
        new_principal=new_principal,
        baseline_action_count=len(baseline_actions),
        known_events=known,
        signal=sorted(sig.values(), key=lambda r: -r[2]),
        novel_perm=sorted(perm.items(), key=lambda kv: -kv[1]),
        novel_write=sorted(write.items(), key=lambda kv: -kv[1]),
        recon=sorted(recon.items(), key=lambda kv: -kv[1]),
        new_services=sorted(new_services),
        new_regions=sorted(new_regions),
        new_ips=sorted(new_ips),
        timehist=sorted(thist.items()),
    )


def run_diff(
    event_store,
    baseline_store,
    detection_db: DetectionDB,
    obs_start: Optional[str] = None,
    obs_end: Optional[str] = None,
    exclude_principals: Optional[list[str]] = None,
    exclude_roles: Optional[list[str]] = None,
    show_sso_roles: bool = False,
) -> list[PrincipalDiff]:
    """diffDB de TODOS os principals da janela de observação (inclusive sem sinal).

    Identity Center: o cloudtrailDB só conhece a role AWSReservedSSO_*, mas o
    userDB tem baseline por PESSOA. Diferenciar contra o baseline da role seria
    comparar o heitor com a união heitor+larissa — exatamente o colapso que este
    workshop denuncia. Então resolvemos o usuário do session name e diferenciamos
    cada um contra o SEU baseline, igual o run_verdict já faz.
    --show-sso-roles traz a role agregada de volta.
    """
    exclude_principals = exclude_principals or []
    exclude_roles = exclude_roles or []
    known_principals = {r["principal"] for r in baseline_store.principals()}
    out: list[PrincipalDiff] = []
    sso_events: dict[str, list] = {}
    sso_permsets: dict[str, set] = {}
    # mapa role->ator (mesmo do run_verdict): resolve carol->power-user-role
    _all_obs = list(event_store.iter_events(start=obs_start, end=obs_end))
    assume_map = build_assume_map(_all_obs)

    for p in event_store.list_principals():
        principal = p["principal"]
        ptype = p["principal_type"] or ""
        if is_excluded(principal, ptype, exclude_principals, exclude_roles):
            continue
        obs = list(event_store.iter_events(principal=principal, start=obs_start, end=obs_end))
        if not obs:
            continue

        is_sso_role = principal.startswith("AWSReservedSSO_")
        # Role assumida (SSO ou AssumeRole) -> eventos com ATOR vão para a PESSOA,
        # os sem ator (role de serviço) SEGUEM na role. Resolve POR EVENTO.
        is_role = ptype in ("AssumedRole", "assumed-role") or is_sso_role
        if is_role and not show_sso_roles:
            role_events = []
            for ev in obs:
                actor = role_actor(principal, ev.get("principal_arn"), assume_map)
                if actor and actor != principal:
                    sso_events.setdefault(actor, []).append(ev)
                    sso_permsets.setdefault(actor, set()).add(principal)
                else:
                    role_events.append(ev)
            if not role_events:
                continue
            obs = role_events
        elif is_role and show_sso_roles:
            # a role É listada, mas ainda queremos a PESSOA como diff próprio
            for ev in obs:
                actor = role_actor(principal, ev.get("principal_arn"), assume_map)
                if actor and actor != principal:
                    sso_events.setdefault(actor, []).append(ev)
                    sso_permsets.setdefault(actor, set()).add(principal)

        out.append(diff_principal(
            principal, ptype,
            baseline_store.known_actions(principal),
            set(baseline_store.known_attrs(principal, "region")),
            set(baseline_store.known_attrs(principal, "ip")),
            obs, detection_db,
            new_principal=principal not in known_principals,
        ))

    for su, evs in sso_events.items():
        from_sso = any(r.startswith("AWSReservedSSO_") for r in sso_permsets.get(su, ()))
        person_type = "IdentityCenterUser" if from_sso else "AssumeRoleUser"
        if is_excluded(su, person_type, exclude_principals, exclude_roles):
            continue
        d = diff_principal(
            su, person_type,
            baseline_store.known_actions(su),
            set(baseline_store.known_attrs(su, "region")),
            set(baseline_store.known_attrs(su, "ip")),
            evs, detection_db,
            new_principal=su not in known_principals,
        )
        d.sso_permsets = sorted(sso_permsets.get(su, ()))
        out.append(d)

    out.sort(key=lambda d: (-len(d.signal), -len(d.novel_perm), -d.obs_event_count))
    return out
