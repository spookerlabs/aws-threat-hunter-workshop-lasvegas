"""Armazenamento em SQLite para o userDB e o cloudtrailDB.

cloudtrailDB  -> tabela ``events`` (registros CloudTrail normalizados).
userDB        -> tabelas de baseline por principal, derivadas dos eventos.

Usar SQLite mantém cada "DB" como um único arquivo portátil (.sqlite), fácil
de versionar, mover entre máquinas e abrir no notebook de veredito.
"""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional


def _sso_user(principal: str | None, arn: str | None) -> str | None:
    """Para roles do Identity Center (``AWSReservedSSO_*``), devolve o usuário do SSO —
    o *role session name* (último segmento do ARN assumido, ex.: ``[email protected]``).
    Em outras roles o session name é efêmero/ruído, então retorna ``None``."""
    if (principal and principal.startswith("AWSReservedSSO_")
            and arn and "/" in arn):
        sess = arn.rsplit("/", 1)[-1].strip()
        return sess or None
    return None


# session names que são ruído/efêmeros — não representam uma pessoa
_EPHEMERAL_SESS = ("i-", "aws-", "botocore-", "packer", "1", "session")


def _session_name(arn: str | None) -> str | None:
    """Último segmento do ARN assumido (o role session name), se houver."""
    if arn and "assumed-role/" in arn and "/" in arn:
        sess = arn.rsplit("/", 1)[-1].strip()
        return sess or None
    return None


def _looks_human(sess: str | None) -> bool:
    """O session name parece uma pessoa (carol, carol-sess) e não ruído (i-0abc, 1699..)?"""
    if not sess or len(sess) < 2:
        return False
    low = sess.lower()
    if low.isdigit() or low.startswith(_EPHEMERAL_SESS):
        return False
    # ARNs de instância/lambda e UUIDs longos não são pessoas
    return not (len(sess) > 40 or sess.count("-") > 3)


def role_actor(principal: str | None, arn: str | None,
               assume_map: dict | None = None) -> str | None:
    """Quem está por trás de uma role assumida — o análogo geral do usuário do SSO.

    Ordem de resolução (a mais confiável primeiro):
      1. SSO (``AWSReservedSSO_*``): o role session name é o usuário do Identity
         Center (comportamento original de ``_sso_user``).
      2. Mapa AssumeRole: se um evento ``sts:AssumeRole`` ligou <ator> -> <role>,
         devolve o ator. É o vínculo robusto (carol -> power-user-role).
      3. Session name humano: ``assumed-role/power-user-role/carol-sess`` -> carol.
         Fallback barato quando não há evento AssumeRole na janela.
    Devolve ``None`` quando não dá pra atribuir a ninguém (a role age sozinha,
    ex.: role de serviço), e aí a role permanece como o principal.
    """
    su = _sso_user(principal, arn)
    if su:
        return su
    role = _role_from_arn(arn) or principal
    if assume_map and role and role in assume_map:
        return assume_map[role]
    sess = _session_name(arn)
    # session name que ECOA o nome da role (terraform-role-453 p/ terraform-role)
    # é sessão automática/de serviço, não uma pessoa — não atribui.
    if role and sess and sess.lower().startswith(role.lower()):
        return None
    if _looks_human(sess):
        # normaliza 'carol-sess' / 'carol-session' -> 'carol'
        base = sess
        for suf in ("-sess", "-session", "-sso", "_sess"):
            if base.lower().endswith(suf):
                base = base[: -len(suf)]
                break
        return base or None
    return None


def build_assume_map(events) -> dict:
    """Constrói {role_name: actor} a partir dos eventos ``sts:AssumeRole``.

    O evento AssumeRole tem o ATOR no userIdentity (quem chamou) e a ROLE-ALVO
    nos requestParameters.roleArn. Cruzar os dois dá o vínculo carol -> role que
    o report precisa pra atribuir a atividade da role à pessoa.
    """
    import json as _json
    amap: dict[str, str] = {}
    for ev in events:
        name = ev.get("event_name") if isinstance(ev, dict) else getattr(ev, "event_name", "")
        if name != "AssumeRole":
            continue
        actor = ev.get("principal") if isinstance(ev, dict) else getattr(ev, "principal", None)
        raw = ev.get("raw") if isinstance(ev, dict) else getattr(ev, "raw", None)
        if not actor or not raw:
            continue
        try:
            rec = _json.loads(raw)
            role_arn = (rec.get("requestParameters") or {}).get("roleArn", "")
        except (ValueError, TypeError):
            continue
        if "role/" in role_arn:
            role = role_arn.rsplit("/", 1)[-1]
            # não sobrescreve: o primeiro ator que assumiu a role fica
            amap.setdefault(role, actor)
    return amap


def _role_from_arn(arn: str | None) -> str | None:
    """Permission set (nome da role) de um ARN assumido: o segmento após ``assumed-role/``."""
    if arn and "assumed-role/" in arn:
        return arn.split("assumed-role/", 1)[1].split("/", 1)[0] or None
    return None

from .events import NormalizedEvent, EVENT_COLUMNS, accounts_of

# ---------------------------------------------------------------------------
# cloudtrailDB
# ---------------------------------------------------------------------------

_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS events (
    event_id        TEXT PRIMARY KEY,
    event_time      TEXT,
    action          TEXT,
    event_name      TEXT,
    event_source    TEXT,
    principal       TEXT,
    principal_arn   TEXT,
    principal_type  TEXT,
    aws_region      TEXT,
    source_ip       TEXT,
    user_agent      TEXT,
    error_code      TEXT,
    read_only       INTEGER,
    account_id      TEXT,
    raw             TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_principal ON events(principal);
CREATE INDEX IF NOT EXISTS idx_events_time      ON events(event_time);
CREATE INDEX IF NOT EXISTS idx_events_action    ON events(action);
"""


class EventStore:
    """cloudtrailDB: coleção de eventos CloudTrail normalizados."""

    def __init__(self, path: str):
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        with closing(self.conn.cursor()) as cur:
            cur.executescript(_EVENTS_DDL)
        self.conn.commit()

    def add(self, events: Iterable[NormalizedEvent]) -> int:
        rows, seen = [], set()
        for i, ev in enumerate(events):
            eid = ev.event_id or f"_synthetic_{ev.event_time}_{ev.action}_{ev.principal}_{i}"
            if eid in seen:
                continue
            seen.add(eid)
            rows.append((
                eid, ev.event_time, ev.action, ev.event_name, ev.event_source,
                ev.principal, ev.principal_arn, ev.principal_type, ev.aws_region,
                ev.source_ip, ev.user_agent, ev.error_code,
                None if ev.read_only is None else int(ev.read_only),
                ev.account_id, ev.raw,
            ))
        if not rows:
            return 0
        with closing(self.conn.cursor()) as cur:
            cur.executemany(
                "INSERT OR IGNORE INTO events "
                "(event_id,event_time,action,event_name,event_source,principal,"
                "principal_arn,principal_type,aws_region,source_ip,user_agent,"
                "error_code,read_only,account_id,raw) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            inserted = cur.rowcount
        self.conn.commit()
        return inserted

    def count(self) -> int:
        with closing(self.conn.cursor()) as cur:
            return cur.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def list_principals(self, resolve_actor: bool = True) -> list[dict]:
        """Principals do cloudtrailDB.

        Com ``resolve_actor`` (padrão), aplica a MESMA extração do userDB: a
        atividade de uma role assumida é atribuída a quem está por trás dela
        (usuário do Identity Center, o ator do AssumeRole ou o session name).
        Assim a contagem daqui bate com a do baseline. Use ``resolve_actor=False``
        para a visão crua (só o nome da role).
        """
        if not resolve_actor:
            with closing(self.conn.cursor()) as cur:
                rows = cur.execute(
                    "SELECT principal, principal_type, COUNT(*) AS n, "
                    "MIN(event_time) AS first_seen, MAX(event_time) AS last_seen "
                    "FROM events GROUP BY principal, principal_type ORDER BY n DESC"
                ).fetchall()
            return [dict(r) for r in rows]

        with closing(self.conn.cursor()) as cur:
            evs = cur.execute(
                "SELECT principal, principal_arn, principal_type, event_name, "
                "event_time, raw FROM events"
            ).fetchall()
        evs = [dict(r) for r in evs]
        amap = build_assume_map(evs)
        agg: dict[str, dict] = {}

        def _bump(key, ptype, t):
            a = agg.get(key)
            if a is None:
                agg[key] = {"principal": key, "principal_type": ptype, "n": 1,
                            "first_seen": t, "last_seen": t}
                return
            a["n"] += 1
            if t and (a["first_seen"] is None or t < a["first_seen"]):
                a["first_seen"] = t
            if t and (a["last_seen"] is None or t > a["last_seen"]):
                a["last_seen"] = t

        for ev in evs:
            role_p = ev["principal"]
            actor = role_actor(role_p, ev.get("principal_arn"), amap)
            t = ev["event_time"]
            # a role continua sendo um principal (igual ao userDB)...
            _bump(role_p, ev.get("principal_type") or "", t)
            # ...e a PESSOA por trás dela também ganha o seu.
            if actor and actor != role_p:
                is_sso = bool(role_p) and role_p.startswith("AWSReservedSSO_")
                _bump(actor, "IdentityCenterUser" if is_sso else "AssumeRoleUser", t)
        return sorted(agg.values(), key=lambda d: d["n"], reverse=True)

    def iter_events(
        self,
        principal: Optional[str] = None,
        start: Optional[str] = None,
        end: Optional[str] = None,
    ) -> Iterator[dict]:
        clauses, params = [], []
        if principal:
            clauses.append("principal = ?"); params.append(principal)
        if start:
            clauses.append("event_time >= ?"); params.append(start)
        if end:
            clauses.append("event_time <= ?"); params.append(end)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM events{where} ORDER BY event_time"
        with closing(self.conn.cursor()) as cur:
            for row in cur.execute(sql, params):
                yield dict(row)

    def close(self):
        self.conn.close()


# ---------------------------------------------------------------------------
# userDB
# ---------------------------------------------------------------------------

_BASELINE_DDL = """
CREATE TABLE IF NOT EXISTS baseline_meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS principals (
    principal       TEXT PRIMARY KEY,
    principal_type  TEXT,
    principal_arn   TEXT,
    event_count     INTEGER,
    first_seen      TEXT,
    last_seen       TEXT
);
CREATE TABLE IF NOT EXISTS baseline_actions (
    principal   TEXT,
    action      TEXT,
    count       INTEGER,
    first_seen  TEXT,
    last_seen   TEXT,
    PRIMARY KEY (principal, action)
);
CREATE TABLE IF NOT EXISTS baseline_attrs (
    principal  TEXT,
    attr       TEXT,   -- 'region' | 'ip' | 'user_agent'
    value      TEXT,
    count      INTEGER,
    PRIMARY KEY (principal, attr, value)
);
CREATE TABLE IF NOT EXISTS baseline_timehist (
    bucket  TEXT PRIMARY KEY,   -- 'YYYY-MM-DDTHH' (eventos por hora)
    count   INTEGER
);
"""


class BaselineStore:
    """userDB: histórico comportamental ('normal') por principal."""

    def __init__(self, path: str):
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        with closing(self.conn.cursor()) as cur:
            cur.executescript(_BASELINE_DDL)
        self.conn.commit()

    def set_meta(self, **kv):
        with closing(self.conn.cursor()) as cur:
            for k, v in kv.items():
                cur.execute(
                    "INSERT OR REPLACE INTO baseline_meta (key,value) VALUES (?,?)",
                    (k, json.dumps(v, default=str)),
                )
        self.conn.commit()

    def get_meta(self, key: str, default=None):
        with closing(self.conn.cursor()) as cur:
            row = cur.execute("SELECT value FROM baseline_meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def build_from_events(self, events: Iterable[dict], window=None) -> dict:
        """(Re)constrói o baseline a partir de um iterável de eventos (dicts).

        Uma role assumida é atribuída à PESSOA por trás dela (usuário do SSO,
        ou quem chamou AssumeRole / o session name) — o mesmo modelo de verdict
        e diffDB. Assim a pessoa-via-role ganha baseline próprio e é diferenciada
        contra ELE, não contra o baseline efêmero da role compartilhada.
        """
        pmeta: dict[str, dict] = {}
        actions: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "first": None, "last": None})
        attrs: dict[tuple, int] = defaultdict(int)
        timehist: dict[str, int] = defaultdict(int)

        # materializa (o mapa de assume precisa de uma passada antes de indexar)
        events = list(events)
        assume_map = build_assume_map(events)

        n = 0
        for ev in events:
            n += 1
            t = ev["event_time"]
            if t:
                timehist[t[:13]] += 1
            role_p = ev["principal"]
            # ator por trás da role (SSO, AssumeRole ou session name); None p/
            # roles de serviço e não-roles — aí a role/usuário fica como está.
            su = role_actor(role_p, ev.get("principal_arn"), assume_map)
            # cross-account: se o evento veio de outra conta (origem != destino), guarda a
            # conta DESTINO que este principal assumiu (a "outra" conta) como contexto.
            xacct_val = None
            raw = ev.get("raw")
            if raw:
                try:
                    src_a, dst_a, cross = accounts_of(json.loads(raw))
                    if cross:
                        xacct_val = dst_a
                except (ValueError, TypeError):
                    pass
            # a role continua sendo um principal; a PESSOA por trás dela também
            # vira um principal próprio (igual a um IAMUser) — (key, type, sso_attr).
            # Tipo distingue a origem: IdentityCenterUser (SSO) vs AssumeRoleUser.
            is_sso = bool(role_p) and role_p.startswith("AWSReservedSSO_")
            person_type = "IdentityCenterUser" if is_sso else "AssumeRoleUser"
            targets = [(role_p, ev.get("principal_type", ""), su, None)]
            if su and su != role_p:
                targets.append((su, person_type, None,
                                _role_from_arn(ev.get("principal_arn"))))
            for pkey, ptype, sso_val, ps_val in targets:
                m = pmeta.setdefault(pkey, {
                    "principal_type": ptype,
                    "principal_arn": ev.get("principal_arn", ""),
                    "count": 0, "first": t, "last": t,
                })
                m["count"] += 1
                if t and (m["first"] is None or t < m["first"]):
                    m["first"] = t
                if t and (m["last"] is None or t > m["last"]):
                    m["last"] = t

                a = actions[(pkey, ev["action"])]
                a["count"] += 1
                if t and (a["first"] is None or t < a["first"]):
                    a["first"] = t
                if t and (a["last"] is None or t > a["last"]):
                    a["last"] = t

                for attr, val in (("region", ev.get("aws_region")),
                                  ("ip", ev.get("source_ip")),
                                  ("user_agent", ev.get("user_agent")),
                                  ("sso_user", sso_val),
                                  ("permset", ps_val),
                                  ("xacct", xacct_val)):
                    if val:
                        attrs[(pkey, attr, val)] += 1

        with closing(self.conn.cursor()) as cur:
            cur.execute("DELETE FROM principals")
            cur.execute("DELETE FROM baseline_actions")
            cur.execute("DELETE FROM baseline_attrs")
            cur.execute("DELETE FROM baseline_timehist")
            cur.executemany(
                "INSERT INTO principals VALUES (?,?,?,?,?,?)",
                [(p, m["principal_type"], m["principal_arn"], m["count"], m["first"], m["last"])
                 for p, m in pmeta.items()],
            )
            cur.executemany(
                "INSERT INTO baseline_actions VALUES (?,?,?,?,?)",
                [(p, act, d["count"], d["first"], d["last"]) for (p, act), d in actions.items()],
            )
            cur.executemany(
                "INSERT INTO baseline_attrs VALUES (?,?,?,?)",
                [(p, attr, val, c) for (p, attr, val), c in attrs.items()],
            )
            cur.executemany(
                "INSERT INTO baseline_timehist VALUES (?,?)",
                sorted(timehist.items()),
            )
        meta = dict(built_at=datetime.now(timezone.utc).isoformat(),
                    principals=len(pmeta), events=n)
        if window:
            meta["window_start"], meta["window_end"] = window
        self.set_meta(**meta)
        self.conn.commit()
        return {"principals": len(pmeta), "events": n, "actions": len(actions)}

    def principals(self) -> list[dict]:
        with closing(self.conn.cursor()) as cur:
            return [dict(r) for r in cur.execute(
                "SELECT * FROM principals ORDER BY event_count DESC")]

    def known_actions(self, principal: str) -> dict[str, dict]:
        with closing(self.conn.cursor()) as cur:
            rows = cur.execute(
                "SELECT action,count,first_seen,last_seen FROM baseline_actions "
                "WHERE principal=?", (principal,)).fetchall()
        return {r["action"]: dict(r) for r in rows}

    def known_attrs(self, principal: str, attr: str) -> dict[str, int]:
        with closing(self.conn.cursor()) as cur:
            rows = cur.execute(
                "SELECT value,count FROM baseline_attrs WHERE principal=? AND attr=?",
                (principal, attr)).fetchall()
        return {r["value"]: r["count"] for r in rows}

    def time_histogram(self) -> list[tuple[str, int]]:
        """Eventos por hora (bucket 'YYYY-MM-DDTHH') p/ a timeline do relatório."""
        with closing(self.conn.cursor()) as cur:
            try:
                return [(r["bucket"], r["count"]) for r in cur.execute(
                    "SELECT bucket, count FROM baseline_timehist ORDER BY bucket")]
            except sqlite3.OperationalError:
                return []

    def has_principal(self, principal: str) -> bool:
        with closing(self.conn.cursor()) as cur:
            return cur.execute(
                "SELECT 1 FROM principals WHERE principal=?", (principal,)).fetchone() is not None

    def close(self):
        self.conn.close()
