"""Fingerprint de ferramenta ofensiva — enriquecimento de contexto (flag), NÃO score.

Roda offline sobre os eventos de um principal na observação e devolve as ferramentas
prováveis: ``[{"name", "confidence", "why"}]``. Duas fontes de evidência:

- ``ua``: substrings de user-agent (DICA — spoofável).
- ``behavior``: padrão de chamadas (mais forte):
    - ``enum``    N+ ações distintas casando ``action_globs`` (ex.: enumeração de IAM);
    - ``breadth`` varredura read-only ampla cross-serviço (scanner de auditoria).

Deliberadamente NÃO altera o Signal score: o objetivo é rotular, não redetectar.
"""
from __future__ import annotations

import fnmatch
import json
import os
from typing import Optional

_DEFAULT_CANDIDATES = [
    os.path.join(os.getcwd(), "config", "tool_signatures.json"),
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "config", "tool_signatures.json"),
]


def load_tool_signatures(path: Optional[str] = None) -> list[dict]:
    """Carrega o catálogo. Se ``path`` for None, procura config/tool_signatures.json
    (cwd, depois relativo ao pacote). Retorna ``[]`` se não achar (best-effort)."""
    for p in ([path] if path else _DEFAULT_CANDIDATES):
        if p and os.path.exists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    return json.load(f).get("signatures", [])
            except (OSError, ValueError):
                return []
    return []


def match_tools(events: list[dict], signatures: list[dict]) -> list[dict]:
    """Casa as assinaturas contra os eventos de um principal. Não pontua nada."""
    if not events or not signatures:
        return []
    ua_blob = " ".join(sorted({(e.get("user_agent") or "").lower() for e in events}))
    distinct_actions = {e.get("action", "") for e in events if e.get("action")}
    services = {a.split(":", 1)[0] for a in distinct_actions if ":" in a}
    n_events = len(events)
    ro_ratio = sum(1 for e in events if e.get("read_only")) / n_events if n_events else 0.0

    out: list[dict] = []
    for sig in signatures:
        why: list[str] = []
        conf = 0.0
        ua_hit = any(u and u in ua_blob for u in sig.get("ua", []))
        if ua_hit:
            conf = max(conf, sig.get("confidence", 0.6))
            why.append("user-agent")

        beh = sig.get("behavior") or {}
        beh_hit = False
        if beh.get("type") == "enum":
            globs = beh.get("action_globs", [])
            n = sum(1 for a in distinct_actions
                    if any(fnmatch.fnmatch(a, g) for g in globs))
            if n >= beh.get("min_distinct", 10 ** 9):
                beh_hit = True
                why.append(f"{n} ações distintas de enumeração")
        elif beh.get("type") == "breadth":
            if (len(services) >= beh.get("min_distinct_services", 10 ** 9)
                    and len(distinct_actions) >= beh.get("min_distinct", 10 ** 9)
                    and ro_ratio >= beh.get("read_only_ratio", 1.1)):
                beh_hit = True
                why.append(f"{len(services)} serviços · {len(distinct_actions)} ações read-only")
        if beh_hit:
            conf = max(conf, sig.get("confidence", 0.6))
        if ua_hit and beh_hit:
            conf = min(1.0, conf + 0.15)

        if ua_hit or beh_hit:
            out.append({
                "name": sig["name"],
                "confidence": round(conf, 2),
                "why": "; ".join(why) if why else sig.get("why", ""),
            })
    out.sort(key=lambda t: -t["confidence"])
    return out
