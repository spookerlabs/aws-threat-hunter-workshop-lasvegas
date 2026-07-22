"""detectionDB: catálogo de ações suspeitas e seus scores.

Formato esperado (igual ao anexo ``detections_clean.csv``):

    Action,Finding,Score
    iam:CreateAccessKey,PrivilegeEscalation,0.85
    iam:CreateAccessKey,Persistence,0.80
    ...

Uma mesma Action pode aparecer em vários Findings (táticas estilo MITRE).
O score de uma ação é o **máximo** entre seus findings; mas mantemos todos
os findings para medir a cobertura de táticas (kill-chain) no veredito.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ActionDetection:
    action: str
    findings: list[str] = field(default_factory=list)        # táticas
    finding_scores: dict[str, float] = field(default_factory=dict)

    @property
    def score(self) -> float:
        return max(self.finding_scores.values()) if self.finding_scores else 0.0

    @property
    def top_finding(self) -> str:
        if not self.finding_scores:
            return ""
        return max(self.finding_scores.items(), key=lambda kv: kv[1])[0]


class DetectionDB:
    def __init__(self):
        self._by_action: dict[str, ActionDetection] = {}

    @classmethod
    def load(cls, path: str) -> "DetectionDB":
        db = cls()
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            cols = {c.lower().strip(): c for c in (reader.fieldnames or [])}
            a_col = cols.get("action")
            f_col = cols.get("finding")
            s_col = cols.get("score")
            if not (a_col and f_col and s_col):
                raise ValueError(
                    f"detectionDB precisa das colunas Action/Finding/Score; "
                    f"encontrei {reader.fieldnames}")
            for row in reader:
                action = (row[a_col] or "").strip()
                finding = (row[f_col] or "").strip()
                if not action:
                    continue
                try:
                    score = float(row[s_col])
                except (TypeError, ValueError):
                    continue
                det = db._by_action.setdefault(action, ActionDetection(action=action))
                # mantém o maior score por finding
                if finding not in det.finding_scores or score > det.finding_scores[finding]:
                    det.finding_scores[finding] = score
                    if finding not in det.findings:
                        det.findings.append(finding)
        return db

    def lookup(self, action: str) -> Optional[ActionDetection]:
        return self._by_action.get(action)

    def is_suspicious(self, action: str) -> bool:
        return action in self._by_action

    def __len__(self) -> int:
        return len(self._by_action)

    @property
    def tactics(self) -> set[str]:
        out: set[str] = set()
        for det in self._by_action.values():
            out.update(det.findings)
        return out
