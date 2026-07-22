"""Ingestão de uma exportação JSON.

Aceita os formatos mais comuns:
  * ``{"Records": [ {evento CloudTrail}, ... ]}``   (export nativo / S3)
  * ``{"Events": [ {"CloudTrailEvent": "<json-string>"}, ... ]}``
        (saída crua do ``aws cloudtrail lookup-events``)
  * uma lista no topo: ``[ {evento}, ... ]``
  * JSONL: um objeto por linha (evento OU item de Events[])

A detecção é automática.
"""
from __future__ import annotations

import json
from typing import Iterator, Optional

from ..events import NormalizedEvent
from ..timerange import TimeRange
from .base import EventSource


def _unwrap_event(item: dict) -> Optional[dict]:
    """Extrai o registro CloudTrail de um item, lidando com a casca do
    LookupEvents (``CloudTrailEvent`` como string JSON)."""
    if not isinstance(item, dict):
        return None
    if "CloudTrailEvent" in item:
        ce = item["CloudTrailEvent"]
        if isinstance(ce, str):
            try:
                return json.loads(ce)
            except json.JSONDecodeError:
                return None
        if isinstance(ce, dict):
            return ce
    # Já é um registro CloudTrail "puro".
    if "eventName" in item or "eventSource" in item:
        return item
    return None


class JsonExportSource(EventSource):
    name = "json"

    def __init__(self, path: str):
        self.path = path

    def _iter_raw(self) -> Iterator[dict]:
        with open(self.path, "r", encoding="utf-8") as fh:
            head = fh.read(1)
            fh.seek(0)
            if head == "{" or head == "[":
                data = json.load(fh)
                if isinstance(data, dict):
                    items = data.get("Records") or data.get("Events") or []
                elif isinstance(data, list):
                    items = data
                else:
                    items = []
                for it in items:
                    rec = _unwrap_event(it)
                    if rec:
                        yield rec
            else:  # JSONL
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        it = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    rec = _unwrap_event(it)
                    if rec:
                        yield rec

    def fetch(self, tr: TimeRange, principal: Optional[str] = None) -> Iterator[NormalizedEvent]:
        for rec in self._iter_raw():
            ev = NormalizedEvent.from_cloudtrail_record(rec)
            if not tr.contains(ev.event_time):
                continue
            if principal and ev.principal != principal:
                continue
            yield ev

    def coverage(self) -> Optional[dict]:
        mn = mx = None
        per_day: dict[str, int] = {}
        count = 0
        for rec in self._iter_raw():
            t = rec.get("eventTime") or ""
            if not t:
                continue
            count += 1
            mn = t if mn is None or t < mn else mn
            mx = t if mx is None or t > mx else mx
            per_day[t[:10]] = per_day.get(t[:10], 0) + 1
        return {"source": "json", "path": self.path, "time_field": "eventTime",
                "min": mn, "max": mx, "count": count,
                "per_day": sorted(per_day.items())}
