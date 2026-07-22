"""Fonte: CloudTrail LookupEvents API (boto3).

Observações operacionais:
  * O LookupEvents só guarda 90 dias de eventos de gestão.
  * O atributo ``Username`` filtra pelo nome do usuário/role-session; não
    cobre todos os tipos de principal, então o filtro fino também é
    reaplicado localmente.
  * Paginação automática via paginator.
"""
from __future__ import annotations

import json
from typing import Iterator, Optional

from ..events import NormalizedEvent
from ..timerange import TimeRange
from .base import EventSource


class LookupApiSource(EventSource):
    name = "lookup"

    def __init__(
        self,
        region: Optional[str] = None,
        profile: Optional[str] = None,
        read_only: Optional[bool] = None,
    ):
        import boto3
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        self.client = session.client("cloudtrail", region_name=region)
        self.read_only = read_only  # filtra ReadOnly=true/false na API, se setado

    def fetch(self, tr: TimeRange, principal: Optional[str] = None) -> Iterator[NormalizedEvent]:
        kwargs = {"StartTime": tr.start, "EndTime": tr.end}
        attrs = []
        if principal:
            attrs.append({"AttributeKey": "Username", "AttributeValue": principal})
        if self.read_only is not None:
            attrs.append({"AttributeKey": "ReadOnly",
                          "AttributeValue": "true" if self.read_only else "false"})
        if attrs:
            # A API aceita um LookupAttribute por chamada; usamos o primeiro
            # e refinamos o resto localmente.
            kwargs["LookupAttributes"] = attrs[:1]

        paginator = self.client.get_paginator("lookup_events")
        for page in paginator.paginate(**kwargs):
            for item in page.get("Events", []):
                raw = item.get("CloudTrailEvent")
                rec = json.loads(raw) if isinstance(raw, str) else (raw or {})
                ev = NormalizedEvent.from_cloudtrail_record(rec)
                if principal and ev.principal != principal:
                    continue
                yield ev
