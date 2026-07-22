"""Fonte: OpenSearch / Elasticsearch (autenticação por usuário e senha).

Pensada para clusters onde os logs do CloudTrail são indexados (padrão em
muitos SIEMs). O documento indexado pode ser o evento CloudTrail "puro" ou
estar aninhado sob uma chave (ex.: ``aws.cloudtrail`` no ECS). O parâmetro
``event_path`` indica onde está o registro dentro do ``_source``.
"""
from __future__ import annotations

from typing import Iterator, Optional

from ..events import NormalizedEvent
from ..timerange import TimeRange
from .base import EventSource


def _dig(doc: dict, path: Optional[str]) -> dict:
    if not path:
        return doc
    cur = doc
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return doc  # caminho não encontrado: usa o doc inteiro
    return cur if isinstance(cur, dict) else doc


class OpenSearchSource(EventSource):
    name = "opensearch"

    def __init__(
        self,
        host: str,
        index: str,
        username: str = "",
        password: str = "",
        port: int = 443,
        use_ssl: bool = True,
        verify_certs: bool = True,
        time_field: str = "eventTime",
        event_path: Optional[str] = None,
        page_size: int = 1000,
    ):
        from opensearchpy import OpenSearch
        self.index = index
        self.time_field = time_field
        self.event_path = event_path
        self.page_size = page_size
        self.client = OpenSearch(
            hosts=[{"host": host, "port": port}],
            http_auth=(username, password) if username else None,
            use_ssl=use_ssl,
            verify_certs=verify_certs,
            ssl_show_warn=False,
        )

    def fetch(self, tr: TimeRange, principal: Optional[str] = None) -> Iterator[NormalizedEvent]:
        query = {
            "query": {
                "range": {
                    self.time_field: {
                        "gte": tr.start.isoformat(),
                        "lte": tr.end.isoformat(),
                    }
                }
            },
            "sort": [{self.time_field: "asc"}],
            "size": self.page_size,
        }
        # search_after para paginação profunda e estável
        resp = self.client.search(index=self.index, body=query)
        while True:
            hits = resp.get("hits", {}).get("hits", [])
            if not hits:
                break
            for h in hits:
                rec = _dig(h.get("_source", {}), self.event_path)
                ev = NormalizedEvent.from_cloudtrail_record(rec)
                if principal and ev.principal != principal:
                    continue
                yield ev
            last_sort = hits[-1].get("sort")
            if not last_sort:
                break
            query["search_after"] = last_sort
            resp = self.client.search(index=self.index, body=query)

    def coverage(self) -> Optional[dict]:
        """min/max/contagem + histograma diário via agregação (size:0, barato)."""
        body = {
            "size": 0,
            "aggs": {
                "min_t": {"min": {"field": self.time_field}},
                "max_t": {"max": {"field": self.time_field}},
                "n": {"value_count": {"field": self.time_field}},
                "per_day": {"date_histogram": {
                    "field": self.time_field, "calendar_interval": "day",
                    "min_doc_count": 0, "format": "yyyy-MM-dd"}},
            },
        }
        try:
            r = self.client.search(index=self.index, body=body)
        except Exception as e:  # noqa: BLE001
            return {"source": "opensearch", "index": self.index,
                    "time_field": self.time_field, "error": str(e)}
        agg = r.get("aggregations", {})
        per_day = [(b["key_as_string"], b["doc_count"])
                   for b in agg.get("per_day", {}).get("buckets", [])]
        return {
            "source": "opensearch", "index": self.index, "time_field": self.time_field,
            "min": agg.get("min_t", {}).get("value_as_string"),
            "max": agg.get("max_t", {}).get("value_as_string"),
            "count": int(agg.get("n", {}).get("value", 0)),
            "per_day": per_day,
        }
