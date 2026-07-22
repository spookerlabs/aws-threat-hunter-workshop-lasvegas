"""Fontes de eventos. Todas produzem ``NormalizedEvent`` para um intervalo.

Quatro implementações:
  * lookup_api   -> CloudTrail LookupEvents API (boto3)
  * opensearch   -> OpenSearch / Elasticsearch (com usuário e senha)
  * athena       -> Amazon Athena (tabela CloudTrail no Glue/S3)
  * json_export  -> arquivo JSON exportado do LookupEvents / Records[]

Cada fonte recebe um ``TimeRange`` e, opcionalmente, um filtro de principal.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterator, Optional

from ..events import NormalizedEvent
from ..timerange import TimeRange


class EventSource(ABC):
    name = "base"

    @abstractmethod
    def fetch(
        self,
        tr: TimeRange,
        principal: Optional[str] = None,
    ) -> Iterator[NormalizedEvent]:
        """Produz NormalizedEvent dentro do intervalo. ``principal`` filtra
        por identidade quando a fonte suporta isso de forma nativa; do
        contrário o filtro é aplicado pelo chamador."""
        raise NotImplementedError

    def coverage(self) -> Optional[dict]:
        """Janela de logging presente na fonte, SEM baixar tudo.

        Retorna ``{"min","max","count","per_day":[(YYYY-MM-DD,count)],...}`` ou
        ``None`` se a fonte não suportar (ex.: LookupEvents). Usado para validar o
        timeframe e sugerir filtros de baseline antes do hunt.
        """
        return None


def build_source(kind: str, **opts) -> EventSource:
    """Fábrica. ``kind`` em {lookup, opensearch, athena, json}."""
    kind = kind.lower()
    if kind in ("lookup", "lookup_api", "cloudtrail"):
        from .lookup_api import LookupApiSource
        return LookupApiSource(**opts)
    if kind in ("opensearch", "elasticsearch", "es"):
        from .opensearch_src import OpenSearchSource
        return OpenSearchSource(**opts)
    if kind == "athena":
        from .athena import AthenaSource
        return AthenaSource(**opts)
    if kind in ("json", "export", "json_export"):
        from .json_export import JsonExportSource
        return JsonExportSource(**opts)
    raise ValueError(f"Fonte desconhecida: {kind!r}")
