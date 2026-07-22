"""Resolução de intervalo de tempo a partir dos parâmetros de CLI/notebook.

Suporta três formas, mutuamente compatíveis:
  * ``--days N``      -> [agora - N dias, agora]
  * ``--start S``     -> data/hora de início (ISO ou YYYY-MM-DD)
  * ``--end E``       -> data/hora de fim (default = agora)

``--days`` e ``--start`` são mutuamente exclusivos.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional


def _parse_dt(value: str, *, end_of_day: bool = False) -> datetime:
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Apenas data -> ancora em 00:00 (início) ou 23:59:59 (fim)
    if len(s) == 10 and s.count("-") == 2:
        dt = datetime.fromisoformat(s)
        if end_of_day:
            dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
        return dt.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class TimeRange:
    start: datetime
    end: datetime

    def __post_init__(self):
        if self.start > self.end:
            raise ValueError(f"start ({self.start}) é posterior a end ({self.end})")

    @classmethod
    def resolve(
        cls,
        *,
        days: Optional[float] = None,
        start: Optional[str] = None,
        end: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> "TimeRange":
        now = now or datetime.now(timezone.utc)
        if days is not None and start is not None:
            raise ValueError("Use --days OU --start/--end, não ambos.")
        end_dt = _parse_dt(end, end_of_day=True) if end else now
        if days is not None:
            start_dt = end_dt - timedelta(days=float(days))
        elif start is not None:
            start_dt = _parse_dt(start)
        else:
            # default: últimos 90 dias (limite do LookupEvents)
            start_dt = end_dt - timedelta(days=90)
        return cls(start=start_dt, end=end_dt)

    def contains(self, dt_iso: str) -> bool:
        try:
            s = dt_iso[:-1] + "+00:00" if dt_iso.endswith("Z") else dt_iso
            dt = datetime.fromisoformat(s)
            dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return False
        return self.start <= dt <= self.end

    def __str__(self) -> str:
        return f"{self.start.isoformat()} -> {self.end.isoformat()}"
