"""País/origem dos IPs (``sourceIPAddress``), totalmente offline.

Resolve um IP para ``(code, label)`` combinando, nesta ordem:

1. **overrides** (IP exato ou CIDR -> país/rótulo) — para mapear egress
   corporativo, VPN, bastion e hosting conhecidos. É o sinal mais confiável
   em produção e o que dá "país de origem" mesmo com faixas sintéticas/privadas.
2. **classificação RFC** via stdlib (`ipaddress`): privado (RFC1918), loopback,
   reservado, faixas de documentação (RFC5737) etc.
3. **base GeoIP opcional** (``geoip2`` + ``GeoLite2-Country.mmdb``) para IPs
   públicos, se ``db_path``/``AWSTH_GEOIP_DB`` apontar para uma base.

Degrada com elegância: sem override e sem base, um IP público vira
``("??", "Público (sem geoIP)")`` — nunca quebra.
"""
from __future__ import annotations

import csv
import ipaddress
import os
from collections import Counter

_DOC_NETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]

INTERNAL = "—"   # code para origem interna/reservada (não é "país")
UNKNOWN = "??"


def flag(code: str) -> str:
    """ISO-3166 alpha-2 -> emoji de bandeira (regional indicators)."""
    if not code or len(code) != 2 or not code.isalpha():
        return ""
    a, b = code.upper()
    return chr(0x1F1E6 + ord(a) - 65) + chr(0x1F1E6 + ord(b) - 65)


class Geo:
    """Resolvedor IP -> (code, label). Use :meth:`load` para ler overrides/base."""

    def __init__(self, overrides=None, db_path: str | None = None):
        self._exact: dict[str, tuple[str, str]] = {}
        self._nets: list[tuple] = []
        for net, code, label in (overrides or []):
            if "/" in net:
                self._nets.append((ipaddress.ip_network(net, strict=False), code, label))
            else:
                self._exact[net] = (code, label)
        self._reader = None
        if db_path and os.path.exists(db_path):
            try:  # geoip2 é dependência opcional (lazy)
                import geoip2.database
                self._reader = geoip2.database.Reader(db_path)
            except Exception:
                self._reader = None

    @classmethod
    def load(cls, overrides_path: str | None = None, db_path: str | None = None) -> "Geo":
        ov = []
        if overrides_path and os.path.exists(overrides_path):
            with open(overrides_path, newline="", encoding="utf-8") as f:
                for row in csv.reader(f):
                    if not row or row[0].lstrip().startswith("#") or len(row) < 3:
                        continue
                    ov.append((row[0].strip(), row[1].strip(), row[2].strip()))
        return cls(ov, db_path or os.environ.get("AWSTH_GEOIP_DB"))

    def country(self, ip: str | None) -> tuple[str, str]:
        """Retorna ``(code, label)``. ``code`` é ISO-2, ``'—'`` (interno) ou ``'??'``."""
        if not ip:
            return (UNKNOWN, "sem IP")
        if ip in self._exact:
            return self._exact[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            low = ip.lower()
            if low.endswith(".amazonaws.com") or low == "aws internal":
                return (INTERNAL, "AWS (serviço)")  # sourceIPAddress = principal de serviço
            return (UNKNOWN, "—")
        for net, code, label in self._nets:
            if addr in net:
                return (code, label)
        if addr.is_private:
            return (INTERNAL, "Rede interna (RFC1918)")
        if addr.is_loopback:
            return (INTERNAL, "Loopback")
        if any(addr in n for n in _DOC_NETS):
            return (INTERNAL, "Reservado (doc)")
        if addr.is_reserved or addr.is_link_local or addr.is_multicast:
            return (INTERNAL, "Reservado")
        if self._reader is not None:
            try:
                r = self._reader.country(ip)
                return (r.country.iso_code or UNKNOWN, r.country.name or "Desconhecido")
            except Exception:
                pass
        return (UNKNOWN, "Público (sem geoIP)")

    def is_external(self, ip: str | None) -> bool:
        """True se o IP é público (não interno/reservado)."""
        return self.country(ip)[0] != INTERNAL

    def summarize(self, ip_counts: dict[str, int]) -> list[tuple[str, str, int, int]]:
        """``{ip:count}`` -> lista ``(code, label, eventos, n_ips)`` ordenada por eventos."""
        ev: Counter = Counter()
        nip: Counter = Counter()
        for ip, n in ip_counts.items():
            key = self.country(ip)
            ev[key] += n
            nip[key] += 1
        out = [(code, label, ev[(code, label)], nip[(code, label)])
               for (code, label) in ev]
        out.sort(key=lambda t: t[2], reverse=True)
        return out

    def label_for(self, code: str, label: str) -> str:
        """Rótulo curto p/ exibição: '🇺🇸 US — egress' ou 'interno'."""
        if code == INTERNAL:
            return label
        if code == UNKNOWN:
            return label
        fl = flag(code)
        return f"{fl} {code} — {label}".strip()
