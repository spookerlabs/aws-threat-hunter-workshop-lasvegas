"""Fonte: Amazon Athena consultando uma tabela CloudTrail (Glue/S3).

Assume o esquema padrão do crawler de CloudTrail (colunas eventtime,
eventsource, eventname, useridentity struct, awsregion, sourceipaddress,
useragent, errorcode, eventid...). Reconstrói um registro CloudTrail a partir
das colunas para reaproveitar a normalização comum.

Requer: workgroup com output location configurado (ou ``output_location``).
"""
from __future__ import annotations

import time
from typing import Iterator, Optional

from ..events import NormalizedEvent
from ..timerange import TimeRange
from .base import EventSource


class AthenaSource(EventSource):
    name = "athena"

    def __init__(
        self,
        database: str,
        table: str,
        region: Optional[str] = None,
        profile: Optional[str] = None,
        workgroup: str = "primary",
        output_location: Optional[str] = None,
        poll_seconds: float = 1.0,
    ):
        import boto3
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        self.client = session.client("athena", region_name=region)
        self.database = database
        self.table = table
        self.workgroup = workgroup
        self.output_location = output_location
        self.poll_seconds = poll_seconds

    def _run(self, sql: str) -> Iterator[dict]:
        kwargs = {
            "QueryString": sql,
            "QueryExecutionContext": {"Database": self.database},
            "WorkGroup": self.workgroup,
        }
        if self.output_location:
            kwargs["ResultConfiguration"] = {"OutputLocation": self.output_location}
        qid = self.client.start_query_execution(**kwargs)["QueryExecutionId"]
        while True:
            st = self.client.get_query_execution(QueryExecutionId=qid)
            state = st["QueryExecution"]["Status"]["State"]
            if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
                break
            time.sleep(self.poll_seconds)
        if state != "SUCCEEDED":
            reason = st["QueryExecution"]["Status"].get("StateChangeReason", "")
            raise RuntimeError(f"Athena {state}: {reason}")

        paginator = self.client.get_paginator("get_query_results")
        header = None
        for page in paginator.paginate(QueryExecutionId=qid):
            rows = page["ResultSet"]["Rows"]
            for i, r in enumerate(rows):
                vals = [c.get("VarCharValue", "") for c in r["Data"]]
                if header is None:
                    header = vals
                    continue
                yield dict(zip(header, vals))

    def fetch(self, tr: TimeRange, principal: Optional[str] = None) -> Iterator[NormalizedEvent]:
        where = [
            f"eventtime >= '{tr.start.isoformat()}'",
            f"eventtime <= '{tr.end.isoformat()}'",
        ]
        sql = (
            "SELECT eventtime, eventsource, eventname, awsregion, "
            "sourceipaddress, useragent, errorcode, eventid, readonly, "
            "useridentity, recipientaccountid "
            f'FROM "{self.database}"."{self.table}" '
            f"WHERE {' AND '.join(where)}"
        )
        for row in self._run(sql):
            identity = row.get("useridentity") or {}
            if isinstance(identity, str):
                identity = {"arn": identity}
            rec = {
                "eventTime": row.get("eventtime"),
                "eventSource": row.get("eventsource"),
                "eventName": row.get("eventname"),
                "awsRegion": row.get("awsregion"),
                "sourceIPAddress": row.get("sourceipaddress"),
                "userAgent": row.get("useragent"),
                "errorCode": row.get("errorcode"),
                "eventID": row.get("eventid"),
                "readOnly": row.get("readonly"),
                "userIdentity": identity,
                "recipientAccountId": row.get("recipientaccountid"),
            }
            ev = NormalizedEvent.from_cloudtrail_record(rec)
            if principal and ev.principal != principal:
                continue
            yield ev
