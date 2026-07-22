"""
Normalização de eventos CloudTrail para um esquema único e estável.

Todas as fontes (LookupEvents API, OpenSearch, Athena, export JSON) convergem
para o NormalizedEvent. O campo mais importante é `action` — no formato
`servico:NomeDaAcao` (ex.: ``iam:CreateAccessKey``) — porque é a chave de
junção com o detectionDB anexado.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any, Optional

# eventSource (hostname) -> prefixo IAM, apenas para os casos em que diferem.
# Para a esmagadora maioria dos serviços, basta remover ".amazonaws.com".
_SOURCE_PREFIX_OVERRIDES = {
    "monitoring.amazonaws.com": "cloudwatch",
    "email.amazonaws.com": "ses",
    "tagging.amazonaws.com": "tag",
    "execute-api.amazonaws.com": "execute-api",
    "ingest.timestream.amazonaws.com": "timestream",
    "data.mediastore.amazonaws.com": "mediastore",
}


def accounts_of(rec: dict) -> tuple[str, str, bool]:
    """(conta_origem, conta_destino, cross_account) de um registro CloudTrail.

    - origem  = userIdentity.accountId (quem fez a chamada)
    - destino = recipientAccountId (onde o evento foi registrado / recurso)
    - cross_account = ambas presentes e diferentes (ex.: AssumeRole cross-account:
      a origem assume uma role que vive noutra conta).
    """
    idy = rec.get("userIdentity", {}) or {}
    src = (idy.get("accountId") or "").strip()
    dst = (rec.get("recipientAccountId") or "").strip()
    return src, dst, bool(src and dst and src != dst)


def normalize_action(event_source: Optional[str], event_name: Optional[str]) -> str:
    """Constrói ``servico:NomeDaAcao`` a partir de eventSource + eventName."""
    if not event_name:
        return ""
    if not event_source:
        return event_name
    src = event_source.strip().lower()
    if src in _SOURCE_PREFIX_OVERRIDES:
        prefix = _SOURCE_PREFIX_OVERRIDES[src]
    elif src.endswith(".amazonaws.com"):
        prefix = src[: -len(".amazonaws.com")]
    else:
        # Já pode vir como prefixo puro ("iam") em alguns exports.
        prefix = src.split(".")[0]
    return f"{prefix}:{event_name}"


def _parse_time(value: Any) -> str:
    """Devolve ISO-8601 UTC. Aceita epoch (s/ms), str ISO ou datetime."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    if isinstance(value, (int, float)):
        # CloudTrail Lookup usa epoch em segundos; alguns exports em ms.
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    s = str(value).strip()
    if not s:
        return ""
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return s


def _principal_from_identity(identity: dict) -> tuple[str, str, str]:
    """Devolve (principal_name, principal_arn, principal_type).

    - IAMUser      -> userName
    - AssumedRole  -> nome da role extraído do ARN (sessão é efêmera)
    - Root         -> "root"
    - outros       -> arn ou principalId
    """
    itype = identity.get("type", "") or ""
    arn = identity.get("arn", "") or ""
    if itype == "IAMUser":
        name = identity.get("userName") or (arn.split("/")[-1] if arn else "") or identity.get("principalId", "")
    elif itype == "AssumedRole":
        # arn: arn:aws:sts::acct:assumed-role/<RoleName>/<session>
        name = ""
        if "assumed-role/" in arn:
            name = arn.split("assumed-role/", 1)[1].split("/", 1)[0]
        if not name:
            sc = identity.get("sessionContext", {}).get("sessionIssuer", {})
            name = sc.get("userName", "") or identity.get("principalId", "")
    elif itype == "Root":
        name = "root"
    elif itype in ("AWSService", "AWSAccount"):
        name = identity.get("invokedBy") or identity.get("accountId") or itype
    else:
        name = identity.get("userName") or arn or identity.get("principalId", "") or itype or "unknown"
    return name or "unknown", arn, itype


@dataclass
class NormalizedEvent:
    event_time: str            # ISO-8601 UTC
    action: str                # servico:NomeDaAcao  <- chave do detectionDB
    event_name: str
    event_source: str
    principal: str             # identidade estável p/ baseline (nome user/role)
    principal_arn: str
    principal_type: str
    aws_region: str = ""
    source_ip: str = ""
    user_agent: str = ""
    error_code: str = ""
    event_id: str = ""
    read_only: Optional[bool] = None
    account_id: str = ""
    raw: str = field(default="", repr=False)

    def as_row(self) -> dict:
        return asdict(self)

    @classmethod
    def from_cloudtrail_record(cls, rec: dict) -> "NormalizedEvent":
        """Constrói a partir de um registro CloudTrail (formato 'Records[]').

        Funciona tanto para o JSON nativo (eventSource, eventName,
        userIdentity...) quanto para o objeto que o LookupEvents devolve em
        ``CloudTrailEvent`` (string JSON já desempacotada por quem chama).
        """
        identity = rec.get("userIdentity", {}) or {}
        principal, parn, ptype = _principal_from_identity(identity)
        event_source = rec.get("eventSource", "")
        event_name = rec.get("eventName", "")
        read_only = rec.get("readOnly")
        if isinstance(read_only, str):
            read_only = read_only.lower() == "true"
        return cls(
            event_time=_parse_time(rec.get("eventTime")),
            action=normalize_action(event_source, event_name),
            event_name=event_name,
            event_source=event_source,
            principal=principal,
            principal_arn=parn,
            principal_type=ptype,
            aws_region=rec.get("awsRegion", "") or "",
            source_ip=rec.get("sourceIPAddress", "") or "",
            user_agent=rec.get("userAgent", "") or "",
            error_code=rec.get("errorCode", "") or "",
            event_id=rec.get("eventID", "") or "",
            read_only=read_only,
            account_id=rec.get("recipientAccountId", "") or identity.get("accountId", "") or "",
            raw=json.dumps(rec, default=str, separators=(",", ":")),
        )


# Esquema de colunas usado pelo store / DataFrames (ordem canônica).
EVENT_COLUMNS = [
    "event_time", "action", "event_name", "event_source",
    "principal", "principal_arn", "principal_type",
    "aws_region", "source_ip", "user_agent", "error_code",
    "event_id", "read_only", "account_id", "raw",
]

# --- classificação read / write / perm (para sinais de "primeira vez visto") -------
_READ_PREFIXES = ("Describe", "List", "Get", "BatchGet", "Lookup", "Search",
                  "Head", "Query", "Scan", "Select", "Preview", "View")
_WRITE_VERBS = ("Create", "Put", "Delete", "Update", "Modify", "Attach", "Detach",
                "Add", "Remove", "Set", "Run", "Start", "Stop", "Terminate", "Reboot",
                "Authorize", "Revoke", "Associate", "Disassociate", "Enable", "Disable",
                "Replace", "Restore", "Import", "Copy", "Cancel", "Publish", "Invoke",
                "Register", "Deregister", "Allocate", "Assign", "Accept", "Apply", "Send")
_PERM_SERVICES = {"iam", "organizations", "sso", "identitystore", "sso-directory", "account"}
_PERM_HINTS = ("Policy", "AccessKey", "LoginProfile", "AssumeRolePolicy", "PassRole",
               "AddUserToGroup", "RemoveUserFromGroup", "AddPermission", "RemovePermission",
               "CreateUser", "CreateRole", "CreateGroup", "CreateServiceLinkedRole",
               "Grant", "AddRoleToInstanceProfile", "Authorize", "MFADevice",
               "CreatePermissionSet", "ProvisionPermissionSet", "CreateAccountAssignment")


def classify_action(action: str, read_only=None) -> str:
    """Retorna 'read', 'write' ou 'perm' para "serviço:Ação".

    'perm' = gestão de identidade/permissão que MUTA (Attach/Put/Create/Update/Delete/
    PassRole/AddPermission…). Leituras de IAM (Get*/List*/Describe*/Simulate*, ou
    read_only=True) são 'read' (reconhecimento) — NÃO são escalada de privilégio, mesmo
    contendo "Policy"/"Role" no nome.
    """
    svc, _, name = action.partition(":")
    if not name:
        name = svc
        svc = ""
    svc = svc.lower()
    is_read = (read_only is True) or name.startswith(_READ_PREFIXES)
    # gestão de permissão só conta como 'perm' quando NÃO é leitura
    if not is_read:
        if any(h in name for h in _PERM_HINTS):
            return "perm"
        if svc in _PERM_SERVICES and name.startswith(_WRITE_VERBS):
            return "perm"
    if is_read:
        return "read"
    if name.startswith(_WRITE_VERBS):
        return "write"
    return "read"
