# Hunting Cheatsheet — Operation Meridian Drift

> **EN** · One stage at a time. Run the commands, then answer that stage's questions in the CTF before moving on.
> **PT** · Uma etapa por vez. Rode os comandos, e responda as questões daquela etapa no CTF antes de seguir.

**Before you start / Antes de começar:** `pip install -e .` · `bash unlock.sh` · `gunzip -k ctf/ctf-dataset.json.gz` · `mkdir -p out`
If `awsth` isn't on PATH, use `python3 -m awsth.cli` everywhere.

---

## H0 · Can I see the terrain? — `cloudtrailDB` — **Q1–Q5**

```bash
awsth cloudtraildb --db out/ct.sqlite --source json \
  --json-file ctf/ctf-dataset.json \
  --start 2026-07-01T00:00:00Z --end 2026-07-23T23:59:59Z

awsth inspect cloudtraildb --cloudtraildb out/ct.sqlite \
  --detectiondb detections/detections_clean.csv --out h0.html

awsth principals --db out/ct.sqlite
```

**What to observe:** total ingested, the log's start date, the **AWS account (scope)** — a hunt is scoped to ONE account; if that card shows a count instead of an ID, your data is contaminated. The noisiest principal is *not* a threat, it's a generator session. Note the principal count — you'll compare it with the baseline in H1.

> ✔ **CHECKPOINT** — answer **Q1–Q5** in the CTF, then come back for H1.

---

## H1 · Can I define "normal"? — `userDB` — **Q6–Q13**

```bash
awsth userdb --db out/user.sqlite --from-cloudtraildb out/ct.sqlite \
  --start 2026-07-01 --end 2026-07-16T23:59:59Z

awsth inspect userdb --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv --top 30 --out h1.html

awsth inspect userdb --userdb out/user.sqlite --principal carol
```

**Filter the baseline / Filtre a baseline** — this is how you answer fast:

```bash
# who escalates privileges as ROUTINE? / quem escala privilégio por ROTINA?

# OPTIONAL: which window should I use? / OPCIONAL: que janela usar?
python3 scripts/suggest_windows.py --cloudtraildb out/ct.sqlite
  # walks candidate cut dates and shows what each one would SEE
  # percorre cortes candidatos e mostra o que cada um ENXERGARIA

awsth inspect userdb --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv --tactic PrivilegeEscalation

# who does BOTH every day? (AND) / quem faz AS DUAS todo dia?
awsth inspect userdb --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv \
  --action 'iam:CreateUser' --action 'iam:AttachUserPolicy'

# any of them, glob ok / qualquer uma, aceita glob
awsth inspect userdb --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv --action 'iam:*' --match any
```

**What to observe:** how many principals the baseline knows, and how many catalogued TTPs the **normal** already contains. Compare with H0 — some principals acted in the trail but have **no baseline at all**; being new IS the signal. Find the **decoy**: privesc every day is someone's baseline, so they never deviate.

> ✔ **CHECKPOINT** — answer **Q6–Q13**, then come back for H2.

---

## H2 · Deviation AND TTP? — `verdict` — **Q14–Q22**

```bash
awsth verdict --cloudtraildb out/ct.sqlite --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv \
  --obs-start 2026-07-17T00:00:00Z --obs-end 2026-07-23T23:59:59Z \
  --out h2.html --json verdict.json

# what deviated but did NOT become a finding
awsth inspect diffdb --cloudtraildb out/ct.sqlite --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv \
  --obs-start 2026-07-17T00:00:00Z --obs-end 2026-07-23T23:59:59Z --out h2-diff.html

# the anomaly's gain over signature alone
awsth inspect gain --cloudtraildb out/ct.sqlite --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv \
  --obs-start 2026-07-17T00:00:00Z --obs-end 2026-07-23T23:59:59Z
```

**What to observe:** two principals hit Critical — one **brand new** (no baseline to deviate from), one an **insider** (own IP, so the tell is the new *action*). In `h2.html`: source IP, tool user-agent, mining region, the burst of repeated errors, and the MITRE tactics.

> ✔ **CHECKPOINT** — answer **Q14–Q22**. Missing a detail? use the pivots below.

---

## H3 · Does my candidate hide an origin? — `trace` — **Q23–Q30**

```bash
awsth trace --cloudtraildb out/ct.sqlite --principal backup-svc-account --out h3-chain.html
awsth trace --cloudtraildb out/ct.sqlite --key AKIABACKUP00GHOST01X --out h3-key.html
```

**What to observe:** the key reveals **who created it** (a session) → the session traces to the human **root**. Mind the gap between creation and first use (dwell time), and what is **missing**: the handoff never appears in CloudTrail — it happened out-of-band. Assemble root → backdoor → key for the flag.

> ✔ **CHECKPOINT** — answer **Q23–Q30** and close the case.

---

## ✜ Hand-hunting — the 3 pivots (any stage)

No `sqlite3` CLI? use Python:

```bash
python3 - <<'PY'
import sqlite3
for r in sqlite3.connect("out/ct.sqlite").execute("""
  -- paste any query below --
"""): print(r)
PY
```

**1 · ACTION — what was done** (mutations matter; reads are recon)
```sql
SELECT principal, action, source_ip, error_code, event_time
FROM events WHERE read_only=0 AND event_time>='2026-07-17'
ORDER BY principal, event_time;
```

**2 · ORIGIN — where from**
```sql
SELECT 'baseline' phase, source_ip FROM events
  WHERE principal='backup-svc-account' AND event_time<'2026-07-17' GROUP BY source_ip
UNION ALL
SELECT 'attack' phase, source_ip FROM events
  WHERE principal='backup-svc-account' AND event_time>='2026-07-17' GROUP BY source_ip;
```
> Global services (`iam`, `sts`) always log `us-east-1` — the clue is the **IP**, not the region.

**3 · USER-AGENT — which tool**
```sql
SELECT principal, user_agent, COUNT(*) n FROM events
  WHERE event_time>='2026-07-17' GROUP BY principal, user_agent ORDER BY n DESC;
```
`...AWSConsole...` → human console · `Boto3/aws-cli` → legit SDK · `S3 Browser/`, `stratus-red-team/`, `python-requests/` → **attack tool**.

**4 · Cross it — the burst**
```sql
SELECT principal, error_code, COUNT(*) n FROM events
  WHERE error_code<>'' AND event_time>='2026-07-17'
  GROUP BY principal, error_code ORDER BY n DESC;
```
**New TTP action + new IP/region + tool user-agent + a burst of denials** = your compromise.

---

## Field dictionary / Dicionário de campos

| SQL | reveals / revela |
|---|---|
| `action` | the action — the TTP base |
| `read_only` | read (recon) vs mutation |
| `source_ip` | **origin** — a new IP is a strong lead |
| `aws_region` | region (global = us-east-1) |
| `user_agent` | **tool** — console / SDK / attack |
| `principal` / `principal_arn` | the actor; the ARN keeps the session name |
| `error_code` | denials in a burst = probing |
| `raw` | full event JSON — the trace goldmine |

## The Meridian traps / As pegadinhas

- **the daily escalator** — privesc every day IS her baseline, so she never deviates. Don't chase her.
- **the insider** — attacks from her own IP; the tell is the new *action*.
- **the newborn** — no baseline at all; being new and active in the window IS the signal.
- **empty requestParameters** — real logs omit them; when the chain breaks, the gap + IP/UA shift is still evidence.

---

*Deviation AND TTP — build once, hunt forever.*
