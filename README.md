# 🛰️ AWS Threat Hunter — Hands-on Workshop

**Behavioral Threat Hunting on AWS CloudTrail** · BSidesLV & DEF CON 34

![Python](https://img.shields.io/badge/python-%E2%89%A53.9-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![No AWS account](https://img.shields.io/badge/AWS%20account-not%20required-success)
![Runs offline](https://img.shields.io/badge/runs-100%25%20offline-informational)

> [!IMPORTANT]
> **No AWS account required.** Everything runs **100% offline** on your laptop — a machine with Docker (or Python ≥ 3.9) is all you need.
> The CTF, the dataset, and the lab data ship **inside a password-protected zip**. You'll get the password **in class**.

![Pipeline](docs/assets/pipeline.en.png)

---

## The scenario

**You've been hired as a threat hunter.**

A company runs the standard playbook — a SOC watching a SIEM full of signature rules — and on paper everything is green. But leadership isn't convinced. Rules only catch what someone already thought to write down; they're blind to the novel, the slow, and the trusted insider. So they bring you in to answer the question the dashboards can't: **is there something in here we simply aren't seeing?**

No alert has fired. There's no incident to reconstruct. You start from a **hypothesis** — *assume a competent adversary is present who was careful enough not to trip a single rule* — and go prove or refute it against the logs. That's the posture: not reactive incident response, but **proactive hunting**.

The method is **behavioral**. You learn what *normal* looks like for each principal, then hunt for what **deviates from that baseline _and_ matches a known TTP**. Anomaly alone is noise; a TTP match alone is a guess. The **conjunction** is a credible, low-noise signal — and it's how you find the threat that was *designed* not to trip a rule.

That thesis — **deviation AND TTP** — is the whole workshop, packaged as a tiny Python toolkit (`awsth`) you build and run stage by stage.

---

## The pipeline

`awsth` is a granular toolkit; each stage is one step of a hunt:

| Stage | Command | What it does |
|-------|---------|--------------|
| **cloudtrailDB** | `awsth cloudtraildb` | Ingest CloudTrail events into a queryable store |
| **userDB** | `awsth userdb` | Build a per-principal baseline — *what's normal* |
| **diff ∩ detectionDB** | `awsth verdict` | Keep only deviation **AND** a TTP match |
| **verdict** | `awsth verdict` | Score the kill-chain → a name, a technique, a timeline |
| **trace** | `awsth trace` | Reverse-timeline a finding back to its human root |

The baseline is a portable ~90 KB SQLite artifact: **build once, hunt forever.**

---

## Quick start

### Option A — Docker (recommended)

```bash
make docker-build      # builds the image, data baked in
make docker-run        # shell with awsth ready
```

### Option B — Local Python (no dependencies required)

```bash
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install -e .
awsth --help           # or:  python3 -m awsth.cli --help
```

> If `awsth` isn't on your PATH after install, use `python3 -m awsth.cli` anywhere you see `awsth`.

### Then: unlock the material (password given in class)

```bash
bash unlock.sh         # prompts for the password
```

This extracts the CTF, the dataset, and the lab data from `ctf/workshop-secure.zip`. See **[`ctf/START_HERE.md`](ctf/START_HERE.md)** for the full flow.

---

## The CTF — *Operation Meridian Drift*

A hypothesis-driven hunt across four stages (H0 → H3). Nothing fired; the dashboards are green. You **assume** a breach the alerts missed and prove — or refute — it against 142,152 real-shaped CloudTrail events.

- **29 questions / 425 points**, bilingual **EN/PT**, dark/light themes.
- Self-contained HTML — opens in any browser, no server.
- One insider, one backdoor identity, one leaked key — and a chain that leads to a single name.

### The challenges

Each stage is one hypothesis — and one command from the pipeline. You run it, read the report, and answer:

| Stage | The question you're testing | Pipeline stage | Points |
|-------|-----------------------------|----------------|:------:|
| **H0** | *Can I see the terrain?* — ingest the trail, get your bearings: how big, when, whose account. | `cloudtrailDB` | Q1–Q5 |
| **H1** | *Can I define normal?* — baseline each principal, so "new for this one" finally means something (and spot the decoy that never deviates). | `userDB` | Q6–Q13 |
| **H2** | *Did anyone deviate **AND** run a TTP?* — the hunt itself. Two principals hit Critical: one brand-new, one a trusted insider. | `verdict` | Q14–Q22 |
| **H3** | *Does my candidate hide an origin?* — pivot. Reverse-timeline a leaked key back to the human root, across a gap the logs don't explain. | `trace` | Q23–Q29 |

Close all four and you've proven a compromise no alert ever caught — and you assemble the final flag: `Vegas{root:backdoor:key}`.

Guides: **[`ctf/START_HERE.md`](ctf/START_HERE.md)** (setup → flag), **[`ctf/LAB_GUIDE.html`](ctf/LAB_GUIDE.html)** (each stage, step by step), and **[`ctf/HUNTING_CHEATSHEET.md`](ctf/HUNTING_CHEATSHEET.md)** (native `awsth` commands + the three manual pivots).

---

## What's in the box

```
awsth/          the toolkit (cloudtraildb · userdb · verdict · trace · inspect)
ctf/            START_HERE, cheatsheets, lab guide, and workshop-secure.zip (locked)
detections/     detection catalog — actions mapped to MITRE ATT&CK for IaaS
config/         principal personas and tool signatures the engine uses
```

The CTF, dataset, lab datasets, and answer keys are **not** in the open tree — they live encrypted in `ctf/workshop-secure.zip` and unlock with the class password.

---

## Requirements

- **Docker** (Option A), or **Python ≥ 3.9** (Option B — the engine has *no* required dependencies).
- No cloud credentials, no AWS account, no network. Everything is local and offline.

---

## About

Built by **Rodrigo Montoro** ([Clavis Security](https://www.clavis.com.br)) for BSidesLV and DEF CON 34.

Lineage: DEF CON Cloud Village *"Tales of an AWS Detection Engineering"* -> fwd:cloudsec *"Hunting AWS Threat Actors with Access Analyzer"* -> this workshop.

Licensed under the [MIT License](LICENSE).

---

<sub>Deviation AND TTP — build once, hunt forever. See you at DEF CON 34. 🛰️</sub>
