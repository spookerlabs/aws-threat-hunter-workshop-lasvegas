# Operation Meridian Drift — Start Here / Comece Aqui

> **EN** · A hypothesis-driven threat hunting CTF. No alert fired — you assume a breach is hiding and prove it.
> **PT** · Um CTF de threat hunting guiado por hipóteses. Nenhum alerta disparou — você assume que há uma brecha escondida e prova.

---

## Index / Índice

| # | Step / Passo | What you get / O que você obtém |
|---|---|---|
| **1** | [Setup / Preparação](#1-setup--preparação) | `awsth` working / funcionando |
| **2** | [Unlock / Destrave](#2-unlock-the-material--destrave-o-material) | the CTF + the dataset |
| **3** | [Unpack / Descompacte](#3-unpack-the-dataset--descompacte-o-dataset) | `ctf-dataset.json` (142,081 events) |
| **4** | [Open the CTF / Abra o CTF](#4-open-the-ctf--abra-o-ctf) | 29 questions, 4 hypotheses |
| **5** | [Run the pipeline / Rode o pipeline](#5-run-the-pipeline-answer-as-you-go--rode-o-pipeline-responda-conforme-avança) | `h0` `h1` `h2` `h3` reports — **use [LAB_GUIDE.html](LAB_GUIDE.html)** |
| **6** | [Check your flag / Confira a flag](#6-check-your-flag--confira-sua-flag) | `Vegas{...}` |
| **7** | [Hunt by hand / Cace na mão](#7-hunt-by-hand--cace-na-mão) | the cheatsheet |

**The hunt in one line / A caça em uma linha:**
`cloudtrailDB` → `userDB` → `verdict` → `trace` — ingest, learn normal, find deviation ∩ TTP, trace to the human.


## 1. Setup / Preparação

**Option A — Docker (recommended / recomendado):**
```bash
docker load -i ath-workshop.tar
docker run --rm -it ath-workshop              # opens a shell with awsth ready
```

**Option B — Local Python:**
```bash
cd aws-threat-hunter-workshop
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install -e . --break-system-packages
awsth --help        # or:  python3 -m awsth.cli --help
```

---

## 2. Unlock the material / Destrave o material

The CTF, the dataset, and the lab data ship **inside a password-protected zip** (`ctf/workshop-secure.zip`). You'll get the password **in class**. Then:
O CTF, o dataset e os dados dos labs vêm **dentro de um zip com senha** (`ctf/workshop-secure.zip`). Você recebe a senha **na aula**. Depois:

```bash
bash unlock.sh          # prompts for the password / pede a senha
# -> unpacks ctf/operation-meridian-drift.html and ctf/ctf-dataset.json.gz
```

---

## 3. Unpack the dataset / Descompacte o dataset

```bash
gunzip -k ctf/ctf-dataset.json.gz     # -> ctf/ctf-dataset.json  (142,152 events)
```

---

## 4. Open the CTF / Abra o CTF

Open **`ctf/operation-meridian-drift.html`** in any browser. No server needed.
Abra **`ctf/operation-meridian-drift.html`** em qualquer navegador. Sem servidor.

- Toggles: **EN/PT** and **dark/light** (top toolbar).
- **29 questions / 425 points**, four hypotheses (H0→H3). Every answer comes from a report YOU generated.

---

> **Prefer a guided walkthrough?** Open **[LAB_GUIDE.html](LAB_GUIDE.html)** — the hunt broken into H0→H3, each with the exact command, what to observe, and which questions it answers.
> **Prefere um passo-a-passo guiado?** Abra **[LAB_GUIDE.html](LAB_GUIDE.html)** — a caça em H0→H3, cada uma com o comando exato, o que observar e quais questões responde.

## 5. Run the pipeline, answer as you go / Rode o pipeline, responda conforme avança

> ### 📖 Do this stage by stage — open **[LAB_GUIDE.html](LAB_GUIDE.html)**
> That guide breaks the hunt into H0 → H1 → H2 → H3. For every phase it explains **why** you run each
> command, **what each flag does**, **what output to expect**, and **how to read the report** it produces.
> The block below is the same commands as a quick reference — the guide is where you learn them.
>
> ### 📖 Faça fase a fase — abra o **[LAB_GUIDE.html](LAB_GUIDE.html)**
> Ele quebra a caça em H0 → H1 → H2 → H3. Para cada fase explica **por que** você roda cada comando,
> **o que cada flag faz**, **que saída esperar** e **como ler o relatório** que sai dali.
> O bloco abaixo são os mesmos comandos como referência rápida — o guia é onde você aprende.

Each hypothesis is one pipeline stage. Run it, read the report, answer that stage's questions.
Cada hipótese é um estágio. Rode, leia o relatório, responda as questões daquele estágio.

```bash
DS=ctf/ctf-dataset.json
mkdir -p out          # the pipeline writes SQLite here / o pipeline grava SQLite aqui

# H0 · terrain / terreno
awsth cloudtraildb --db out/ct.sqlite --source json --json-file $DS \
  --start 2026-07-01T00:00:00Z --end 2026-07-23T23:59:59Z
awsth inspect cloudtraildb --cloudtraildb out/ct.sqlite \
  --detectiondb detections/detections_clean.csv --out h0.html

# H1 · normal / o normal   (baseline Jul 01–16)
awsth userdb --db out/user.sqlite --from-cloudtraildb out/ct.sqlite \
  --start 2026-07-01 --end 2026-07-16T23:59:59Z
awsth inspect userdb --userdb out/user.sqlite \
  --cloudtraildb out/ct.sqlite \
  --detectiondb detections/detections_clean.csv --out h1.html
  # --cloudtraildb adds the "No baseline" tab / adiciona a aba "Sem baseline"

# H2 · deviation AND TTP / desvio E TTP   (observation Jul 17–23)
awsth verdict --cloudtraildb out/ct.sqlite --userdb out/user.sqlite \
  --detectiondb detections/detections_clean.csv \
  --obs-start 2026-07-17T00:00:00Z --obs-end 2026-07-23T23:59:59Z \
  --out h2.html --json verdict.json

# H3 · origin / origem   (pivot by principal and by key)
# use the principal and the key YOU found in H2 / use o principal e a chave que VOCÊ achou no H2
awsth trace --cloudtraildb out/ct.sqlite --principal <PRINCIPAL> --out h3-chain.html
awsth trace --cloudtraildb out/ct.sqlite --key <AKIA...>     --out h3-key.html
```

> **Windows rule / Regra das janelas:** baseline goes to **Jul 16**, observation starts **Jul 17**. Ingestion needs `--end 2026-07-23` to cover the attack (days 21–22). Always `rm -rf out` before re-ingesting — SQLite is reused.
> Baseline até **16/07**, observação a partir de **17/07**. A ingestão precisa de `--end 2026-07-23` p/ cobrir o ataque (dias 21–22). Sempre `rm -rf out` antes de reingerir.

---

## 6. Check your flag / Confira sua flag

The CTF checks answers in-browser. When you close all 29, it reveals the final report + the flag.
O CTF confere no navegador. Ao fechar as 29, revela o relatório final + a flag.

The flag has the shape `Vegas{root:backdoor:key}` — three things you discovered along the way.
A flag tem o formato `Vegas{raiz:backdoor:chave}` — três coisas que você descobriu no caminho.

---

*If `awsth` isn't on your PATH, use `python3 -m awsth.cli` everywhere instead.*
*Se `awsth` não estiver no PATH, use `python3 -m awsth.cli` no lugar.*

---

## 7. Hunt by hand / Cace na mão

The pipeline gives the verdict; now understand *why*. See **[HUNTING_CHEATSHEET.md](HUNTING_CHEATSHEET.md)** — the native `awsth` commands (incl. `trace`), the 3 pivots (action / origin / user-agent), and the Meridian traps.
O pipeline dá o veredito; agora entenda o *porquê*. Veja **[HUNTING_CHEATSHEET.md](HUNTING_CHEATSHEET.md)** — os comandos nativos do `awsth` (incl. `trace`), os 3 pivôs e as pegadinhas.
