#!/usr/bin/env python3
"""Validação estrutural do CTF — roda antes de empacotar.
   Pega os erros que já morderam: div desbalanceada, questão aninhada,
   tag dentro de atributo, resposta vazando em outra questão."""
import re, sys
from pathlib import Path

CTF = Path(__file__).resolve().parent.parent / "ctf" / "operation-meridian-drift.html"


def check_engine() -> list:
    """Sanidade do engine: o relatório do userDB precisa do filtro (HTML + JS)."""
    errs = []
    tr = Path(__file__).resolve().parent.parent / "awsth" / "trace.py"
    if tr.exists():
        t = tr.read_text(encoding="utf-8")
        if "keycard" not in t:
            errs.append("trace.py sem o painel da chave no HTML (keycard)")
        if 'html lang="pt"' in t:
            errs.append("trace.py: HTML ainda com lang=pt")
    insp = Path(__file__).resolve().parent.parent / "awsth" / "inspect.py"
    if not insp.exists():
        return errs
    s = insp.read_text(encoding="utf-8")
    for needle, what in [("pfTactic", "dropdown de tática (HTML)"),
                         ("pfAction", "campo de ação (HTML)"),
                         ("applyFilters", "JS do filtro"),
                         ("tp-orphans", "aba 'sem baseline'"),
                         ("window_start", "janela da baseline no cabeçalho")]:
        if needle not in s:
            errs.append(f"inspect.py sem {what} ({needle})")
    # tag HTML dentro de atributo no gerador (o bug do placeholder)
    if re.search(r'placeholder="\' \+ _L\(', s):
        errs.append("inspect.py: _L() dentro de um atributo placeholder")
    return errs

def main() -> int:
    if not CTF.exists():
        print(f"[skip] {CTF} não encontrado (material trancado?)"); return 0
    h = CTF.read_text(encoding="utf-8")
    body = h[h.find("<body"):]
    body = re.sub(r"<script.*?</script>", "", body, flags=re.S)
    errs = []

    # 1) divs balanceadas
    if body.count("<div") != body.count("</div>"):
        errs.append(f"div desbalanceada: {body.count('<div')} abre / {body.count('</div>')} fecha")

    # 2) todas as questões no mesmo nível de aninhamento
    depth, depths = 0, {}
    for m in re.finditer(r"<section\b|</section>|<div\b[^>]*>|</div>", body):
        t = m.group(0)
        if t.startswith("</"):
            depth -= 1
        else:
            if 'class="q"' in t:
                q = re.search(r"Q(\d+) · ", body[m.end():m.end() + 400])
                if q: depths[int(q.group(1))] = depth
            depth += 1
    if len(set(depths.values())) > 1:
        errs.append(f"questões em níveis diferentes: {sorted(set(depths.values()))}")

    # 3) numeração sequencial
    ns = sorted(depths)
    if ns != list(range(1, len(ns) + 1)):
        errs.append(f"numeração com buraco: {ns}")

    # 4) tag HTML dentro de atributo (o bug do placeholder)
    if re.search(r'(placeholder|title|value)="[^"]*<', h):
        errs.append("tag HTML dentro de um atributo")

    # 5) resposta de uma questão aparecendo em questão ANTERIOR
    ans = {}
    for b in h.split('<div class="q" ')[1:]:
        a = re.search(r'^data-a="([^"]*)"', b); q = re.search(r"Q(\d+) · ", b)
        if a and q: ans[int(q.group(1))] = a.group(1)
    blocks = {}
    for b in h.split('<div class="q" ')[1:]:
        q = re.search(r"Q(\d+) · ", b)
        if not q: continue
        # só o texto VISÍVEL: enunciado + dica (atributos como data-alt não contam)
        vis = " ".join(re.findall(r'class="q-(?:text|hint)">(.*?)</p>', b, re.S))
        blocks[int(q.group(1))] = re.sub(r"<[^>]+>", "", vis)
    for n, a in ans.items():
        if len(a) < 6 or a.startswith("Vegas{"): continue
        for m, txt in blocks.items():
            if m < n and a.lower() in txt.lower():
                errs.append(f"resposta da Q{n} ({a}) vaza na Q{m} (anterior)")

    # padrão de todos os HTMLs do aluno: inglês + light por default
    ctfdir = CTF.parent
    for f in ["operation-meridian-drift.html", "LAB_GUIDE.html",
              "HUNTING_CHEATSHEET.html", "README.html"]:
        p = ctfdir / f
        if not p.exists():
            continue
        b = re.search(r"<body[^>]*>", p.read_text(encoding="utf-8"))
        if not b:
            continue
        tag = b.group(0)
        if 'data-lang="en"' not in tag:
            errs.append(f"{f}: default não é inglês")
        if 'data-theme="light"' not in tag:
            errs.append(f"{f}: default não é light")

    errs += check_engine()

    if errs:
        print("[FALHOU] validação do CTF:")
        for e in errs: print("  ✗", e)
        return 1
    print(f"[ok] CTF válido: {len(ans)} questões, estrutura balanceada, sem vazamentos")
    return 0

if __name__ == "__main__":
    sys.exit(main())
