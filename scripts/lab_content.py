#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Conteúdo didático do LAB_GUIDE — cada fase, cada comando explicado flag a flag."""

# Cada comando:
#   label_en/pt : o que ele faz, em uma linha
#   code        : o comando
#   why_en/pt   : POR QUE rodar isso agora (a intenção de caça)
#   flags       : [(flag, explicação en / pt)]
#   expect_en/pt: o que aparece na tela quando dá certo

STAGES = [
# ───────────────────────────────── H0 ─────────────────────────────────
dict(
  id="H0", color="teal", db="cloudtrailDB",
  hyp="Can I see the terrain?", hyp_pt="Consigo ver o terreno?",
  goal=("Before hunting anything you need the ground under your feet: how many events, over what period, "
        "in which account, and who acts in it. This stage answers none of those by magic — it builds the "
        "store you will query for the rest of the workshop."),
  goal_pt=("Antes de caçar qualquer coisa você precisa do chão sob os pés: quantos eventos, em que período, "
           "em qual conta e quem age nela. Esta fase não responde nada por mágica — ela constrói o store que "
           "você vai consultar no resto do workshop."),
  cmds=[
    dict(
      label="Ingest the raw trail into a queryable store",
      label_pt="Ingira a trilha bruta num store consultável",
      code=("awsth cloudtraildb --db out/ct.sqlite --source json \\\n"
            "  --json-file ctf/ctf-dataset.json \\\n"
            "  --start 2026-07-01T00:00:00Z --end 2026-07-23T23:59:59Z"),
      why=("CloudTrail JSON is nested and huge — you cannot hunt in it directly. This normalises every event "
           "into flat columns (principal, action, ip, region, user-agent, error) inside a SQLite file. "
           "Everything downstream reads from this one file."),
      why_pt=("O JSON do CloudTrail é aninhado e enorme — não dá para caçar direto nele. Isto normaliza cada "
              "evento em colunas planas (principal, ação, ip, região, user-agent, erro) dentro de um SQLite. "
              "Todo o resto lê deste único arquivo."),
      flags=[
        ("--db out/ct.sqlite", "where the store is written. Delete it (<code>rm -rf out</code>) before re-ingesting — it appends.",
                               "onde o store é gravado. Apague (<code>rm -rf out</code>) antes de reingerir — ele acumula."),
        ("--source json", "read from a JSON export. Other sources exist for real accounts: <code>lookup</code> (CloudTrail API), <code>athena</code>, <code>opensearch</code>.",
                          "lê de um export JSON. Existem outras fontes para contas reais: <code>lookup</code> (API do CloudTrail), <code>athena</code>, <code>opensearch</code>."),
        ("--start / --end", "the ingestion window. It must cover the WHOLE period, including the attack days — if you stop at Jul 17 you will never see the attack.",
                            "a janela de ingestão. Precisa cobrir TODO o período, incluindo os dias do ataque — se parar em 17/07 você nunca verá o ataque."),
      ],
      expect="[cloudtrailDB] +142081 eventos (total=142081) -> out/ct.sqlite",
      expect_pt="[cloudtrailDB] +142081 eventos (total=142081) -> out/ct.sqlite"),
    dict(
      label="Turn the store into a readable report",
      label_pt="Transforme o store num relatório legível",
      code=("awsth inspect cloudtraildb --cloudtraildb out/ct.sqlite \\\n"
            "  --detectiondb detections/detections_clean.csv --out h0.html"),
      why=("The store is a database; you need a picture. This writes an HTML report with the summary cards, "
           "the tactic breakdown, and the ranked list of who acts in the account."),
      why_pt=("O store é um banco; você precisa de um retrato. Isto escreve um relatório HTML com os cards de "
              "resumo, a quebra por tática e a lista ordenada de quem age na conta."),
      flags=[
        ("--detectiondb …csv", "the catalogue that maps an AWS action to MITRE tactics. Without it the report still works, but it cannot tell you how much of the traffic a signature engine would flag.",
                               "o catálogo que mapeia uma ação AWS para táticas MITRE. Sem ele o relatório funciona, mas não mostra quanto do tráfego uma engine de assinatura marcaria."),
        ("--out h0.html", "writes the report. Open it in your browser — this is where H0's answers live.",
                          "escreve o relatório. Abra no navegador — é onde estão as respostas do H0."),
      ],
      expect="[inspect] relatório HTML -> h0.html",
      expect_pt="[inspect] relatório HTML -> h0.html"),
  ],
  read=("Open <code>h0.html</code>. The top row of cards is your terrain: how many events were ingested, which "
        "single AWS account they all belong to, and how many distinct principals act in it. Then click the "
        "<b>Top principals</b> tab — it is sorted by volume. Sit with the first row for a second: the loudest "
        "identity in an account is almost never the attacker. It is usually automation."),
  read_pt=("Abra o <code>h0.html</code>. A fileira de cards do topo é o seu terreno: quantos eventos foram "
           "ingeridos, a qual conta AWS única todos pertencem e quantos principals distintos agem nela. Depois "
           "clique na aba <b>Top principals</b> — ordenada por volume. Pare um segundo na primeira linha: a "
           "identidade mais barulhenta de uma conta quase nunca é o atacante. Costuma ser automação."),
  questions=[1,2,3,4,5]),

# ───────────────────────────────── H1 ─────────────────────────────────
dict(
  id="H1", color="amber", db="userDB",
  hyp="Can I define \u201cnormal\u201d?", hyp_pt="Consigo definir o \u201cnormal\u201d?",
  goal=("This is the stage people skip, and it is the one that makes the method work. You cannot call anything "
        "anomalous until you can say, per identity, what ordinary looks like. Here you learn each principal's "
        "habits from a window that ends BEFORE the period you will inspect."),
  goal_pt=("Esta é a fase que as pessoas pulam, e é a que faz o método funcionar. Você não pode chamar nada de "
           "anômalo até conseguir dizer, por identidade, como é o ordinário. Aqui você aprende os hábitos de cada "
           "principal a partir de uma janela que termina ANTES do período que você vai inspecionar."),
  cmds=[
    dict(
      label="Build the baseline (the two-window rule)",
      label_pt="Construa a baseline (a regra das duas janelas)",
      code=("awsth userdb --db out/user.sqlite --from-cloudtraildb out/ct.sqlite \\\n"
            "  --start 2026-07-01 --end 2026-07-16T23:59:59Z"),
      why=("For every principal this records the actions, services, IPs, regions and user-agents it used during "
           "the learning window. That profile becomes the yardstick: later, anything outside it counts as "
           "deviation. The baseline is small and portable — build once, hunt many times."),
      why_pt=("Para cada principal isto registra as ações, serviços, IPs, regiões e user-agents usados durante a "
              "janela de aprendizado. Esse perfil vira a régua: depois, tudo fora dele conta como desvio. A "
              "baseline é pequena e portátil — construa uma vez, cace várias."),
      flags=[
        ("--from-cloudtraildb", "reads from the store you built in H0 — no re-parsing of JSON.",
                                "lê do store que você construiu no H0 — sem reprocessar o JSON."),
        ("--start / --end", "<b>the most important flag pair in the workshop.</b> This is the LEARNING window. It must end BEFORE the period you want to inspect, otherwise you teach the baseline the attack itself and the attack becomes \u201cnormal\u201d.",
                            "<b>o par de flags mais importante do workshop.</b> Esta é a janela de APRENDIZADO. Ela precisa terminar ANTES do período que você quer inspecionar, senão você ensina o ataque à baseline e o ataque vira \u201cnormal\u201d."),
      ],
      expect="[userdb] baseline construído: 31 principals, 136104 eventos, 2837 pares principal-ação",
      expect_pt="[userdb] baseline construído: 31 principals, 136104 eventos, 2837 pares principal-ação"),
    dict(
      label="Report the baseline — with the trail alongside it",
      label_pt="Relate a baseline — com a trilha ao lado",
      code=("awsth inspect userdb --userdb out/user.sqlite \\\n"
            "  --cloudtraildb out/ct.sqlite \\\n"
            "  --detectiondb detections/detections_clean.csv --out h1.html"),
      why=("Same idea as H0: turn the store into something you can read. Passing the trail as well lets the "
           "report compare the two and show you which identities exist in the trail but have no baseline at all."),
      why_pt=("Mesma ideia do H0: transformar o store em algo legível. Passar a trilha junto permite ao relatório "
              "comparar os dois e mostrar quais identidades existem na trilha mas não têm baseline nenhuma."),
      flags=[
        ("--cloudtraildb", "optional, but do it: it adds the <b>No baseline</b> tab — principals that act in the trail yet were never seen during the learning window.",
                           "opcional, mas faça: adiciona a aba <b>Sem baseline</b> — principals que agem na trilha mas nunca foram vistos na janela de aprendizado."),
        ("--detectiondb …csv", "lets the report tell you how many catalogued TTPs the NORMAL already contains, and powers the tactic filter.",
                               "permite ao relatório dizer quantas TTPs catalogadas o NORMAL já contém, e alimenta o filtro por tática."),
      ],
      expect="[inspect] relatório HTML -> h1.html",
      expect_pt="[inspect] relatório HTML -> h1.html"),
    dict(
      optional=True,
      label="OPTIONAL \u2014 let the data suggest the window",
      label_pt="OPCIONAL \u2014 deixe o dado sugerir a janela",
      code=("python3 scripts/suggest_windows.py --cloudtraildb out/ct.sqlite"),
      why=("\u201cWhich window do I use?\u201d is the question everyone asks on Monday, and the honest answer is "
           "\u2018it depends on your data\u2019. This walks several candidate cut dates and, for each one, measures: "
           "whether the baseline had stopped learning new actions (saturation), how much volume sits on each side, "
           "how much noise a signature alone would raise in the observation, and \u2014 the part that matters \u2014 "
           "which findings that cut would actually see."),
      why_pt=("\u201cQue janela eu uso?\u201d \u00e9 a pergunta que todo mundo faz na segunda-feira, e a resposta honesta "
              "\u00e9 \u2018depende do seu dado\u2019. Isto percorre v\u00e1rias datas de corte candidatas e, para cada uma, "
              "mede: se a baseline j\u00e1 parou de aprender a\u00e7\u00f5es novas (satura\u00e7\u00e3o), quanto volume fica de cada "
              "lado, quanto ru\u00eddo uma assinatura sozinha levantaria na observa\u00e7\u00e3o e \u2014 a parte que importa \u2014 "
              "quais findings aquele corte enxergaria."),
      flags=[
        ("--cloudtraildb", "reads the store you already built in H0. You can also point it straight at a JSON export with <code>--json-file</code>.",
                           "l\u00ea o store que voc\u00ea j\u00e1 construiu no H0. D\u00e1 para apontar direto para um export JSON com <code>--json-file</code>."),
        ("--out report.html", "optional: writes an HTML report where each candidate row opens with its findings and the ready-to-run commands.",
                              "opcional: escreve um relat\u00f3rio HTML onde cada linha de candidato abre com os findings e os comandos prontos."),
      ],
      expect="a table of candidate cuts, each with its findings, and a closing note: the window is your call",
      expect_pt="uma tabela de cortes candidatos, cada um com seus findings, e a nota final: a janela \u00e9 sua escolha"),
  ],
  read=("Open <code>h1.html</code>. Read the top cards first. Then use the two filters above the principals "
        "table — they are the point of this stage. The <b>tactic dropdown</b> answers \u201cwho escalates privileges "
        "as part of their job?\u201d; the <b>action box</b> takes several actions at once and requires ALL of them, "
        "which is how you isolate a very specific behaviour. Finally open the <b>No baseline</b> tab and look at "
        "the First seen column."),
  read_pt=("Abra o <code>h1.html</code>. Leia os cards do topo primeiro. Depois use os dois filtros acima da tabela "
           "de principals — eles são o ponto desta fase. O <b>dropdown de tática</b> responde \u201cquem escala "
           "privilégio como parte do trabalho?\u201d; a <b>caixa de ação</b> aceita várias ações e exige TODAS, que é "
           "como você isola um comportamento bem específico. Por fim abra a aba <b>Sem baseline</b> e olhe a coluna "
           "Primeiro visto."),
  instructor_note=("EXPECT THIS QUESTION: \u201cwhy does H1 say 31 principals when H0 said 34?\u201d Short answer for the "
                   "room: the trail counts everyone who ever acted; the baseline only counts who acted during the "
                   "learning window. The three missing ones were created after Jul 16 — they have no history to "
                   "deviate from, which is exactly why they matter in H2."),
  questions=[6,7,8,9,10,11,12,13]),

# ───────────────────────────────── H2 ─────────────────────────────────
dict(
  id="H2", color="red", db="verdict",
  hyp="Did anyone deviate AND run a TTP?", hyp_pt="Alguém desviou E rodou uma TTP?",
  goal=("The hunt itself. Now that you know what normal is, you sweep the period you did NOT learn from and keep "
        "only the conjunction: behaviour that is new for that principal AND matches a catalogued technique. "
        "Novelty alone is change; a TTP alone is someone's day job. Together they are a finding."),
  goal_pt=("A caça em si. Agora que você sabe o que é normal, varre o período que você NÃO aprendeu e mantém "
           "apenas a conjunção: comportamento novo para aquele principal E que bate com uma técnica catalogada. "
           "Novidade sozinha é mudança; TTP sozinha é o trabalho de alguém. Juntas, são um achado."),
  cmds=[
    dict(
      label="Run the verdict over the observation window",
      label_pt="Rode o veredito sobre a janela de observação",
      code=("awsth verdict --cloudtraildb out/ct.sqlite --userdb out/user.sqlite \\\n"
            "  --detectiondb detections/detections_clean.csv \\\n"
            "  --obs-start 2026-07-17T00:00:00Z --obs-end 2026-07-23T23:59:59Z \\\n"
            "  --out h2.html --json verdict.json"),
      why=("This is where the three databases meet. It diffs the observation window against each principal's "
           "baseline, keeps what is new, checks each new action against the catalogue, and scores what survives. "
           "The score blends how severe the techniques are, how much of the kill-chain they cover, and how far "
           "the behaviour sits from that principal's normal."),
      why_pt=("É aqui que os três bancos se encontram. Ele compara a janela de observação com a baseline de cada "
              "principal, mantém o que é novo, confere cada ação nova contra o catálogo e pontua o que sobrevive. "
              "O score combina a severidade das técnicas, quanto da kill-chain elas cobrem e quão longe o "
              "comportamento está do normal daquele principal."),
      flags=[
        ("--cloudtraildb + --userdb", "the trail supplies what happened; the baseline supplies what was expected. Both are required — this is the conjunction.",
                                      "a trilha fornece o que aconteceu; a baseline fornece o que era esperado. Os dois são obrigatórios — é a conjunção."),
        ("--obs-start / --obs-end", "the INSPECTION window. Note it starts exactly where the baseline stopped (Jul 17) — no overlap, no gap.",
                                    "a janela de INSPEÇÃO. Note que ela começa exatamente onde a baseline parou (17/07) — sem sobreposição, sem buraco."),
        ("--json verdict.json", "the machine-readable findings. Handy if you want to pipe results into a ticket or another tool.",
                                "os achados em formato de máquina. Útil se você quiser jogar o resultado num ticket ou em outra ferramenta."),
      ],
      expect="0.90 [Critical] … · 0.90 [Critical] … · then Medium and Low rows",
      expect_pt="0.90 [Critical] … · 0.90 [Critical] … · depois linhas Medium e Low"),
  ],
  read=("Open <code>h2.html</code>. Findings are ordered by score, highest first — start at the top. Click a "
        "finding to expand it: you get why it scored (the three components), a Summary, the Context, and a full "
        "<b>Timeline</b> with every event: action, IP, region, error, and a <b>JSON</b> toggle showing the raw "
        "event. Almost every H2 answer is in that expanded card. Note that two very different profiles both reach "
        "Critical — one is brand new, the other has been around all along."),
  read_pt=("Abra o <code>h2.html</code>. Os achados vêm ordenados por score, do maior — comece pelo topo. Clique "
           "num achado para expandir: você vê por que pontuou (os três componentes), um Resumo, o Contexto e um "
           "<b>Timeline</b> completo com cada evento: ação, IP, região, erro e um botão <b>JSON</b> com o evento "
           "cru. Quase toda resposta do H2 está nesse card expandido. Repare que dois perfis bem diferentes chegam "
           "a Critical — um é novo em folha, o outro sempre esteve lá."),
  questions=[14,15,16,17,18,19,20,21,22]),

# ───────────────────────────────── H3 ─────────────────────────────────
dict(
  id="H3", color="violet", db="trace",
  hyp="Does my candidate hide an origin?", hyp_pt="Meu candidato esconde uma origem?",
  goal=("A finding is not the end — it is a thread. Something created that identity, and something created "
        "whatever created it. This stage walks the chain backwards, event by event, until it reaches a human. "
        "That is the name you report."),
  goal_pt=("Um achado não é o fim — é uma ponta de fio. Alguma coisa criou aquela identidade, e alguma coisa criou "
           "quem a criou. Esta fase percorre a cadeia para trás, evento a evento, até chegar num humano. Esse é o "
           "nome que você reporta."),
  cmds=[
    dict(
      label="Trace a principal back to its origin",
      label_pt="Rastreie um principal até a origem",
      code=("awsth trace --cloudtraildb out/ct.sqlite \\\n"
            "  --principal <THE PRINCIPAL YOU FOUND> --out h3-chain.html"),
      why=("Given an identity, this searches the trail for the event that CREATED it (CreateUser, CreateRole, "
           "CreateAccessKey…), then takes whoever ran that event and repeats the search for them, and again, "
           "until nobody created the actor — that is the root."),
      why_pt=("Dada uma identidade, ele procura na trilha o evento que a CRIOU (CreateUser, CreateRole, "
              "CreateAccessKey…), pega quem rodou aquele evento e repete a busca para essa pessoa, e de novo, até "
              "ninguém ter criado o ator — essa é a raiz."),
      flags=[
        ("--principal &lt;name&gt;", "the identity you want to explain. Use the one your verdict flagged — do not guess.",
                                     "a identidade que você quer explicar. Use a que o seu veredito marcou — não chute."),
        ("--out h3-chain.html", "renders the chain as a vertical timeline you can show to someone else.",
                                "renderiza a cadeia como um timeline vertical que você pode mostrar para outra pessoa."),
      ],
      expect="a chain of nodes ending in 🔺 RAIZ / ROOT",
      expect_pt="uma cadeia de nós terminando em 🔺 RAIZ"),
    dict(
      label="Pivot on a leaked access key",
      label_pt="Pivote a partir de uma chave vazada",
      code=("awsth trace --cloudtraildb out/ct.sqlite \\\n"
            "  --key <AKIA... THE KEY YOU FOUND> --out h3-key.html"),
      why=("This is the real-world entry point: someone hands you a key from a paste site and asks \u201cis this "
           "ours, and what did it touch?\u201d. It resolves which identity the key belongs to, what it did, and "
           "crucially WHEN and BY WHOM it was created — then chains onward to the human root."),
      why_pt=("Este é o ponto de entrada do mundo real: alguém te entrega uma chave de um site de paste e pergunta "
              "\u201cisso é nosso, e o que ela tocou?\u201d. Ele resolve a qual identidade a chave pertence, o que ela "
              "fez e, o mais importante, QUANDO e POR QUEM foi criada — e segue até a raiz humana."),
      flags=[
        ("--key AKIA… / ASIA…", "<code>AKIA</code> is a long-lived IAM key; <code>ASIA</code> is a temporary STS credential. The prefix already tells you a lot about the attacker's foothold.",
                                "<code>AKIA</code> é chave IAM de longa duração; <code>ASIA</code> é credencial temporária do STS. O prefixo já diz muito sobre o apoio do atacante."),
      ],
      expect="principal · created on … by … · used in N events (first → last) · 🔺 RAIZ",
      expect_pt="principal · criada em … por … · usada em N eventos (primeiro → último) · 🔺 RAIZ"),
  ],
  read=("The trace prints the chain to your terminal and writes it as HTML. Read it bottom-up: the root acted, "
        "assumed something, and that session created the identity you started from. Pay attention to the two "
        "timestamps the key pivot gives you — when it was created and when it was first used. The distance "
        "between them is dwell time, and the fact that nothing in the logs explains that gap is itself the "
        "finding: the handoff happened outside AWS."),
  read_pt=("O trace imprime a cadeia no terminal e escreve em HTML. Leia de baixo para cima: a raiz agiu, assumiu "
           "algo, e essa sessão criou a identidade de onde você partiu. Preste atenção nos dois timestamps que o "
           "pivô por chave te dá — quando foi criada e quando foi usada pela primeira vez. A distância entre eles "
           "é dwell time, e o fato de nada nos logs explicar esse intervalo já é o achado: o repasse aconteceu "
           "fora da AWS."),
  questions=[23,24,25,26,27,28,29]),
]
