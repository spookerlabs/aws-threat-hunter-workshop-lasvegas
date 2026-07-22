"""JS do Sankey interativo da aba 'Fluxo do ataque'.

Isolado num módulo só p/ não inflar verdict.py. É um SVG desenhado em JS a
partir do JSON embutido (#flowdata): três colunas (principal/tática/ação),
arestas com espessura ~ volume, e interação — clicar isola o caminho, × remove,
arrastar reposiciona. Roda no HTML estático, sem dependências externas.
"""

FLOW_JS = r"""
(function(){
  const host = document.getElementById('flowhost');
  const raw  = document.getElementById('flowdata');
  if(!host || !raw) return;
  const DATA = JSON.parse(raw.textContent);
  const SVGNS = 'http://www.w3.org/2000/svg';

  // estado mutável: nós removidos, nó em foco (isolar caminho), posições
  const removed = new Set();
  let focus = null;              // id do nó em foco, ou null
  const dragPos = {};            // id -> {dx,dy} deslocamento manual

  const lang = () => document.body.classList.contains('lang-pt') ? 'pt' : 'en';
  const L = o => (o && typeof o === 'object') ? (o[lang()] || o.en || o.pt || '') : o;

  // ---- layout: 3 colunas, y por ordem dentro da coluna -------------
  const COLS = ['principal','tactic','action'];
  const colX = {principal:0.12, tactic:0.42, action:0.72};

  function activeNodes(){ return DATA.nodes.filter(n=>!removed.has(n.id)); }
  function activeLinks(){
    return DATA.links.filter(l=>!removed.has(l.source)&&!removed.has(l.target));
  }

  // caminho a destacar ao focar um nó. NÃO é o componente conectado (as
  // táticas são compartilhadas entre principals, então tudo conecta com tudo).
  // É o caminho DIRETO: para um principal, suas táticas e as ações dessas
  // táticas que ele alcança; para uma tática/ação, os vizinhos imediatos nos
  // dois lados. Assim clicar em frank isola só o que frank tocou.
  function highlight(id){
    const node = DATA.nodes.find(n=>n.id===id);
    if(!node) return null;
    const keep = new Set([id]);
    const ln = activeLinks();
    if(node.kind==='principal'){
      // principal -> suas táticas
      const myTac = new Set();
      for(const l of ln) if(l.source===id){keep.add(l.target);myTac.add(l.target);}
      // essas táticas -> ações (só as ligadas às MINHAS táticas)
      for(const l of ln) if(myTac.has(l.source)){keep.add(l.target);}
    } else if(node.kind==='tactic'){
      for(const l of ln){ if(l.source===id){keep.add(l.target);}
                          if(l.target===id){keep.add(l.source);} }
    } else { // action
      for(const l of ln) if(l.target===id){
        keep.add(l.source);
        // sobe mais um: quem alcança essa tática
        for(const l2 of ln) if(l2.target===l.source) keep.add(l2.source);
      }
    }
    // inclui o elo assumes se toca o nó
    for(const as of (DATA.assumes||[])){
      if(as.source===id) keep.add(as.target);
      if(as.target===id) keep.add(as.source);
    }
    return keep;
  }

  // uma aresta está no destaque se AMBAS as pontas estão, E (p/ principal)
  // a aresta parte do próprio foco ou de uma tática que ele alimenta
  function linkLit(l, foc, focId){
    if(!foc) return true;
    if(!(foc.has(l.source)&&foc.has(l.target))) return false;
    const fn = DATA.nodes.find(n=>n.id===focId);
    if(fn && fn.kind==='principal'){
      // só arestas que saem do principal, ou de táticas que ele alimenta
      if(l.source===focId) return true;
      // a tática de origem tem que ser alimentada PELO foco
      return activeLinks().some(x=>x.source===focId && x.target===l.source);
    }
    return true;
  }

  function layout(W,H){
    const pad = 54, top = 44, MIN_GAP = 40;   // gap mínimo p/ não sobrepor
    const byCol = {principal:[],tactic:[],action:[]};
    for(const n of activeNodes()) if(byCol[n.kind]) byCol[n.kind].push(n);
    const pos = {};
    for(const c of COLS){
      const list = byCol[c];
      const n = list.length || 1;
      // usa o gap natural, mas nunca menor que MIN_GAP (senão os chips colam)
      const usable = H - top - pad;
      const gap = Math.max(MIN_GAP, usable / n);
      const span = gap * n;
      // centraliza verticalmente o bloco de nós dessa coluna
      const y0 = top + Math.max(0, (usable - span) / 2);
      list.forEach((node,i)=>{
        const base = {x: colX[c]*W, y: y0 + gap*(i+0.5)};
        const d = dragPos[node.id];
        pos[node.id] = {x: base.x + (d?d.dx:0), y: base.y + (d?d.dy:0), node};
      });
    }
    return pos;
  }

  function el(tag,attrs,parent){
    const e = document.createElementNS(SVGNS,tag);
    for(const k in attrs) e.setAttribute(k,attrs[k]);
    if(parent) parent.appendChild(e);
    return e;
  }

  function render(){
    host.innerHTML='';
    const W = host.clientWidth || 900;
    // altura pela coluna mais cheia (não só ações) com gap mínimo garantido
    const counts = {principal:0,tactic:0,action:0};
    for(const n of activeNodes()) if(counts[n.kind]!=null) counts[n.kind]++;
    const maxCol = Math.max(counts.principal,counts.tactic,counts.action,1);
    const H = Math.max(360, maxCol*44 + 120);
    const svg = el('svg',{viewBox:`0 0 ${W} ${H}`,class:'flowsvg2',
                          preserveAspectRatio:'xMidYMid meet'},host);
    const pos = layout(W,H);
    const foc = focus ? highlight(focus) : null;

    // escala de espessura
    const vals = activeLinks().map(l=>l.value);
    const vmax = Math.max(1,...vals);
    const wOf = v => 1.5 + 7*(v/vmax);

    // Meia-largura REAL de cada nó, p/ a aresta parar na BORDA e não atravessar
    // o chip. Antes era um offset fixo de 8px do centro: num chip largo como
    // 'PrivilegeEscalation' (~145px) a aresta entrava 64px dentro e borrava o texto.
    function halfW(node){
      if(!node) return 8;
      if(node.kind==='principal') return 15 + 15*(node.score||0.3);
      if(node.kind==='tactic')    return (12 + node.label.length*7)/2;
      return 2;                       // ação: o texto começa em x+8
    }
    const GAP = 4;                    // respiro entre a borda do nó e a aresta

    // ---- arestas (curvas horizontais) ------------------------------
    const gLinks = el('g',{},svg);
    for(const l of activeLinks()){
      const a = pos[l.source], b = pos[l.target];
      if(!a||!b) continue;
      const lit = linkLit(l, foc, focus);
      const x1 = a.x + halfW(a.node) + GAP;   // sai da borda direita da origem
      const x2 = b.x - halfW(b.node) - GAP;   // chega na borda esquerda do destino
      const mx = (x1+x2)/2;
      const p = el('path',{
        d:`M${x1},${a.y} C${mx},${a.y} ${mx},${b.y} ${x2},${b.y}`,
        fill:'none', stroke:l.color, 'stroke-width':wOf(l.value),
        'stroke-linecap':'round',
        opacity: (foc&&!lit)?0.05:0.42, class:'flink'
      },gLinks);
      p.style.transition='opacity .18s';
    }

    // ---- elo assumes (tracejado) -----------------------------------
    for(const as of (DATA.assumes||[])){
      const a = pos[as.source], b = pos[as.target];
      if(!a||!b) continue;
      const dim = foc && !(foc.has(as.source)&&foc.has(as.target));
      const ha = halfW(a.node), hb = halfW(b.node);
      const midx = Math.min(a.x-ha,b.x-hb)-46;
      el('path',{
        d:`M${a.x-ha-GAP},${a.y} C${midx},${a.y} ${midx},${b.y} ${b.x-hb-GAP},${b.y}`,
        fill:'none', stroke:'var(--coral)','stroke-width':2,
        'stroke-dasharray':'5 3', opacity: dim?0.1:0.85
      },gLinks);
      const lx=midx+10, ly=(a.y+b.y)/2-6;
      const t=el('text',{x:lx,y:ly,class:'flowedge','text-anchor':'middle',
                         opacity:dim?0.1:1},gLinks);
      t.textContent='assumes';
    }

    // ---- cabeçalhos de coluna --------------------------------------
    for(const c of COLS){
      const t = el('text',{x:colX[c]*W,y:22,class:'flowcol',
                           'text-anchor': c==='action'?'start':'middle'},svg);
      t.textContent = L(DATA.cols[c]);
    }

    // ---- nós --------------------------------------------------------
    const gNodes = el('g',{},svg);
    for(const n of activeNodes()){
      const pt = pos[n.id]; if(!pt) continue;
      const dim = foc && !foc.has(n.id);
      const g = el('g',{class:'fnode',transform:`translate(${pt.x},${pt.y})`,
                        opacity:dim?0.2:1,'data-id':n.id},gNodes);
      g.style.cursor='pointer';

      if(n.kind==='principal'){
        const r = 15 + 15*(n.score||0.3);
        el('circle',{r:r,fill:n.color,'fill-opacity':0.16,stroke:n.color,
                     'stroke-width':2},g);
        const nm=el('text',{y:-r-6,class:'flownode','text-anchor':'middle'},g);
        nm.textContent = n.label.length>22?n.label.slice(0,21)+'…':n.label;
        const sc=el('text',{y:4,class:'flowscore','text-anchor':'middle',
                            fill:n.color},g);
        sc.textContent = (n.score!=null)?n.score.toFixed(2):'';
        if(n.via){
          const vr=el('text',{y:r+16,class:'flowvia','text-anchor':'middle'},g);
          const rl = n.via.length>22?n.via.slice(0,20)+'…':n.via;
          vr.textContent = 'via '+rl;
        }
      } else if(n.kind==='tactic'){
        const w = 12 + n.label.length*7;
        el('rect',{x:-w/2,y:-12,width:w,height:24,rx:12,fill:n.color,
                   'fill-opacity':0.16,stroke:n.color,'stroke-width':1.2},g);
        const t=el('text',{y:4,class:'flowtac','text-anchor':'middle',
                          fill:n.color},g);
        t.textContent=n.label;
      } else {
        const lab = n.label.length>26?n.label.slice(0,24)+'…':n.label;
        const t=el('text',{x:8,y:4,class:'flowact','text-anchor':'start'},g);
        t.textContent=lab;
        // hitbox invisível p/ clicar/arrastar no texto todo
        el('rect',{x:0,y:-11,width:Math.max(80,lab.length*7.2),height:22,
                   fill:'transparent'},g);
      }

      // botão × de remover (aparece no hover via CSS)
      const bx = n.kind==='action' ? Math.max(80,(n.label.length)*7.0)+14 : 0;
      const by = n.kind==='principal' ? -(15+15*(n.score||0.3))-6 : -20;
      const rm = el('g',{class:'fx','transform':`translate(${bx},${by})`},g);
      el('circle',{r:8,fill:'var(--panel)',stroke:'var(--mut)','stroke-width':1},rm);
      const x=el('text',{y:3.5,'text-anchor':'middle',class:'fxt'},rm);
      x.textContent='×';
      rm.style.cursor='pointer';
      rm.addEventListener('click',ev=>{ev.stopPropagation();
        removed.add(n.id); if(focus===n.id) focus=null; render();});

      // clique isola o caminho; clicar de novo no mesmo solta
      g.addEventListener('click',ev=>{
        if(g.__dragged){g.__dragged=false;return;}
        focus = (focus===n.id)?null:n.id; render();
      });

      // drag
      let sx,sy,ox,oy,moving=false;
      g.addEventListener('pointerdown',ev=>{
        if(ev.target.closest('.fx')) return;
        moving=true; g.__dragged=false;
        sx=ev.clientX; sy=ev.clientY;
        const d=dragPos[n.id]||{dx:0,dy:0}; ox=d.dx; oy=d.dy;
        g.setPointerCapture(ev.pointerId);
      });
      g.addEventListener('pointermove',ev=>{
        if(!moving) return;
        const scale = (host.clientWidth||W)/W;
        const dx = ox+(ev.clientX-sx)/scale, dy = oy+(ev.clientY-sy)/scale;
        if(Math.abs(ev.clientX-sx)+Math.abs(ev.clientY-sy)>3) g.__dragged=true;
        dragPos[n.id]={dx,dy};
        g.setAttribute('transform',`translate(${pos[n.id].x+ (dx-ox)},${pos[n.id].y+(dy-oy)})`);
      });
      g.addEventListener('pointerup',ev=>{
        if(!moving) return;
        moving=false;
        // Só re-renderiza se REALMENTE arrastou. Um clique simples e' a sequencia
        // pointerdown->pointerup->click: se render() rodasse aqui, o SVG seria
        // recriado e o evento 'click' morreria com o elemento antigo — era por
        // isso que clicar pra isolar nao funcionava com mouse de verdade (so com
        // clique sintetico, que pula os pointer events).
        if(g.__dragged) render();
      });
    }
  }

  // controles
  const wrap = document.getElementById('flowwrap');
  if(wrap){
    wrap.querySelectorAll('[data-flow]').forEach(btn=>{
      btn.addEventListener('click',()=>{
        const act = btn.getAttribute('data-flow');
        if(act==='reset'){ removed.clear(); focus=null;
          for(const k in dragPos) delete dragPos[k]; render(); }
        if(act==='fit'){ focus=null; for(const k in dragPos) delete dragPos[k]; render(); }
      });
    });
  }
  // re-render ao trocar idioma (rótulos de coluna) e ao redimensionar
  const mo = new MutationObserver(()=>render());
  mo.observe(document.body,{attributes:true,attributeFilter:['class']});
  let rt; window.addEventListener('resize',()=>{clearTimeout(rt);rt=setTimeout(render,150);});

  render();
})();
"""
