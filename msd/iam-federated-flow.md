<header class="iflow-head"><strong>mship-auth</strong><span>Continue with Google</span><small>OAuth 2.0 &nbsp; / &nbsp; OIDC &nbsp; / &nbsp; PKCE</small></header>

# IAM Federated *Flow*

<div class="iflow-key" role="group" aria-label="Trace a symbol">
<button value="S">State</button>
<button value="B">Cookie value</button>
<button value="V">Verifier</button>
<button value="K">Challenge</button>
<button value="N">Nonce</button>
<button value="P">Proof</button>
<button value="U">Login URL</button>
<button value="κ">Intent key</button>
<button value="τ">Intent</button>
<button value="C">Auth code</button>
<button value="D">ID token</button>
<button value="J">App JWT</button>
</div>

<div class="iflow-scroll" role="region" tabindex="0" aria-label="Continue with Google sequence">

| Browser | IAM | SQLite | Google |
|:---:|:---:|:---:|:---:|
| **GET** /start → | $\sigma=(\mathrm{Continue},F)$ | | |
| | $\boxed{S^+}\quad\boxed{B^+}$ | | |
| | $S^*=H(S)\quad B^*=H(B)$ | | |
| | $\kappa^+=(S^*,B^*)$ | | |
| | $P^+=(V^+,N^+)$ | | |
| | $V\xrightarrow{\mathrm{S256}}\boxed{K^*}$ | | |
| | $U^+=\mathrm{URL}(S,K,N,\Gamma)$ | | |
| | $t_\tau=t_0+10\,\mathrm{min}$ | | |
| | $\tau^+=(\kappa,P,\sigma,t_\tau)$ → | **Save** $\tau$ | |
| | $B\xrightarrow{W}B^w$ | | |
| $\boxed{U,B^w}$ | ← **303** $U$ + **Set-Cookie** $B^w$ | | |
| **GET** $U$ → | | | $(S,K,N,\Gamma)$ |
| | | | $\mathrm{SignIn}^{\checkmark}$ |
| | | | $\boxed{C^+}\leftrightarrow K$ |
| $(S,C)$ | | | ← **Redirect** $S,C$ |
| $(S,C,B^w)$ → | **Callback** $W^{-1}(B^w)=B$ | | |
| | $\kappa'=(H(S),H(B))$ | | |
| | $(\kappa',F)$ → | $\kappa'\stackrel{?}{=}\tau_\kappa$ | |
| | | $F\stackrel{?}{=}\tau_F$ | |
| | | $t\stackrel{?}{<}t_\tau$ | |
| | $\boxed{\tau^-}$ | ← **Consume** $\tau$ | |
| | $P_\tau=(V,N)$ | | |
| | **POST** $(C,V,\Delta)$ → | | /token |
| | | | $\mathrm{S256}(V)\stackrel{?}{=}K_C$ |
| | $\boxed{D}$ | | ← **ID token** $D^+$ |
| | $\mathrm{Verify}_{F}(D)$ | | |
| | $D_{\mathrm{nonce}}\stackrel{?}{=}N$ | | |
| | $D^{\checkmark}\Rightarrow p=D_{\mathrm{sub}}$ | | |
| | $(F,p)$ → | **FindOrCreate** | |
| | $\boxed{u}$ | ← $u\;\mathrm{or}\;u^+$ | |
| | $J^+=\mathrm{Sign}_{\mathrm{IAM}}(\mathrm{sub}=u,\ldots)$ | | |
| $\boxed{J,u}$ | ← **200** $J_{\mathrm{sub}}=u$ | | |

</div>

<footer class="iflow-notes">

$X^+$ created &emsp; $X^*$ derived &emsp; $X^w$ wrapped &emsp; $X^-$ consumed &emsp; $X^\checkmark$ verified

$W$ cookie &emsp; $F$ Google &emsp; $H$ SHA-256 &emsp; $p$ Google subject &emsp; $u$ user ID &emsp; $\sigma$ strategy

$\Gamma$ authorization parameters &emsp; $\Delta$ token request parameters

</footer>

<style>
.msd-chapter:has(.iflow-head) {
  --c:var(--accent); --t:var(--text); --s:var(--surface); --r:var(--border);
  --pale:color-mix(in srgb,var(--c) 6%,var(--s));
  --faint:color-mix(in srgb,var(--s) 47%,var(--r));
  --mono:ui-monospace,Menlo,monospace;
  font-family:"Helvetica Neue",Arial,sans-serif;
  background:var(--s); color:var(--t); padding:2em 2.1em 1.4em; margin:1.4em auto;
  border:1px solid var(--r); box-shadow:0 6px 28px #41251008;
}
.iflow-head {display:flex; align-items:center; gap:1em; color:var(--c);
  border-bottom:1px solid var(--r); padding-bottom:1em}
.iflow-head strong {display:flex; align-items:center; gap:.45em; font-size:1.1em; letter-spacing:-.05em}
.iflow-head strong:before {content:""; width:1em; height:1em;
  background:repeating-linear-gradient(120deg,var(--c) 0 3px,transparent 3px 5px); border-radius:50%}
.iflow-head span,.iflow-head small {font:600 .63em var(--mono); letter-spacing:.08em; text-transform:uppercase}
.iflow-head span {padding-left:1.55em; border-left:1px solid var(--r)}
.iflow-head small {margin-left:auto; color:var(--muted)}
.iflow-head + h1 {font:normal 3.2em/1.04 Georgia,serif; letter-spacing:-.055em; margin:.42em 0 .52em}
.iflow-head + h1 em {color:var(--c)}
.iflow-key {display:grid; grid-template-columns:repeat(6,1fr); gap:.55em .15em; margin-bottom:1.25em}
.iflow-key button {font:inherit; font-size:.74em; font-weight:500;
  color:var(--muted); background:none; padding:0; display:flex; align-items:center; gap:.6em; border:none; cursor:pointer}
.iflow-key button:before {content:attr(value); color:var(--c); background:var(--pale);
  font:italic bold 1.25em/1.7 Georgia,serif; width:1.7em; border-radius:4px}
.iflow-key button:is(:hover,[aria-pressed=true]):before {color:var(--s); background:var(--c)}
.iflow-scroll {overflow:auto; border:1px solid var(--r); border-radius:5px}
.iflow-scroll table {table-layout:fixed; min-width:48em; font-size:.91em; margin:0; border-collapse:separate; border-spacing:0}
.iflow-scroll th {color:var(--s); background:var(--c); font-size:.93em; letter-spacing:.015em;
  padding:.85em 0; border:0}
.iflow-scroll th:nth-child(1) {width:20%}
.iflow-scroll th:nth-child(2) {width:34%}
.iflow-scroll th:nth-child(3) {width:22%}
.iflow-scroll th + th {border-left:1px solid #ffffff40}
.iflow-scroll td {--cell:var(--s); padding:.39em 0; white-space:nowrap; border:0; position:relative;
  background:var(--cell); font: .86em/1.4 var(--mono)}
.iflow-scroll td:nth-child(even) {--cell:color-mix(in srgb,var(--pale) 47%,var(--s))}
.iflow-scroll td + td {border-left:1px solid var(--faint)}
.iflow-scroll td:empty {background-image:radial-gradient(circle,var(--faint) .65px,transparent .85px);
  background-size:1em 1em; background-position:center}
.iflow-scroll tr.move td {border-block:1px solid var(--faint); padding:.63em 0; --cell:var(--pale)}
.iflow-scroll tr.move + tr.move td {border-top:0}
.iflow-scroll .katex {font-size:1.26em}
.iflow-scroll strong {color:var(--c); font-size:.88em}
.iflow-scroll .fbox {border-color:var(--c); border-radius:3px; color:var(--c)}
.iflow-scroll .wire:before {content:"";position:absolute;left:-1px;right:0;top:50%;border-top:1.3px solid var(--c)}
.iflow-scroll .wire.start:before {left:50%}
.iflow-scroll .wire.end:before {right:50%}
.iflow-scroll .packet {position:relative;display:inline-block;padding:0 .57em;background:var(--cell)}
.iflow-scroll .target .packet:before {content:"";position:absolute;top:50%;transform:translateY(-50%);
  border-block:4px solid transparent}
.iflow-scroll .target.end .packet:before {right:100%;border-left:7px solid var(--c)}
.iflow-scroll .target.start .packet:before {left:100%;border-right:7px solid var(--c)}
.iflow-scroll .hit {background:#ffd49a;color:#572f16;border-radius:2px;box-shadow:0 0 0 2px #ffd49a}
.iflow-notes {font-size:.73em;color:var(--muted);margin:1.5em 0 0}
.iflow-notes p {margin:.45em 0}
.iflow-notes .katex {color:var(--c)}
@media(max-width:760px){
  .msd-chapter:has(.iflow-head){margin:0;padding:1em;font-size:16px}
  .iflow-head small{display:none}
  .iflow-head + h1{font-size:2.15em}
  .iflow-key {grid-template-columns:repeat(3,1fr)}
}
@media print{
  .msd-chapter:has(.iflow-head){margin:0; padding:7mm; border:0; box-shadow:none; font-size:12.5px}
  .iflow-scroll table {min-width:0}
  .iflow-scroll td {padding:.21em 0}
  .iflow-scroll tr.move td {padding:.38em 0}
  .iflow-scroll .hit {box-shadow:none; color:inherit; background:transparent}
}
</style>

<script>
(() => {
  const root = document.currentScript.closest('.msd-chapter');
  for (const row of root.querySelectorAll('tbody tr')) {
    const cells = Array.from(row.cells);
    const ends = cells.filter(td => td.textContent.trim());
    if (ends.length !== 2) continue;
    const [left, right] = ends;
    const forward = left.textContent.endsWith('→');
    if (!forward && !right.textContent.startsWith('←')) continue;
    const arrow = forward ? left.lastChild : right.firstChild;
    arrow.textContent = arrow.textContent.replace(/\s*→$|^←\s*/, '');
    row.className = 'move';
    for (const cell of cells.slice(left.cellIndex,right.cellIndex+1)) cell.classList.add('wire');
    left.classList.add('start');
    right.classList.add('end');
    (forward ? right : left).classList.add('target');
    for (const cell of ends) {
      const tag = document.createElement('span');
      tag.className = 'packet';
      tag.append(...cell.childNodes);
      cell.append(tag);
    }
  }
  const keys = root.querySelectorAll('.iflow-key button');
  const symbols = root.querySelectorAll('.katex-html .mathnormal');
  function trace(value) {
    for (const key of keys) key.setAttribute('aria-pressed', String(key.value === value));
    for (const el of symbols) el.classList.toggle('hit', el.textContent === value);
  }
  for (const key of keys) {
    key.setAttribute('aria-label', 'Trace ' + key.value + ' · ' + key.textContent);
    key.title = 'Trace ' + key.textContent;
    key.onclick = () => trace(key.getAttribute('aria-pressed') === 'true' ? '' : key.value);
  }
  root.addEventListener('keydown', e => { if (e.key === 'Escape') trace('') });
  trace('');
})();
</script>
