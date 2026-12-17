<header class="mast"><b>mship-auth</b><span>IAM &nbsp; / &nbsp; FEDERATED   /   LINK</span>08 / 09</header>

# Link a provider

![FindOrLink decisions and ownership conflicts](assets/link.svg)

$$
 u=J.\mathrm{sub}\quad \mathrm{age}(J)\leq 5\,\mathrm{min}\qquad \mathrm{expires}(\tau)=\min(\mathrm{now}+10\,\mathrm{min},J.\mathrm{exp})
$$

<footer class="folio"><span>httpapi/oauth.go · sqlite/provider.go</span><a href="#msd-9">Google flow →</a></footer>

<script>
(() => {
  const main = document.querySelector('main');
  const packets = [...main.querySelectorAll('.packet')];
  let current = '';
  function trace(key) {
    current = current === key ? '' : key;
    for (const el of packets) {
      const active = current === el.dataset.symbol;
      el.classList.toggle('lit', active);
      if (el.hasAttribute('tabindex')) el.setAttribute('aria-pressed', String(active));
    }
    for (const svg of main.querySelectorAll('.msd-svg > svg')) {
      svg.classList.toggle('tracking', !!svg.querySelector('.lit'));
    }
  }
  for (const el of packets) {
    el.addEventListener('click', () => trace(el.dataset.symbol));
    if (!el.closest('.gloss')) continue;
    el.setAttribute('role','button');
    el.setAttribute('tabindex','0');
    el.setAttribute('aria-label','Trace ' + el.querySelector('title').textContent);
    el.setAttribute('aria-pressed','false');
    el.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        trace(el.dataset.symbol);
      }
    });
  }
  document.addEventListener('keydown', e => {if (e.key === 'Escape') trace('')});
})();
</script>
