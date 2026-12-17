<header class="mast"><b>mship-auth</b><span>IAM &nbsp; / &nbsp; FEDERATED   /   OAUTH   /   EXCHANGE</span>06 / 09</header>

# From code to identity

![Consume the intent, exchange the code and verify the Google ID token](assets/exchange.svg)

$$
\mathrm{PKCE}\colon\ \mathrm{S256}(V)\stackrel{?}{=}K\qquad \mathrm{OIDC}\colon\ D.\mathrm{nonce}\stackrel{?}{=}N\qquad p=D.\mathrm{sub}
$$

<footer class="folio"><span>oauth/google/exchanger.go · out/oauth/oidc.go</span><a href="#msd-7">Find or create →</a></footer>
