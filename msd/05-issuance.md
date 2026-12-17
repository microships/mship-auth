<header class="mast"><b>mship-auth</b><span>IAM &nbsp; / &nbsp; FEDERATED   /   OAUTH   /   ISSUANCE</span>05 / 09</header>

# From state to challenge

![Inside the Google issuer. The public URL carries K and the stored proof holds V.](assets/issuance.svg)

$$
 H=\mathrm{SHA256}\qquad K^{\ast}=\mathrm{Base64URL}_{\text{no padding}}\!\left(H(\mathrm{ASCII}(V))\right)\qquad P=(V,N)
$$

<footer class="folio"><span>iam/federated/initiator.go · oauth/google/issuer.go</span><a href="#msd-6">Exchange →</a></footer>
