<header class="mast"><b>mship-auth</b><span>IAM &nbsp; / &nbsp; DATA LAYER</span>02 / 09</header>

# Identity relationships

![Crow’s foot ERD with primary and unique keys](assets/data.svg)

$$
 f=\mathrm{provider} \qquad (f,p)\to u \qquad (u,f)\to p \qquad \tau.u=\begin{cases}\varnothing & \mathrm{Continue} \\ \mathrm{JWT.sub} & \mathrm{Link}\end{cases}
$$

<footer class="folio"><span>internal/out/sqlite · schema v5</span><a href="#msd-3">Local →</a></footer>
