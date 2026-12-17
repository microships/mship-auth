<header class="mast google-flow"><b>mship-auth</b><span>IAM &nbsp; / &nbsp; FEDERATED</span>09 / 09</header>

# Continue with Google

<p class="hint"><b>S</b> state · <b>B</b> cookie value · <b>V</b> verifier · <b>K</b> challenge · <b>N</b> nonce · <b>C</b> code · <b>D</b> ID token · <b>J</b> app JWT</p>

$$
\begin{array}{|c|c|c|c|}
\hline
\mathbf{Browser} & \mathbf{IAM} & \mathbf{DB} & \mathbf{Google}\,(F)\\[4pt]
\hline
\xrightarrow{\mathrm{GET}\;/\mathrm{start}} & \sigma=(\mathrm{Continue},F) & & \\[4pt]
 & \boxed{S^+}\quad\boxed{B^+} & & \\
 & \downarrow H\qquad\downarrow H & & \\
 & S^*\qquad B^* & & \\
 & \kappa^+=(S^*,B^*) & & \\[6pt]
 & P^+=(V^+,N^+) & & \\
 & V\xrightarrow{\mathrm{S256}}\boxed{K^*} & & \\
 & U^+=\mathrm{URL}(S,K,N,\Gamma) & & \\[6pt]
 & \tau^+=(\kappa,P,\sigma,t_\tau) & \xrightarrow{\mathrm{Save}}\boxed{\tau} & \\
 & & t_\tau=t_0+10\,\mathrm{min} & \\[4pt]
 & B\xrightarrow{W}B^w & & \\
 \boxed{U,B^w}\xleftarrow{303} & \mathrm{Location}=U & & \\
 & \mathrm{Set\text{-}Cookie}=B^w & & \\[4pt]
 \mathrm{GET}\ U\; & \cdots\cdots\cdots\cdots\cdots\cdots & \cdots\cdots\cdots\cdots & \longrightarrow(S,K,N,\Gamma) \\
 & & & \mathrm{SignIn}^{\checkmark} \\
 & & & \boxed{C^+}\leftrightarrow K \\[4pt]
 (S,C)\longleftarrow & \cdots\cdots\cdots\cdots\cdots\cdots & \cdots\cdots\cdots\cdots & \mathrm{Redirect} \\[5pt]
 (S,C,B^w)\xrightarrow{\mathrm{callback}} & B^w\xrightarrow{W^{-1}} B & & \\
 & \kappa'=(H(S),H(B)) & & \\
 & (\kappa',F)\longrightarrow & \kappa'\stackrel{?}{=}\tau_\kappa & \\
 & & F\stackrel{?}{=}\tau_F & \\
 & & t\stackrel{?}{<}t_\tau & \\
 & \boxed{\tau^-}\longleftarrow & \mathrm{Consume} & \\[4pt]
 & P_\tau=(V,N) & & \\
 & \mathrm{POST}\ (C,V,\Delta) & \cdots\cdots\cdots\cdots & \longrightarrow /\mathrm{token} \\
 & & & \mathrm{S256}(V)\stackrel{?}{=}K_C \\
 & \boxed{D}\longleftarrow & \cdots\cdots\cdots\cdots & D^+ \\[4pt]
 & \mathrm{Verify}_{F}(D) & & \\
 & D_{\mathrm{nonce}}\stackrel{?}{=}N & & \\
 & D^{\checkmark}\Rightarrow p=D_{\mathrm{sub}} & & \\
 & (F,p)\longrightarrow & \mathrm{FindOrCreate} & \\
 & \boxed{u}\longleftarrow & u\;\mathrm{or}\;u^+ & \\[5pt]
 & J^+=\mathrm{Sign}_{\mathrm{IAM}}(\mathrm{sub}=u,\ldots) & & \\
 \boxed{J,u}\xleftarrow{200} & J_{\mathrm{sub}}=u & & \\[4pt]
\hline
\end{array}
$$

<footer class="folio"><span>H = SHA-256 · Γ = authorization parameters · Δ = token request parameters</span><a href="#msd-1">Components →</a></footer>
