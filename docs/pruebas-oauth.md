# Probar IAM desde la terminal

Ejecutá desde la raíz del repositorio. El usuario de una base nunca se busca en otra.

| Comando | Google | Datos y correo |
| --- | --- | --- |
| `make local` | Simulado, una identidad fija. Abrí [127.0.0.1:8082](http://127.0.0.1:8082/v1/iam/google/start) | `auth-mock.db` y `.mship/secrets/outbox/` |
| `make stage-local` | Cliente real de stage. Abrí [127.0.0.1:8080](http://127.0.0.1:8080/v1/iam/google/start) | `auth-stage.db` con TXT por defecto o Cloudflare tras `make setup-stage-mail` |
| `make stage-cloudflare` | Real de stage, mismo callback local | Prueba aislada con Cloudflare y `auth-stage-mail.db` |
| `make stage-outbox` | Real de stage, mismo callback local | Siempre usa `auth-stage.db` y `.mship/secrets/stage-outbox/` |
| `make stage` | Mismo proyecto de stage con callback HTTPS | Base de stage y SMTP |
| `make prod` | Proyecto de producción independiente, HTTPS | `auth-prod.db` y SMTP |

Cada perfil tiene su proyección SQLite, su audiencia y su clave de firma. Las bases anteriores `auth.db` y `auth-profiles.db` quedan intactas. El primer acceso en una base vacía crea otro ID. Al repetir Google con la misma cuenta dentro de ese ambiente, el ID se conserva.

## 1. Probar sin GCP

```sh
make check-local
make local
```

En otra terminal se puede completar el login simulado con curl. El simulador redirige directamente al callback y no sale de la máquina. Conservá el token en tu sesión.

```sh
BASE=http://127.0.0.1:8082
TOKEN=$(curl -fsSL --cookie '' "$BASE/v1/iam/google/start" | jq -er .access_token)
```

## 2. Usar el cliente real de stage en tu Mac

Registrá un cliente web de pruebas en [Google Auth Platform](https://console.cloud.google.com/auth/clients) con el callback exacto `http://127.0.0.1:8080/v1/iam/google/callback`. El flujo pide `openid email`. Solo se guarda la asociación de Google con el usuario interno. El correo local se agrega aparte.

En una instalación nueva, ejecutá `make init-stage` y luego `python3 io/google-client.py --env stage "$HOME/Downloads/client_secret_TU_ARCHIVO.json"`. Omití la importación si ya tenés el cliente en `.mship/secrets/stage.env`.

Detené con Ctrl+C cualquier instancia antigua que esté ocupando 8080. El siguiente comando valida el perfil y arranca la instancia de stage en loopback.

```sh
make check-stage-local && make stage-local
```

En otra terminal, abrí el inicio en el navegador para que conserve la cookie del callback. Pegá únicamente el valor del access_token en la lectura oculta de zsh.

```sh
BASE=http://127.0.0.1:8080
open "$BASE/v1/iam/google/start"
read -rs 'TOKEN?JWT: '
```

## 3. Agregar acceso local a la misma cuenta

Usá un token emitido hace menos de cinco minutos. El username es opcional, único y se puede agregar también después de activar el acceso local. Elegirlo no habilita el login. Repetir el mismo nombre devuelve 204. Intentar reemplazarlo o tomar el de otra cuenta devuelve 409.

```sh
iam_local_post() {
  printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl -fsS -H @- --json "$2" "$BASE/v1/iam/local/$1"
}

# Paso opcional
iam_local_post username '{"username":"lucas"}'

# Solo datos ficticios para una prueba local
SETUP=$(iam_local_post password '{"password":"frase temporal de prueba","repeat_password":"frase temporal de prueba"}' | jq -er .setup_id)
iam_local_post email "$(jq -nc --arg id "$SETUP" '{setup_id:$id,email:"lucas@example.test"}')"
```

La contraseña pendiente vence a los diez minutos o al vencer el token, lo que ocurra primero. El paso de email devuelve 202 y solicita la confirmación. Si reiniciás la preparación, usá el último setup_id. Para un registro local directo, `POST /v1/iam/local/register` acepta email, password y repeat_password, con username opcional.

Probá el siguiente comando antes de confirmar (401) y después (200). Abrí el último enlace del buzón de tu ambiente y pulsá Confirmar correo. Podés reemplazar el email por el username si lo elegiste.

```sh
curl -sS --json '{"userfield":"lucas@example.test","password":"frase temporal de prueba"}' \
  "$BASE/v1/iam/local/authenticate" | jq '{user_id,error}'
unset TOKEN SETUP
```

## Probar el correo real de Cloudflare en tu Mac

`make stage-local` conserva las cuentas y perfiles de stage cuando cambiás de TXT a Cloudflare. Si querés hacer un registro desde cero con un correo que ya confirmaste en stage, `make stage-cloudflare` levanta otra instancia local en el mismo puerto con `auth-stage-mail.db`, `auth-profiles-stage-mail.db` y audiencia `mship-auth-stage-mail`. Ambos comandos usan la clave de firma de stage y escuchan solo en tu Mac.

1. En [Cloudflare](https://dash.cloudflare.com/) elegí la cuenta del dominio. Si ya tiene Email Routing activo, podés hacer la prueba con un [destino verificado](https://developers.cloudflare.com/email-service/configuration/destination-addresses/) sin cambiar el DNS. En **Compute → Email Service → Email Routing → Destination Addresses** verificá la casilla donde querés recibir el mensaje.
2. Copiá el **Account ID** de la cuenta. Creá un [token de API](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) para esa cuenta con el permiso **Email Sending Write**. El token permite enviar desde la cuenta. Usá uno de prueba de corta duración y guardalo en privado.
3. Ejecutá `make setup-stage-mail` en una terminal interactiva. Ingresá el Account ID, el remitente autorizado si todavía no está configurado y el token oculto. El comando guarda el remitente junto con las credenciales en `.mship/secrets/stage.env`. El archivo privado queda fuera de Git con permisos 600. Conserva la configuración de Google. Para renovar el token, repetí este paso y presioná Enter para mantener el Account ID.
4. Detené la instancia anterior con Ctrl+C. En cada inicio usá `make stage-local`. El chequeo opcional muestra el adaptador seleccionado sin enviar correo.

```sh
make check-stage-local  # Esperá ver *mail.Cloudflare
make stage-local
```

El servicio lee la configuración de Cloudflare del archivo privado o del entorno del proceso. Sin configuración de Cloudflare, `make stage-local` usa el buzón de archivos. Si configuraste solo parte de los datos, el inicio falla. Para volver al buzón original sin borrar credenciales, ejecutá `make stage-outbox`.

En otra terminal, desde la misma carpeta, registrá una cuenta local de prueba con tu dirección verificada en Cloudflare y una contraseña nueva de 15 caracteres como mínimo. Esto solicita el envío real. Si preferís empezar desde Google, seguí los pasos 2 y 3 con el servidor ya iniciado y tu dirección real, sin ejecutar `register`.

```sh
bash io/stage-mail.sh register
```

Abrí el enlace en la misma Mac con el servidor activo y pulsá **Confirmar correo**. El enlace apunta a `127.0.0.1:8080`, vence en 30 minutos y funciona una vez. El HTTP 202 confirma la solicitud. La entrega se comprueba en tu casilla. Con solo Email Routing, consultá sus analíticas. Con un dominio dado de alta en Email Sending, consultá **Activity log**. [Límites y seguimiento](https://developers.cloudflare.com/email-service/platform/limits/).

Si recibís HTTP 504 con `email_delivery_timeout`, IAM agotó la espera y el correo puede haber llegado. Revisá tu casilla antes de reintentar. El enlace sigue siendo válido hasta que lo uses, venza o generes uno nuevo.

Para una cuenta pendiente ejecutá `bash io/stage-mail.sh resend` o enviá esta solicitud con tu correo. Esperá un minuto entre reenvíos. Un registro duplicado o una cuenta ya confirmada no generan un correo nuevo.

```sh
curl -i --json '{"email":"tu-correo@example.test"}' \
  http://127.0.0.1:8080/v1/iam/email/confirmation
```

Para una prueba temporal, `bash io/stage-mail.sh start` inicia `make stage-cloudflare` con `AUTH_CF_ACCOUNT_ID`, `AUTH_CF_EMAIL_TOKEN` y `AUTH_CF_FROM` solo en el proceso. También existe `make stage-smtp` para proveedores SMTP. Comparte la base de pruebas de correo. [Cloudflare por SMTP](https://developers.cloudflare.com/email-service/api/send-emails/smtp/) requiere activar Email Sending en el dominio. Antes de activar un dominio existente, revisá los [registros DNS propuestos](https://developers.cloudflare.com/email-service/configuration/domains/), especialmente la política DMARC de rechazo si usás otros emisores.

## 4. Despliegues HTTPS

Usá [proyectos separados de Google Cloud](https://developers.google.com/identity/protocols/oauth2/policies) para pruebas y producción. Para cada origen público registrá en el cliente web la URI exacta `https://TU-HOST/v1/iam/google/callback`. Google permite [HTTP en loopback](https://developers.google.com/identity/protocols/oauth2/web-server). Para un servidor público usá HTTPS con un nombre de host válido.

Exportá `AUTH_PUBLIC_URL` en el proceso. Configurá `AUTH_TOKEN_AUDIENCE`, `AUTH_SIGNING_KEY_FILE` y SMTP con TLS implícito en 465 o STARTTLS en otros puertos por ambiente. Sin SMTP, en HTTPS el acceso local queda desactivado. Usá una clave RSA exclusiva por ambiente. Los secretos se inyectan desde el entorno o desde el archivo privado del perfil, con permisos 600 y fuera de Git. Las variables del proceso tienen prioridad.

Para producción, partí de [la plantilla](../io/prod.env.example). Exportá el origen público en el proceso, completá el perfil e importá el JSON del proyecto nuevo.

```sh
# Solo la primera vez
(umask 077; cp -n io/prod.env.example .mship/secrets/prod.env)
python3 io/google-client.py --env prod --origin https://auth.example.com "$HOME/Downloads/client_secret_PROD.json"
AUTH_PUBLIC_URL=https://auth.example.com make check-prod
```

El importador verifica que el JSON incluya el callback y rechaza la reutilización del mismo cliente en archivos de stage y prod. Para stage HTTPS validá con `make check-stage`. Los chequeos de configuración no prueban el consentimiento ni el envío de correo.

## 5. Cobertura automática

`make story` recorre Google, username, contraseña, email y confirmación. También verifica la vinculación de Apple y el conflicto de Facebook usando adaptadores de prueba aislados. `make smoke` verifica los endpoints reales en procesos temporales y comprueba que Apple y Facebook estén ocultos. En despliegues normales ambos están desactivados mediante `AUTH_APPLE_ENABLED=false` y `AUTH_FACEBOOK_ENABLED=false` incluso si hay credenciales.
