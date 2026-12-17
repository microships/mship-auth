# Probar IAM

Para trabajar desde la terminal, empezá por [la historia completa y los perfiles de prueba](pruebas-oauth.md).

Desde la raíz del repositorio, usá `make check-local` para validar los perfiles y generar una clave RSA local si falta. Usá `make local` para iniciar el servidor. Abrí [la pantalla de prueba](http://127.0.0.1:8082/). Solo se sirve en desarrollo y con cuentas locales habilitadas.

## Cuenta con contraseña

1. Elegí **Crear cuenta**. Ingresá un usuario opcional, email y dos veces la misma contraseña de al menos 15 caracteres.
2. En desarrollo sin SMTP, buscá el último archivo de `.mship/secrets/outbox/`. Contiene el destinatario y el enlace. Abrilo en el navegador y pulsá **Confirmar correo**. El enlace dura 30 minutos y se consume una vez. El entorno local simula la entrega, así que usá cuentas de prueba.
3. Volvé a **Ingresar**. Probá el usuario y luego el email. La pantalla solicita el token y verifica el mismo identificador interno en ambos casos. El token de prueba permanece en memoria durante la verificación.
4. Para otro enlace, usá **Reenviar confirmación**. Esperá al menos un minuto desde el envío anterior. Si falló la entrega después de crear la cuenta, también podés pedir otro envío.

Los usuarios tienen de 3 a 32 caracteres ASCII. Deben empezar por una letra o un número y luego pueden incluir punto, guion y guion bajo. Usuario y email se normalizan a minúsculas. Un nombre de usuario no puede contener `@`. Las cuentas anteriores a la migración sin usuario conservan el acceso por email.

### Contrato HTTP

| Método y ruta | Cuerpo JSON | Respuesta |
| --- | --- | --- |
| POST `/v1/iam/local/register` | `username` (opcional), `email`, `password`, `repeat_password` | 202 sin token |
| POST `/v1/iam/email/confirmation` | `email` | 202 |
| GET `/v1/iam/email/confirm?user_id=…&code=…` | Enlace del correo | Formulario de confirmación |
| POST `/v1/iam/email/confirm` | `user_id`, `code` | 204 para JSON o 200 para formulario |
| POST `/v1/iam/local/authenticate` | `userfield`, `password` | 200 con `access_token`, `token_type` y `user_id` |

Enviá `Content-Type: application/json`. El registro responde 202 también para un email o usuario ocupado. En ese caso conserva la cuenta y omite el envío. La autenticación responde 401 para credenciales incorrectas, usuario desconocido o email pendiente. Al verificar un token, enviá `Authorization: Bearer <token>` en `GET /v1/token/verify`. La clave pública está en `/.well-known/jwks.json`.

## Continuar con Google

En local usá [Google simulado](http://127.0.0.1:8082/v1/iam/google/start). Para Google real usá el proyecto de stage.

1. Elegí el proyecto en [Google Cloud](https://console.cloud.google.com/). Configurá [Branding](https://console.cloud.google.com/auth/branding), el correo de soporte y [Audience](https://console.cloud.google.com/auth/audience). Para pruebas externas agregá la cuenta que vas a usar como usuario de prueba. La app pide `openid email`.
2. En [Google Auth Platform → Clients](https://console.cloud.google.com/auth/clients) elegí **Create client → Web application**.
3. En **Authorized redirect URIs** agregá exactamente `http://127.0.0.1:8080/v1/iam/google/callback`. Iniciá todo el recorrido desde ese mismo host. `localhost` y `127.0.0.1` tienen cookies diferentes.
4. Guardá el client ID y el secreto al crearlos. Seguí la [guía de Google para servidores web](https://developers.google.com/identity/protocols/oauth2/web-server). Si hace falta, copiá [la plantilla](../io/stage.env.example) a `.mship/secrets/stage.env`. Usá permisos 600. Activá las dos líneas siguientes en el archivo privado con tus valores reales.

```dotenv
GOOGLE_CLIENT_ID=tu-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=tu-secreto
```

5. Reiniciá con `make check-stage-local` y `make stage-local`. Verificá el callback que imprime el chequeo y abrí [Continuar con Google](http://127.0.0.1:8080/v1/iam/google/start). El callback devuelve el JSON del token de la app. Tratá ese token como una credencial privada.
6. Repetí con la misma cuenta. Aunque el token cambia, el usuario interno permanece. Si ya tenías un usuario con contraseña y el mismo email, se mantienen separados. El identificador federado es el par proveedor y subject verificado.

## Vincular otra cuenta

1. Para probar desde la pantalla local, habilitá un proveedor e ingresá con contraseña. Elegí **Vincular Google a mi cuenta**. Para probar desde tu cliente con una sesión iniciada por Google, usá el token de la app y elegí Apple o Facebook.
2. El cliente hace un POST sin cuerpo desde el mismo origen. El servidor toma el usuario del JWT verificado, guarda el intento de vinculación y devuelve una URL y una cookie. Abrí esa URL en el mismo navegador. El JWT queda en tu app.
3. Completá el acceso al proveedor. El callback responde `{"linked":true,"provider":"apple"}` para Apple. La próxima vez que elijas **Continuar con Apple**, el `sub` del token de la app debe ser el mismo que antes obtenías con Google.

```js
async function vincularApple(accessToken) {
  const response = await fetch("/v1/iam/apple/link", {
    method: "POST",
    headers: { Authorization: "Bearer " + accessToken },
    redirect: "error"
  })
  const result = await response.json()
  if (!response.ok) throw new Error(result.error)
  window.location.assign(result.url)
}
```

El inicio requiere un token emitido en los últimos cinco minutos. Si recibís `403 reauthentication_required`, volvé a ingresar. El intento dura hasta diez minutos o hasta que venza el token, lo que ocurra primero.

Si ya usaste **Continuar con Apple** y se creó otra cuenta, vincularla desde Google devuelve `409 identity_already_linked`. Ambas cuentas conservan sus accesos. También se rechaza reemplazar una identidad de Apple por otra. Repetir la misma vinculación con un intento nuevo da éxito. Reutilizar el mismo callback devuelve 401.

Para probar el conflicto sin credenciales externas, ejecutá `go test -v ./internal/in/httpapi -run TestLinkAppleAlreadyBelongsToAnotherUser`.

## Verificar SQLite

Desde el directorio del servicio, consultá solo las asociaciones y el estado de confirmación. Evitá imprimir los hashes de contraseñas y los intentos pendientes.

```sh
sqlite3 -readonly auth-stage.db 'SELECT u.id, n.username, p.provider,
  u.email_confirmed_at IS NOT NULL AS local_email_confirmed
  FROM users u LEFT JOIN usernames n ON n.user_id=u.id
  LEFT JOIN provider_identities p ON p.user_id=u.id;'
```

## Otros proveedores y ambientes

Apple y Facebook están desactivados por defecto. Sus rutas requieren habilitación explícita con `AUTH_APPLE_ENABLED=true` o `AUTH_FACEBOOK_ENABLED=true` y las credenciales correspondientes. Los proveedores habilitados usan la ruta `GET /v1/iam/{provider}/start`. Las [variables y callbacks por proveedor](../README.md#provider-setup) son independientes. Apple requiere dominio y HTTPS. El archivo de clave privada de Apple se referencia por ruta.

Cada perfil usa su propio archivo `.mship/secrets/<ambiente>.env` o variables del proceso. Usá proyectos o clientes OAuth, credenciales SMTP y claves de firma distintos en cada ambiente. En stage y prod configurá `AUTH_PUBLIC_URL` con HTTPS, `AUTH_TOKEN_AUDIENCE` y la ruta `AUTH_SIGNING_KEY_FILE` en el servidor principal. Para activar cuentas con contraseña, configurá `SMTP_ADDR` (TLS implícito en 465 o STARTTLS en otros puertos), `SMTP_FROM` y, si el servidor lo pide, `SMTP_USER` y `SMTP_PASSWORD`. En despliegues HTTPS sin SMTP se habilita solo el acceso federado. El modo `stage-local` usa un buzón privado hasta [configurar Cloudflare](pruebas-oauth.md#probar-el-correo-real-de-cloudflare-en-tu-mac) con `make setup-stage-mail`. Para forzar el buzón usá `make stage-outbox`.

```sh
MSA_ROOT=. MSA_ENV=stage AUTH_MODE=primary go run ./cmd/mship-auth -check
MSA_ROOT=. MSA_ENV=prod AUTH_MODE=primary go run ./cmd/mship-auth -check
```

Los chequeos validan la configuración sin llamar al proveedor ni enviar correo. Evitá registrar en logs las consultas de los callbacks, enlaces de confirmación, tokens y credenciales. Mantené las claves y las bandejas de desarrollo fuera de Git.
