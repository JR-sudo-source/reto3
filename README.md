# Banca DEE: aplicación de gestión financiera (MKD Fintech)

Aplicación web en **Python / FastAPI** con SSO por **Keycloak (OIDC + PKCE)**, roles `consulta` y `gestion`
y cliente propio de la API de **MKD Fintech**. Sin Docker: entorno virtual + (opcional) systemd y nginx.

## Arquitectura y flujos
```
Navegador --HTTPS--> [nginx/uvicorn TLS] --> App FastAPI --HTTPS--> MKD Fintech (credenciales del grupo)
                                   |-- OIDC (HTTPS) --> Keycloak --LDAPS--> OpenLDAP
```
- **Sesión en servidor** (SQLite): la cookie solo lleva un ID aleatorio (`__Host-banca_sid`, Secure, HttpOnly, SameSite=Lax).
  Tokens y datos de usuario nunca llegan al navegador. Caducidad por inactividad (15 min) y absoluta (8 h).
- **Login**: `/auth/login` genera state + nonce + PKCE S256 y redirige a Keycloak. `/auth/callback` valida el state,
  intercambia el código y valida el ID token (firma JWKS RS/PS/ES256, `iss`, `aud`, `azp`, `exp`, `nonce`).
  Se rota el ID de sesión al autenticarse.
- **Roles**: se leen de `resource_access.<client_id>.roles` (ID token y access token validado). Sin rol válido = acceso denegado.
- **Autorización**: cada ruta llama a `view_access` (consulta o gestión) o `manage_access` (solo gestión) en el servidor.
  Los POST exigen además token CSRF por sesión y comprobación de `Origin`.
- **Permisos en dos capas**: Keycloak decide qué puede hacer cada usuario de la aplicación; MKD comprueba por separado
  los scopes de las credenciales de servidor. Tener rol `gestion` no concede por sí solo scopes adicionales en MKD.
- **MKD Fintech**: `POST /auth/token` con las credenciales del grupo (solo en el servidor), token en memoria y
  renovación ante 401. El navegador no elige credenciales ni ámbito; las tarjetas sobre las que se opera deben aparecer
  en el listado del grupo. El JWT de Keycloak **no** se usa como credencial de MKD. El perfil permite comprobar la
  identidad y los scopes que MKD asocia a esas credenciales.
- **Operaciones integradas**: identidad del grupo, listado y detalle de tarjetas/movimientos/alertas, filtros y
  paginación, creación/revocación de tarjetas virtuales, simulación de compras, solicitudes de desbloqueo y
  confirmación de alertas. Las operaciones que modifican datos requieren el rol `gestion`, CSRF y confirmación;
  las simulaciones y confirmaciones también usan un nonce de un solo uso.
- **Objetos de dominio MKD**: las respuestas de la API se convierten en objetos `Card`, `Transaction`, `Alert` y
  `GroupIdentity` antes de llegar a las rutas. Son inmutables y exponen atributos y reglas propias (por ejemplo,
  si una tarjeta permite una operación); las plantillas leen esos atributos en lugar de índices de diccionario.
- **Logout**: `POST /auth/logout` destruye la sesión local y redirige a `end_session_endpoint` de Keycloak
  (SSO global). La aplicación de calidad mantiene su sesión local hasta cerrarla o caducar, salvo que se configure
  back-channel logout en Keycloak (ver abajo).

## Cobertura de la API pública MKD
Todas las rutas del contrato público adjunto están conectadas al cliente de servidor; los paths de la tabla son
relativos a `MKD_BASE_URL`. La autenticación de MKD es interna: el navegador nunca recibe el token bearer ni las
credenciales del grupo.

| Operación MKD | Uso en la aplicación | Acceso |
|---|---|---|
| `POST /auth/token` | Obtener/renovar el token de servidor | Interno |
| `GET /auth/me` | Mostrar grupo y scopes en el perfil | Consulta y gestión |
| `GET /cards`, `GET /cards/{card_id}` | Listado y detalle de tarjetas | Consulta y gestión |
| `POST /cards/virtual` | Crear tarjeta virtual | Gestión |
| `POST /cards/{card_id}/authorize` | Simular compra y registrar el movimiento resultante | Gestión |
| `POST /cards/{card_id}/revoke` | Revocar tarjeta virtual | Gestión |
| `POST /cards/{card_id}/unblock-requests` | Solicitar desbloqueo de tarjeta principal | Gestión |
| `GET /transactions`, `GET /transactions/{transaction_id}` | Listado filtrado y detalle de movimientos | Consulta y gestión |
| `GET /alerts`, `GET /alerts/{alert_id}` | Listado filtrado y detalle de alertas | Consulta y gestión |
| `POST /alerts/{alert_id}/acknowledge` | Confirmar una alerta abierta | Gestión |

## Instalación (Debian/Ubuntu)
```bash
sudo apt install python3 python3-venv openssl
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env && chmod 600 .env     # rellenar valores (ver abajo)
./scripts/gen_certs.sh banca.lab.local auth.lab.local   # solo laboratorio; distribuir certs/ca.crt
TLS_CERT=certs/server.crt TLS_KEY=certs/server.key HOST=0.0.0.0 PORT=443 ./scripts/run.sh
```
Alternativa recomendada: app en `127.0.0.1:8443` y nginx delante (`deploy/nginx-banca.conf`) + `deploy/banca.service`
(ejecutar con un usuario sin privilegios). Con proxy usa `BEHIND_PROXY=127.0.0.1`.

## Configuración (variables de entorno / .env, sin valores en el repositorio)
| Variable | Descripción |
|---|---|
| `APP_BASE_URL` | URL pública de esta app, p. ej. `https://banca.lab.local` |
| `OIDC_ISSUER` | `https://auth.lab.local/realms/<realm>` (idéntico al `iss` de los tokens) |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | Cliente `banca` de Keycloak |
| `ROLE_CONSULTA` / `ROLE_GESTION` | Nombres de los roles de cliente (`consulta`, `gestion`) |
| `MKD_BASE_URL` | `https://banco.passerlabs.com/api/v1` |
| `MKD_CLIENT_ID` / `MKD_CLIENT_SECRET` | Credenciales del grupo |
| `MKD_WEBHOOK_SECRET` | Reservado: esta versión no recibe webhooks |
| `CA_BUNDLE` | CA de laboratorio (PEM) para validar el certificado de Keycloak; nunca se desactiva la validación |
| `MKD_CA_BUNDLE` | Solo si MKD usara una CA privada; vacío = CA públicas del sistema |
| `COOKIE_SECURE` | `true` en cualquier entorno con HTTPS (por defecto) |

**Sustituir secretos si se filtran**: 1) regenerar el secreto en MKD Fintech y/o en Keycloak (Clients > banca > Credentials > Regenerate);
2) actualizar `.env`; 3) `systemctl restart banca`; 4) revisar `logs/audit.log` y el historial git; 5) invalidar sesiones
(`rm data/sessions.sqlite3`).

## Configuración necesaria en Keycloak (cliente `banca`)
1. Client authentication **ON**, Standard flow **ON**; Direct access grants, Implicit y Service accounts **OFF**.
2. Advanced > *Proof Key for Code Exchange Code Challenge Method* = **S256**.
3. Valid redirect URIs: `https://banca.lab.local/auth/callback`. Valid post logout redirect URIs: `https://banca.lab.local/logged-out`.
   Web origins vacío. Sin comodines.
4. Roles de cliente `consulta` y `gestion`. Mapear en Keycloak desde grupos LDAP:
   - `finanzas-consulta` → `banca:consulta` (solo lectura de tarjetas, movimientos y alertas).
   - `finanzas-tarjetas` → `banca:gestion` (lectura + gestión de tarjetas, simulación de compras y confirmación de alertas).
   - Los grupos de calidad (`calidad-usuario`, `calidad-responsable`, `calidad-ambito-*`, `calidad-resp-calidad`, `calidad-admin-tecnico`) y los usuarios sin grupo (`don.nadie`) **no reciben ningún rol** en `banca`; la app deniega el acceso por defecto (`403 Sin acceso`) con opción de cambiar de usuario.
   - Los perfiles y ámbitos de QualityHub (`Usuario`, `Responsable`, `Responsable de Calidad`, `Administrador técnico`) se asignan dentro de WordPress, nunca desde Keycloak/LDAP.
5. Client scopes > `banca-dedicated` > Add mapper > *User Client Role* (client id `banca`, **Add to ID token** y **Add to access token** activados).
6. (Opcional, SSO entre apps) *Backchannel logout URL* en el cliente de calidad para cerrar su sesión al salir de banca.
7. Keycloak > LDAP federation con **LDAPS** o StartTLS y validación de certificado (truststore con la CA).

## Matriz de usuarios de laboratorio

Los nombres identifican las cuentas de prueba de LDAP. La banca solo consume los roles de cliente `banca` emitidos por Keycloak; no consulta nombres ni grupos LDAP. QualityHub asigna sus roles y ámbitos desde WordPress.

| Usuario | Grupos LDAP | Rol de banca en Keycloak | Perfil y ámbito QualityHub en WordPress |
|---|---|---|---|
| `fulano.consultas` | `finanzas-consulta` | `consulta` | Ninguno |
| `fulano.tarjetas` | `finanzas-tarjetas` | `gestion` | Ninguno |
| `fulano.calidad` | `calidad-usuario` | Ninguno | `qh_usuario`, sin ámbito |
| `fulano.responsable` | `calidad-responsable`, `calidad-ambito-produccion` | Ninguno | `qh_responsable`, Producción |
| `mengano.responsable` | `calidad-responsable`, `calidad-ambito-logistica` | Ninguno | `qh_responsable`, Logística |
| `fulano.jefecalidad` | `calidad-resp-calidad` | Ninguno | `qh_resp_calidad`, todos los ámbitos y gestión de perfiles |
| `fulano.admin` | `calidad-admin-tecnico` | Ninguno | `qh_admin_tecnico`, mantenimiento técnico sin acceso documental |
| `don.nadie` | Ninguno | Ninguno | Ninguno |

`consulta` puede consultar tarjetas, movimientos y alertas, pero no operar. `gestion` añade crear y revocar tarjetas virtuales, simular compras con ellas, solicitar el desbloqueo de la tarjeta principal y confirmar alertas. El bloqueo de tarjetas no forma parte de las operaciones disponibles. Cualquier otro rol carece de acceso a la banca. Los scopes que devuelve MKD (por ejemplo, `cards:write`) pertenecen a las credenciales de servidor y son distintos de los roles de Keycloak.

## Pruebas
```bash
pip install -r requirements-dev.txt && pytest -v       # autorización, CSRF, errores, cliente MKD, validación OIDC
bandit -r app && pip-audit -r requirements.txt           # análisis estático y dependencias
```
Pruebas manuales exigidas (guardar captura y resultado de cada una):
| Comprobación | Cómo |
|---|---|
| Sin sesión no se accede | Abrir `/cards` en ventana privada: 401 |
| SSO entre apps | Login en banca, abrir QualityHub sin credenciales; cerrar sesión y repetir |
| Perfil consulta no opera | Con usuario consulta: `curl -b cookie -X POST .../cards/<id>/revoke` da 403; no hay botones |
| Gestión opera | Crear/revocar tarjeta virtual, simular una compra, solicitar desbloqueo y confirmar una alerta; comprobar los resultados en MKD |
| Sin permiso de bloqueo | Con `gestion`, el enlace de bloqueo no aparece y `GET`/`POST /cards/<id>/block` devuelve 404 |
| Lista vacía / fallo de conexión / operación rechazada | Filtro sin resultados; detener red o cambiar `MKD_BASE_URL`; crear 2.ª tarjeta PERMANENT (409) |
| Otro ámbito | Probar un UUID de tarjeta ajeno: 404 |
| HTTPS y certificados | `openssl s_client -connect banca.lab.local:443 -tls1_1` falla; `-tls1_2` correcto; `testssl.sh` |
| Secretos fuera de repo/navegador/logs | `gitleaks detect`; DevTools > Application/Network; `grep -ri secret logs/` |
| Revisión OWASP | ZAP baseline contra la app; completar la tabla siguiente |

## Mapa OWASP (Top 10 2021 / API Security)
| Riesgo | Medida en la app |
|---|---|
| A01 Control de acceso / API1, API5 | RBAC en servidor por ruta, comprobación de pertenencia al grupo, 404 en ids ajenos |
| A02 Criptografía / A07 Autenticación | OIDC+PKCE, validación completa del token, sesión en servidor, cookies seguras, HTTPS/HSTS |
| A03 Inyección / XSS | Jinja2 con autoescape, validación estricta con listas blancas, sin SQL dinámico (consultas parametrizadas) |
| A04 Diseño inseguro | Confirmación previa, reconsulta del estado real, nonce contra reenvíos y solo POST para operaciones |
| A05 Configuración | CSP estricta sin JS, sin `/docs`, cabeceras de seguridad, `no-store`, errores genéricos |
| A06 Componentes | `pip-audit` y versiones acotadas en `requirements.txt` |
| A08/A09 Integridad y registro | `logs/audit.log` (accesos denegados y operaciones, sin datos sensibles, permisos 600) |
| A10 SSRF | URLs de MKD y Keycloak fijas por configuración; el usuario no aporta destinos |
| CSRF | Token por sesión + `Origin` + `SameSite=Lax` |

## Supuestos a validar contra la API real
- Nombres de campos de respuesta: se leen de forma tolerante (`schemas.py`); si no vienen se muestra "No disponible".
- `allowed_mcc` en `POST /cards/virtual` se envía como texto de cuatro dígitos, según el esquema OpenAPI.
- El desbloqueo es una *solicitud* (`unblock-requests`) y la app lo indica así. La banca no implementa bloqueo de tarjetas.
- La API documenta una validez máxima de 1095 días; la aplicación limita las tarjetas de un solo uso a 90. Confirmar que esta regla adicional sigue siendo válida.
- Las rutas administrativas no están en el contrato público analizado y no se implementan. No se reciben webhooks.
- Rate limiting y bloqueo por intentos se delegan a Keycloak/proxy.
