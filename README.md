# DEE-AED · Reto 3 — Identidad centralizada y seguridad de aplicaciones

Dos aplicaciones independientes (QualityHub y Banca MKD Fintech) con SSO
mediante Keycloak + LDAP, autorización por roles y revisión de seguridad OWASP.

## Estructura
| Carpeta | Contenido |
|---|---|
| `docs/` | Arquitectura, riesgos, decisiones, guía de despliegue, OWASP, matriz de pruebas |
| `infra/` | LDAP, Keycloak (realm), nginx, unidades systemd y certificados |
| `qualityhub/` | Hardening y plugin propio de autorización/trazabilidad de WordPress |
| `banking-app/` | App bancaria (FastAPI): OIDC+PKCE, cliente MKD Fintech, roles |
| `scripts/` | Verificación de integridad, certificados, utilidades |
| `tests/` | Pruebas de seguridad y E2E |
| `evidencias/` | Capturas, salidas de herramientas y logs por apartado |

## Reglas del repositorio
- **Nunca** se suben secretos (`.env`, claves, `wp-config.php`, `admin.txt`).
- El zip original de QualityHub contiene credenciales: se conserva fuera del repo.
- Cada hallazgo o medida va a `docs/` con su evidencia enlazada en `evidencias/`.

## Despliegue (Debian, sin contenedores)
1. `./scripts/gen-certs.sh` (CA de laboratorio).
2. `./scripts/install-debian.sh` (nginx, OpenLDAP, Java, Python, MariaDB, PHP-FPM).
3. Crear `/etc/banking-app/banking-app.env` a partir de `.env.example` (root:bankapp, 0640).
4. `./scripts/deploy-banking-app.sh`.
5. Ver `docs/04-guia-despliegue.md`.
