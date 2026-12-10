# Configuración de Keycloak (realm `dee`)

## 1. Federación LDAP (OpenLDAP por LDAPS)
- **Users DN**: `ou=people,dc=dee-aed,dc=lab`
- **User LDAP Filter**: `(objectClass=inetOrgPerson)`, **Username attribute**: `uid`
- **Group Mapper** (`ou=groups,dc=dee-aed,dc=lab`, `groupOfNames`, `member`): importa los grupos:
  - Finanzas (Banca): `finanzas-consulta`, `finanzas-tarjetas`
  - Calidad (QualityHub): `calidad-usuario`, `calidad-responsable`, `calidad-ambito-produccion`, `calidad-ambito-logistica`, `calidad-resp-calidad`, `calidad-admin-tecnico`
- **Edit Mode**: `READ_ONLY` (las contraseñas viven únicamente en LDAP).

## 2. Cliente `banca` (Banca DEE)
- **Client authentication**: ON, **Standard flow**: ON, **PKCE**: `S256`
- **Roles de cliente** (`banca`): `consulta`, `gestion`
- **Mapeo Grupo -> Rol de cliente (`banca`)**:
  - Grupo `/finanzas-consulta` (usuario de laboratorio `fulano.consultas`) → rol `banca:consulta`
  - Grupo `/finanzas-tarjetas` (usuario de laboratorio `fulano.tarjetas`) → rol `banca:gestion`
  - Los grupos `calidad-*` y usuarios sin grupo (`don.nadie`) **no reciben ningún rol** en `banca` (Banca DEE deniega por defecto con `403 Sin acceso`).
- **Client scopes > `banca-dedicated`**: mapper *User Client Role* para `banca` con **Add to ID token** y **Add to access token** activados.

## 3. Cliente `qualityhub` (WordPress)
- Autenticación OIDC contra Keycloak para identificar al usuario (`preferred_username`, `email`, `name`).
- **Los perfiles y ámbitos de QualityHub NO se asignan desde grupos LDAP ni desde Keycloak**: se asignan dentro de WordPress por el **Responsable de Calidad** mediante el plugin `qh-authz`.
- En la instalación de laboratorio, asigna en WordPress `qh_usuario` a `fulano.calidad`; `qh_responsable` con ámbito `produccion` a `fulano.responsable` y con ámbito `logistica` a `mengano.responsable`; `qh_resp_calidad` a `fulano.jefecalidad`; y `qh_admin_tecnico` a `fulano.admin`. `don.nadie` no recibe perfil.
- El usuario con rol `qh_resp_calidad` puede asignar esos perfiles y ámbitos a otros usuarios, pero no a sí mismo. `qh_admin_tecnico` no puede leer documentos ni acceder a sus operaciones.
- Configura el *Backchannel logout URL* de `qualityhub` para propagar el cierre de sesión global.
