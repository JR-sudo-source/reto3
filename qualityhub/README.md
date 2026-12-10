# QualityHub (WordPress)
- `hardening/`: wp-config seguro (plantilla sin secretos), reglas del servidor, permisos, eliminación de ficheros expuestos.
- `plugin-qh-authz/`: plugin propio: roles/capacidades, ámbitos, subida segura (ext+MIME+contenido+tamaño),
  descarga autorizada, log de subida/modificación/eliminación, última conexión, anti-autoasignación.
- Integración OIDC con Keycloak (plugin OIDC + mapeo de roles desde el token).

## Gestión de perfiles

LDAP y Keycloak autentican la identidad; los grupos `calidad-*` no asignan automáticamente permisos documentales. El Responsable de Calidad administra el perfil WordPress y, cuando corresponda, el ámbito desde la ficha de otro usuario. La banca es independiente: QualityHub no usa los roles `consulta` ni `gestion`.

| Usuario de laboratorio | Grupo LDAP de referencia | Perfil WordPress | Ámbito |
|---|---|---|---|
| `fulano.calidad` | `calidad-usuario` | `qh_usuario` | Sin ámbito |
| `fulano.responsable` | `calidad-responsable`, `calidad-ambito-produccion` | `qh_responsable` | Producción |
| `mengano.responsable` | `calidad-responsable`, `calidad-ambito-logistica` | `qh_responsable` | Logística |
| `fulano.jefecalidad` | `calidad-resp-calidad` | `qh_resp_calidad` | Todos; puede gestionar perfiles de otros usuarios |
| `fulano.admin` | `calidad-admin-tecnico` | `qh_admin_tecnico` | Sin acceso documental |
| `don.nadie` | Ninguno | Ninguno | Sin acceso |

Los usuarios financieros (`fulano.consultas` y `fulano.tarjetas`) no reciben perfil de QualityHub salvo que el Responsable de Calidad se lo asigne expresamente. Del mismo modo, los perfiles de QualityHub no otorgan acceso a la banca. El plugin solo permite al Responsable de Calidad asignar los cuatro roles `qh_*` y evita la autoasignación de rol o ámbito.
