# QualityHub (WordPress)
- `hardening/`: wp-config seguro (plantilla sin secretos), reglas del servidor, permisos, eliminación de ficheros expuestos.
- `plugin-qh-authz/`: plugin propio: roles/capacidades, ámbitos, subida segura (ext+MIME+contenido+tamaño),
  descarga autorizada, log de subida/modificación/eliminación, última conexión, anti-autoasignación.
- Integración OIDC con Keycloak (plugin OIDC + mapeo de roles desde el token).
