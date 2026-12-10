<?php
// Plantilla SIN secretos: PHP lee la conexión a la base de datos de variables del servidor.
define('DB_NAME', getenv('WP_DB_NAME'));
define('DB_USER', getenv('WP_DB_USER'));
define('DB_PASSWORD', getenv('WP_DB_PASSWORD'));
define('DB_HOST', getenv('WP_DB_HOST'));
// Configuración que impide editar código desde el panel y exige HTTPS para la administración.
// Genera claves y salts únicos aparte y cárgalos por entorno; nunca los pegues aquí.
define('DISALLOW_FILE_EDIT', true);
define('FORCE_SSL_ADMIN', true);
define('WP_DEBUG', false);
