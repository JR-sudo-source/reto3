<?php
/**
 * Plugin Name: QH Authz
 * Description: Roles, ámbitos, subida/descarga autorizada, anti-autoasignación y auditoría documental para QualityHub.
 * Version: 0.3.0
 */
defined('ABSPATH') || exit;

final class QH_Authz {
    // Nombres internos para identificar documentos y guardar sus datos asociados en WordPress.
    public const CPT_DOC = 'qh_documento';
    public const META_SCOPE = 'qh_scope';
    public const META_FILE = 'qh_doc_file';
    public const META_LAST_LOGIN = 'qh_last_login';
    public const MAX_UPLOAD_BYTES = 10485760; // 10 MiB

    // Estos son los únicos ámbitos documentales que puede asignar el plugin.
    public const SCOPES = [
        'produccion' => 'Producción',
        'logistica'  => 'Logística',
    ];

    // Extensión y tipo real del contenido deben coincidir antes de aceptar un archivo.
    public const ALLOWED_MIMES = [
        'pdf'  => 'application/pdf',
        'txt'  => 'text/plain',
        'png'  => 'image/png',
        'jpg'  => 'image/jpeg',
        'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    ];

    public static function init(): void {
        // WordPress llama a estas funciones en los momentos apropiados de una petición o activación.
        register_activation_hook(__FILE__, [self::class, 'activate']);
        add_action('init', [self::class, 'register_doc_type']);
        add_action('wp_login', [self::class, 'on_login'], 10, 2);

        // Gestión de perfil/ámbito dentro de WordPress (solo Responsable de Calidad, sin autoasignación)
        add_action('show_user_profile', [self::class, 'render_profile_fields']);
        add_action('edit_user_profile', [self::class, 'render_profile_fields']);
        add_action('personal_options_update', [self::class, 'save_profile_fields']);
        add_action('edit_user_profile_update', [self::class, 'save_profile_fields']);
        add_filter('editable_roles', [self::class, 'filter_editable_roles']);
        add_filter('map_meta_cap', [self::class, 'prevent_self_promotion'], 9, 4);
        add_action('admin_init', [self::class, 'ensure_profile_management_capability']);

        // Bloqueo explícito de acceso documental para admin técnico y usuarios sin perfil QH
        add_filter('map_meta_cap', [self::class, 'enforce_doc_caps'], 10, 4);
        add_action('pre_get_posts', [self::class, 'filter_docs_by_scope']);
        add_action('admin_init', [self::class, 'block_technical_admin_docs']);

        // Subida segura, descarga autorizada y auditoría
        add_action('admin_post_qh_upload_doc', [self::class, 'handle_upload']);
        add_action('admin_post_qh_download_doc', [self::class, 'handle_download']);
        add_action('before_delete_post', [self::class, 'audit_delete']);
    }

    public static function activate(): void {
        // Cada rol recibe capacidades concretas: "read" permite entrar, qh_* controla documentos.
        add_role('qh_usuario', 'QH Usuario', [
            'read'         => true,
            'qh_read_docs' => true,
        ]);
        add_role('qh_responsable', 'QH Responsable de Ámbito', [
            'read'           => true,
            'qh_read_docs'   => true,
            'qh_manage_docs' => true,
        ]);
        add_role('qh_resp_calidad', 'QH Responsable de Calidad', [
            'read'               => true,
            'qh_read_docs'       => true,
            'qh_manage_docs'     => true,
            'qh_all_scopes'      => true,
            'qh_manage_profiles' => true,
            'list_users'         => true,
            'edit_users'         => true,
            'promote_users'      => true,
        ]);
        // Administrador técnico: mantenimiento técnico sin acceso documental
        add_role('qh_admin_tecnico', 'QH Administrador Técnico', [
            'read'            => true,
            'manage_options'  => true,
            'activate_plugins'=> true,
            'update_core'     => true,
            'update_plugins'  => true,
            'update_themes'   => true,
        ]);
    }

    public static function register_doc_type(): void {
        // Registra un tipo de contenido privado que solo se administra con capacidades qh_*.
        register_post_type(self::CPT_DOC, [
            'label'               => 'Documentos de Calidad',
            'public'              => false,
            'show_ui'             => true,
            'supports'            => ['title', 'editor', 'author'],
            'capability_type'     => ['qh_doc', 'qh_docs'],
            'map_meta_cap'        => true,
            'capabilities'        => [
                'read_post'              => 'qh_read_doc',
                'edit_post'              => 'qh_edit_doc',
                'delete_post'            => 'qh_delete_doc',
                'edit_posts'             => 'qh_manage_docs',
                'edit_others_posts'      => 'qh_manage_docs',
                'publish_posts'          => 'qh_manage_docs',
                'read_private_posts'     => 'qh_read_docs',
                'delete_posts'           => 'qh_manage_docs',
                'delete_others_posts'    => 'qh_manage_docs',
            ],
        ]);
    }

    public static function on_login(string $user_login, \WP_User $user): void {
        // Guarda la última conexión y deja constancia para poder revisar actividad.
        update_user_meta($user->ID, self::META_LAST_LOGIN, gmdate('c'));
        self::audit('login', $user->ID, 0, ['username' => $user_login]);
    }

    private static function is_technical_admin(int $user_id): bool {
        // Se comprueba el identificador de rol, no el nombre visible que puede traducirse.
        $u = get_userdata($user_id);
        return $u instanceof \WP_User && in_array('qh_admin_tecnico', (array) $u->roles, true);
    }

    private static function user_scope(int $user_id): string {
        // El ámbito se guarda como metadato separado del rol general del usuario.
        return (string) get_user_meta($user_id, self::META_SCOPE, true);
    }

    public static function can_access_scope(int $user_id, string $doc_scope): bool {
        // Los administradores técnicos no ven documentos, aunque tengan otros permisos de WordPress.
        if (self::is_technical_admin($user_id)) {
            return false;
        }
        if (user_can($user_id, 'qh_all_scopes')) {
            return true;
        }
        if (!user_can($user_id, 'qh_read_docs')) {
            return false;
        }
        $user_scope = self::user_scope($user_id);
        if (user_can($user_id, 'qh_manage_docs')) {
            return $user_scope !== '' && hash_equals($user_scope, $doc_scope);
        }
        // Usuario estándar de calidad: lectura general o de su ámbito si tiene uno asignado
        return $user_scope === '' || hash_equals($user_scope, $doc_scope);
    }

    public static function enforce_doc_caps(array $caps, string $cap, int $user_id, array $args): array {
        // WordPress consulta este filtro antes de permitir leer, editar o borrar documentos.
        $doc_caps = ['qh_read_doc', 'qh_edit_doc', 'qh_delete_doc', 'qh_read_docs', 'qh_manage_docs'];
        if (!in_array($cap, $doc_caps, true)) {
            return $caps;
        }
        if (self::is_technical_admin($user_id) || !user_can($user_id, 'qh_read_docs')) {
            return ['do_not_allow'];
        }
        if (in_array($cap, ['qh_read_doc', 'qh_edit_doc', 'qh_delete_doc'], true) && !empty($args[0])) {
            $post = get_post((int) $args[0]);
            if (!$post || $post->post_type !== self::CPT_DOC) {
                return ['do_not_allow'];
            }
            $scope = (string) get_post_meta($post->ID, self::META_SCOPE, true);
            if (!self::can_access_scope($user_id, $scope)) {
                return ['do_not_allow'];
            }
            if ($cap !== 'qh_read_doc' && !user_can($user_id, 'qh_manage_docs')) {
                return ['do_not_allow'];
            }
        }
        return $caps;
    }

    public static function filter_docs_by_scope(\WP_Query $query): void {
        // También se filtran los listados: no basta con proteger la página de cada documento.
        if ($query->get('post_type') !== self::CPT_DOC) {
            return;
        }
        $uid = get_current_user_id();
        if (!$uid || self::is_technical_admin($uid) || !user_can($uid, 'qh_read_docs')) {
            $query->set('post__in', [0]);
            return;
        }
        if (!user_can($uid, 'qh_all_scopes')) {
            $scope = self::user_scope($uid);
            if ($scope !== '') {
                $query->set('meta_query', [[
                    'key'   => self::META_SCOPE,
                    'value' => $scope,
                ]]);
            } elseif (user_can($uid, 'qh_manage_docs')) {
                $query->set('post__in', [0]);
            }
        }
    }

    public static function block_technical_admin_docs(): void {
        // Cubre además el acceso directo al listado administrativo de documentos.
        $uid = get_current_user_id();
        if ($uid && self::is_technical_admin($uid) && isset($_GET['post_type']) && $_GET['post_type'] === self::CPT_DOC) {
            wp_die('El administrador técnico no tiene acceso documental en QualityHub.', 403);
        }
    }

    public static function filter_editable_roles(array $roles): array {
        // El Responsable de Calidad solo puede elegir perfiles definidos para QualityHub.
        if (!current_user_can('qh_manage_profiles')) {
            return [];
        }
        return array_intersect_key($roles, array_flip([
            'qh_usuario', 'qh_responsable', 'qh_resp_calidad', 'qh_admin_tecnico',
        ]));
    }

    public static function prevent_self_promotion(array $caps, string $cap, int $user_id, array $args): array {
        // Evita que el Responsable de Calidad se asigne a sí mismo otro perfil.
        if ($cap === 'promote_user' && isset($args[0]) && (int) $args[0] === $user_id
            && user_can($user_id, 'qh_manage_profiles')) {
            return ['do_not_allow'];
        }
        return $caps;
    }

    public static function ensure_profile_management_capability(): void {
        // Añade este permiso a instalaciones ya existentes, no solo a nuevas instalaciones.
        $role = get_role('qh_resp_calidad');
        if ($role && !$role->has_cap('promote_users')) {
            $role->add_cap('promote_users');
        }
    }

    public static function render_profile_fields(\WP_User $user): void {
        // El responsable edita el ámbito de otras personas, pero no el suyo propio.
        if (!current_user_can('qh_manage_profiles') || $user->ID === get_current_user_id()) {
            return;
        }
        $current_scope = self::user_scope($user->ID);
        wp_nonce_field('qh_assign_scope_' . $user->ID, 'qh_scope_nonce');
        echo '<h2>Ámbito QualityHub</h2><table class="form-table"><tr><th><label for="qh_scope">Ámbito asignado</label></th><td>';
        echo '<select name="qh_scope" id="qh_scope"><option value="">Sin ámbito</option>';
        foreach (self::SCOPES as $k => $label) {
            printf('<option value="%s"%s>%s</option>', esc_attr($k), selected($current_scope, $k, false), esc_html($label));
        }
        echo '</select></td></tr></table>';
    }

    public static function save_profile_fields(int $user_id): void {
        // Anti-autoasignación: nadie puede modificar su propio rol/ámbito y solo Responsable de Calidad puede hacerlo
        if ($user_id === get_current_user_id() || !current_user_can('qh_manage_profiles')) {
            return;
        }
        if (!isset($_POST['qh_scope_nonce']) || !wp_verify_nonce((string) $_POST['qh_scope_nonce'], 'qh_assign_scope_' . $user_id)) {
            return;
        }
        $scope = isset($_POST['qh_scope']) ? sanitize_key((string) $_POST['qh_scope']) : '';
        if ($scope !== '' && !array_key_exists($scope, self::SCOPES)) {
            return;
        }
        update_user_meta($user_id, self::META_SCOPE, $scope);
        self::audit('profile_scope_update', get_current_user_id(), $user_id, ['scope' => $scope]);
    }

    public static function handle_upload(): void {
        // Solo una persona con permiso documental puede subir un archivo a un ámbito que administra.
        $uid = get_current_user_id();
        check_admin_referer('qh_upload_doc');
        if (!$uid || self::is_technical_admin($uid) || !user_can($uid, 'qh_manage_docs')) {
            wp_die('Sin permiso para subir documentos.', 403);
        }
        $doc_id = isset($_POST['doc_id']) ? absint($_POST['doc_id']) : 0;
        $scope = isset($_POST['qh_scope']) ? sanitize_key((string) $_POST['qh_scope']) : '';
        if (!array_key_exists($scope, self::SCOPES) || !self::can_access_scope($uid, $scope)) {
            wp_die('Ámbito no autorizado.', 403);
        }
        if (empty($_FILES['doc_file']) || !is_uploaded_file($_FILES['doc_file']['tmp_name'])) {
            wp_die('Fichero no válido.', 400);
        }
        $file = $_FILES['doc_file'];
        // Se comprueba tamaño, extensión y tipo real para rechazar archivos disfrazados o demasiado grandes.
        if ((int) $file['size'] <= 0 || (int) $file['size'] > self::MAX_UPLOAD_BYTES) {
            wp_die('Tamaño de fichero no permitido.', 400);
        }
        $ext = strtolower(pathinfo((string) $file['name'], PATHINFO_EXTENSION));
        if (!isset(self::ALLOWED_MIMES[$ext])) {
            wp_die('Extensión no permitida.', 400);
        }
        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $real_mime = $finfo->file($file['tmp_name']);
        if ($real_mime !== self::ALLOWED_MIMES[$ext]) {
            wp_die('El contenido del fichero no coincide con su extensión.', 400);
        }
        $dir = WP_CONTENT_DIR . '/qh-private-docs';
        // El nombre se genera en el servidor para evitar rutas aportadas por el usuario.
        wp_mkdir_p($dir);
        $target = $dir . '/' . wp_generate_uuid4() . '.' . $ext;
        if (!move_uploaded_file($file['tmp_name'], $target)) {
            wp_die('No se pudo almacenar el fichero.', 500);
        }
        chmod($target, 0640);
        if ($doc_id > 0) {
            update_post_meta($doc_id, self::META_SCOPE, $scope);
            update_post_meta($doc_id, self::META_FILE, basename($target));
            self::audit('doc_upload', $uid, $doc_id, ['scope' => $scope, 'ext' => $ext]);
        }
        wp_safe_redirect(admin_url('edit.php?post_type=' . self::CPT_DOC));
        exit;
    }

    public static function handle_download(): void {
        // La descarga vuelve a comprobar permisos justo antes de enviar el archivo.
        $uid = get_current_user_id();
        $doc_id = isset($_GET['doc_id']) ? absint($_GET['doc_id']) : 0;
        if (!$uid || !$doc_id || !current_user_can('qh_read_doc', $doc_id)) {
            wp_die('Acceso denegado.', 403);
        }
        $name = basename((string) get_post_meta($doc_id, self::META_FILE, true));
        $path = WP_CONTENT_DIR . '/qh-private-docs/' . $name;
        if ($name === '' || !is_file($path)) {
            wp_die('Documento no encontrado.', 404);
        }
        self::audit('doc_download', $uid, $doc_id, []);
        header('X-Content-Type-Options: nosniff');
        header('Content-Disposition: attachment; filename="' . $name . '"');
        header('Content-Length: ' . filesize($path));
        readfile($path);
        exit;
    }

    public static function audit_delete(int $post_id): void {
        // Registra el borrado de un documento sin guardar su contenido.
        if (get_post_type($post_id) === self::CPT_DOC) {
            self::audit('doc_delete', get_current_user_id(), $post_id, []);
        }
    }

    private static function audit(string $event, int $actor_id, int $target_id, array $extra): void {
        // Cada evento se guarda como una línea JSON para poder buscarlo después.
        $line = wp_json_encode([
            'ts'     => gmdate('c'),
            'event'  => $event,
            'actor'  => $actor_id,
            'target' => $target_id,
            'extra'  => $extra,
        ]);
        error_log('[QH_AUDIT] ' . $line);
    }
}

QH_Authz::init();
