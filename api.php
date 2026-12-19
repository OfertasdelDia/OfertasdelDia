<?php
/*
 * api.php — Servicios de servidor de la tienda (Hostinger)
 *
 *   ?action=ping    -> diagnóstico de la instalación (no muestra secretos)
 *   ?action=rates   -> tasas de elToque (el token vive en el servidor)
 *   POST action=upload | delete | usage -> solo el administrador (sesión de Firebase)
 *
 * Los secretos NO van en este archivo: viven en ofertas-config.php (fuera de GitHub).
 */

error_reporting(E_ALL);
ini_set('display_errors', '0');

function out($data, $code = 200) {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function fail($code, $msg) {
    out(array('ok' => false, 'error' => $msg), $code);
}

function load_config() {
    $paths = array(dirname(__DIR__) . '/ofertas-config.php', __DIR__ . '/ofertas-config.php');
    foreach ($paths as $p) {
        if (@is_file($p)) {
            $c = include $p;
            if (is_array($c)) {
                $c['_path'] = $p;
                return $c;
            }
        }
    }
    return null;
}

function cache_path($name) {
    return rtrim(sys_get_temp_dir(), '/\\') . '/' . $name;
}

function send_cors($cfg) {
    $origin = isset($_SERVER['HTTP_ORIGIN']) ? $_SERVER['HTTP_ORIGIN'] : '';
    if ($origin !== '' && in_array($origin, $cfg['allowed_origins'], true)) {
        header('Access-Control-Allow-Origin: ' . $origin);
        header('Vary: Origin');
    }
    header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Auth-Token');
    header('Access-Control-Max-Age: 86400');
}

function http_get($url, $headers) {
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, array(
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_HTTPHEADER => $headers
        ));
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return array($status, $body === false ? '' : $body);
    }
    $ctx = stream_context_create(array('http' => array(
        'method' => 'GET',
        'timeout' => 15,
        'ignore_errors' => true,
        'header' => implode("\r\n", $headers)
    )));
    $body = @file_get_contents($url, false, $ctx);
    $status = 0;
    if (isset($http_response_header[0]) && preg_match('#\s(\d{3})\s#', $http_response_header[0], $m)) {
        $status = (int) $m[1];
    }
    return array($status, $body === false ? '' : $body);
}

/* ---------- Verificación de la sesión de Firebase (solo el administrador) ---------- */

function b64url_decode($s) {
    $s = strtr($s, '-_', '+/');
    $pad = strlen($s) % 4;
    if ($pad) {
        $s .= str_repeat('=', 4 - $pad);
    }
    return base64_decode($s, true);
}

function google_certs() {
    $cache = cache_path('ofertas_fb_certs.json');
    if (is_file($cache) && time() - filemtime($cache) < 3600) {
        $j = json_decode(file_get_contents($cache), true);
        if (is_array($j) && count($j) > 0) {
            return $j;
        }
    }
    $r = http_get('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com', array());
    $j = json_decode($r[1], true);
    if ($r[0] !== 200 || !is_array($j)) {
        fail(502, 'No se pudieron obtener las claves de Google para verificar la sesión.');
    }
    @file_put_contents($cache, $r[1]);
    return $j;
}

function get_token() {
    if (!empty($_POST['token'])) {
        return trim($_POST['token']);
    }
    if (!empty($_SERVER['HTTP_X_AUTH_TOKEN'])) {
        return trim($_SERVER['HTTP_X_AUTH_TOKEN']);
    }
    $h = '';
    if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
        $h = $_SERVER['HTTP_AUTHORIZATION'];
    } elseif (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        $h = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
    }
    if (stripos($h, 'Bearer ') === 0) {
        return trim(substr($h, 7));
    }
    return '';
}

function require_admin($cfg) {
    $uid = $cfg['admin_uid'];
    $pid = $cfg['firebase_project_id'];
    if ($uid === '' || strpos($uid, 'PEGA_') === 0 || $pid === '') {
        fail(500, 'Falta configurar admin_uid y firebase_project_id en ofertas-config.php.');
    }
    $jwt = get_token();
    if ($jwt === '') {
        fail(401, 'Falta la sesión de administrador. Inicia sesión con tu correo y contraseña.');
    }
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) {
        fail(401, 'Sesión no válida.');
    }
    $header = json_decode((string) b64url_decode($parts[0]), true);
    $payload = json_decode((string) b64url_decode($parts[1]), true);
    $sig = b64url_decode($parts[2]);
    if (!is_array($header) || !is_array($payload) || $sig === false || $sig === '') {
        fail(401, 'Sesión no válida.');
    }
    if (!isset($header['alg']) || $header['alg'] !== 'RS256' || empty($header['kid'])) {
        fail(401, 'Sesión no válida.');
    }
    if (!function_exists('openssl_verify')) {
        fail(500, 'El servidor no tiene OpenSSL activado.');
    }
    $certs = google_certs();
    if (!isset($certs[$header['kid']])) {
        @unlink(cache_path('ofertas_fb_certs.json'));
        fail(401, 'Clave de sesión desconocida. Vuelve a iniciar sesión.');
    }
    $ok = openssl_verify($parts[0] . '.' . $parts[1], $sig, $certs[$header['kid']], OPENSSL_ALGO_SHA256);
    if ($ok !== 1) {
        fail(401, 'Firma de la sesión no válida.');
    }
    $now = time();
    if (!isset($payload['exp']) || $payload['exp'] < $now - 60) {
        fail(401, 'La sesión venció. Vuelve a iniciar sesión.');
    }
    if (!isset($payload['iat']) || $payload['iat'] > $now + 300) {
        fail(401, 'Sesión no válida.');
    }
    if (!isset($payload['aud']) || $payload['aud'] !== $pid) {
        fail(401, 'La sesión pertenece a otro proyecto.');
    }
    if (!isset($payload['iss']) || $payload['iss'] !== 'https://securetoken.google.com/' . $pid) {
        fail(401, 'Sesión no válida.');
    }
    if (empty($payload['sub']) || $payload['sub'] !== $uid) {
        fail(403, 'Esta cuenta no tiene permiso para administrar archivos.');
    }
}

/* ---------- Carpeta de archivos (fotos y videos) ---------- */

function media_dir() {
    return __DIR__ . '/media';
}

function media_url($cfg) {
    if ($cfg['public_base_url'] !== '' && strpos($cfg['public_base_url'], 'TU-DOMINIO') === false) {
        return rtrim($cfg['public_base_url'], '/') . '/media';
    }
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
    $dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'])), '/');
    return ($https ? 'https' : 'http') . '://' . $_SERVER['HTTP_HOST'] . $dir . '/media';
}

function ensure_media() {
    $dir = media_dir();
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    if (!is_dir($dir) || !is_writable($dir)) {
        return false;
    }
    $ht = $dir . '/.htaccess';
    if (!is_file($ht)) {
        $rules = <<<'HT'
Options -Indexes
<FilesMatch "\.(php|phtml|phar|pl|py|cgi|sh)$">
  Require all denied
</FilesMatch>
<IfModule mod_headers.c>
  Header set Access-Control-Allow-Origin "*"
  Header set X-Content-Type-Options "nosniff"
  Header set Cache-Control "public, max-age=31536000, immutable"
</IfModule>
HT;
        @file_put_contents($ht, $rules . "\n");
    }
    return true;
}

function upload_error_text($code) {
    if ($code === UPLOAD_ERR_INI_SIZE || $code === UPLOAD_ERR_FORM_SIZE) {
        return 'El archivo supera el límite del servidor (upload_max_filesize = ' . ini_get('upload_max_filesize') . ').';
    }
    if ($code === UPLOAD_ERR_PARTIAL) {
        return 'La subida se interrumpió. Inténtalo de nuevo.';
    }
    if ($code === UPLOAD_ERR_NO_FILE) {
        return 'No llegó ningún archivo.';
    }
    return 'Error al recibir el archivo (código ' . $code . ').';
}

/* ---------- Acciones ---------- */

function action_ping($cfg) {
    $uidOk = ($cfg['admin_uid'] !== '' && strpos($cfg['admin_uid'], 'PEGA_') === false);
    $tokOk = ($cfg['eltoque_token'] !== '' && strpos($cfg['eltoque_token'], 'PEGA_') === false);
    out(array(
        'ok' => true,
        'php' => PHP_VERSION,
        'config_encontrada' => true,
        'config_ubicacion' => (strpos($cfg['_path'], __DIR__) === 0) ? 'junto a api.php' : 'fuera de public_html (recomendado)',
        'openssl' => extension_loaded('openssl'),
        'curl' => function_exists('curl_init'),
        'fileinfo' => class_exists('finfo'),
        'carpeta_media_lista' => ensure_media(),
        'upload_max_filesize' => ini_get('upload_max_filesize'),
        'post_max_size' => ini_get('post_max_size'),
        'max_execution_time' => ini_get('max_execution_time'),
        'admin_uid_configurado' => $uidOk,
        'token_eltoque_configurado' => $tokOk,
        'proyecto_firebase' => $cfg['firebase_project_id'],
        'url_de_archivos' => media_url($cfg)
    ));
}

function action_rates($cfg) {
    $token = $cfg['eltoque_token'];
    if ($token === '' || strpos($token, 'PEGA_') === 0) {
        fail(500, 'Falta el token de elToque en ofertas-config.php.');
    }
    $cache = cache_path('ofertas_rates.json');
    if (is_file($cache) && time() - filemtime($cache) < 600) {
        $raw = file_get_contents($cache);
        if ($raw) {
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: public, max-age=300');
            echo $raw;
            exit;
        }
    }
    $from = gmdate('Y-m-d H:i:s', time() - 23 * 3600);
    $to = gmdate('Y-m-d H:i:s');
    $url = 'https://tasas.eltoque.com/v1/trmi?date_from=' . rawurlencode($from) . '&date_to=' . rawurlencode($to);
    $r = http_get($url, array('Authorization: Bearer ' . $token, 'Accept: application/json'));
    $j = json_decode($r[1], true);
    if ($r[0] === 200 && is_array($j) && isset($j['tasas'])) {
        @file_put_contents($cache, $r[1]);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: public, max-age=300');
        echo $r[1];
        exit;
    }
    if (is_file($cache)) {
        header('Content-Type: application/json; charset=utf-8');
        echo file_get_contents($cache);
        exit;
    }
    fail(502, 'elToque respondió con error (' . $r[0] . ').');
}

function action_upload($cfg) {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        fail(405, 'Método no permitido.');
    }
    $len = isset($_SERVER['CONTENT_LENGTH']) ? (int) $_SERVER['CONTENT_LENGTH'] : 0;
    if (empty($_POST) && empty($_FILES) && $len > 0) {
        fail(413, 'El archivo supera el límite del servidor (post_max_size = ' . ini_get('post_max_size') . ').');
    }
    require_admin($cfg);
    if (!isset($_FILES['file'])) {
        fail(400, 'No llegó ningún archivo.');
    }
    $f = $_FILES['file'];
    if ($f['error'] !== UPLOAD_ERR_OK) {
        fail(400, upload_error_text($f['error']));
    }
    $kind = (isset($_POST['kind']) && $_POST['kind'] === 'video') ? 'video' : 'image';
    if (!class_exists('finfo')) {
        fail(500, 'El servidor no tiene la extensión fileinfo activada.');
    }
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file($f['tmp_name']);
    $images = array('image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif');
    $videos = array('video/mp4' => 'mp4', 'video/x-m4v' => 'mp4', 'video/webm' => 'webm', 'video/quicktime' => 'mov');
    $map = ($kind === 'video') ? $videos : $images;
    if (!isset($map[$mime])) {
        fail(415, 'Tipo de archivo no permitido (' . $mime . ').');
    }
    $limitMb = ($kind === 'video') ? (int) $cfg['max_video_mb'] : (int) $cfg['max_image_mb'];
    if ($f['size'] > $limitMb * 1048576) {
        fail(413, 'El archivo supera el máximo permitido (' . $limitMb . ' MB).');
    }
    if (!ensure_media()) {
        fail(500, 'No se pudo preparar la carpeta media en el servidor.');
    }
    $name = bin2hex(random_bytes(12)) . '.' . $map[$mime];
    if (!move_uploaded_file($f['tmp_name'], media_dir() . '/' . $name)) {
        fail(500, 'No se pudo guardar el archivo en el servidor.');
    }
    @chmod(media_dir() . '/' . $name, 0644);
    out(array('ok' => true, 'url' => media_url($cfg) . '/' . $name, 'bytes' => (int) $f['size'], 'kind' => $kind));
}

function action_delete($cfg) {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        fail(405, 'Método no permitido.');
    }
    require_admin($cfg);
    $url = isset($_POST['url']) ? (string) $_POST['url'] : '';
    $path = parse_url($url, PHP_URL_PATH);
    $name = basename(is_string($path) ? $path : '');
    if (!preg_match('/^[a-f0-9]{24}\.(jpg|png|webp|gif|mp4|webm|mov)$/', $name)) {
        fail(400, 'Nombre de archivo no válido.');
    }
    $file = media_dir() . '/' . $name;
    if (is_file($file)) {
        @unlink($file);
    }
    out(array('ok' => true));
}

function action_usage($cfg) {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        fail(405, 'Método no permitido.');
    }
    require_admin($cfg);
    $res = array('ok' => true, 'photos' => array('count' => 0, 'bytes' => 0), 'videos' => array('count' => 0, 'bytes' => 0, 'max' => 0));
    $dir = media_dir();
    if (is_dir($dir)) {
        foreach (scandir($dir) as $f) {
            if ($f === '.' || $f === '..' || $f === '.htaccess') {
                continue;
            }
            $p = $dir . '/' . $f;
            if (!is_file($p)) {
                continue;
            }
            $size = (int) filesize($p);
            $ext = strtolower(pathinfo($f, PATHINFO_EXTENSION));
            if (in_array($ext, array('mp4', 'webm', 'mov'), true)) {
                $res['videos']['count']++;
                $res['videos']['bytes'] += $size;
                if ($size > $res['videos']['max']) {
                    $res['videos']['max'] = $size;
                }
            } else {
                $res['photos']['count']++;
                $res['photos']['bytes'] += $size;
            }
        }
    }
    out($res);
}

/* ---------- Enrutador ---------- */

$cfg = load_config();
$action = isset($_REQUEST['action']) ? (string) $_REQUEST['action'] : '';

if ($cfg === null) {
    fail(500, 'No se encontró el archivo ofertas-config.php en el servidor. Revisa la guía de instalación.');
}

$defaults = array(
    'firebase_project_id' => '',
    'admin_uid' => '',
    'eltoque_token' => '',
    'public_base_url' => '',
    'allowed_origins' => array(),
    'max_image_mb' => 10,
    'max_video_mb' => 150
);
$cfg = array_merge($defaults, $cfg);
if (!is_array($cfg['allowed_origins'])) {
    $cfg['allowed_origins'] = array();
}

send_cors($cfg);
if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

switch ($action) {
    case 'ping':
        action_ping($cfg);
        break;
    case 'rates':
        action_rates($cfg);
        break;
    case 'upload':
        action_upload($cfg);
        break;
    case 'delete':
        action_delete($cfg);
        break;
    case 'usage':
        action_usage($cfg);
        break;
    default:
        fail(400, 'Acción no válida.');
}
