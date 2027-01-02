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

function fail($code, $msg, $codeName = '') {
    $d = array('ok' => false, 'error' => $msg);
    if ($codeName !== '') {
        $d['code'] = $codeName;
    }
    out($d, $code);
}

function post_only() {
    if (!isset($_SERVER['REQUEST_METHOD']) || $_SERVER['REQUEST_METHOD'] !== 'POST') {
        fail(405, 'Método no permitido.');
    }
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

function verify_admin_token($cfg) {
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

/* ---------- Verificación en dos pasos (TOTP, compatible con Google Authenticator, Authy, 2FAS...) ---------- */

function tf_path($cfg) {
    return dirname($cfg['_path']) . '/ofertas-2fa.json';
}

function tf_default() {
    return array(
        'enabled' => false,
        'secret' => '',
        'pending' => '',
        'last_step' => 0,
        'recovery' => array(),
        'fails' => 0,
        'locked_until' => 0,
        'session_until' => 0
    );
}

function tf_load($cfg) {
    $p = tf_path($cfg);
    if (@is_file($p)) {
        $j = json_decode((string) @file_get_contents($p), true);
        if (is_array($j)) {
            return array_merge(tf_default(), $j);
        }
    }
    return tf_default();
}

function tf_save($cfg, $st) {
    $p = tf_path($cfg);
    $ok = @file_put_contents($p, json_encode($st), LOCK_EX);
    if ($ok === false) {
        fail(500, 'No se pudo guardar la configuración de seguridad en el servidor (permisos de la carpeta).');
    }
    @chmod($p, 0600);
}

function b32_encode($bin) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    $len = strlen($bin);
    for ($i = 0; $i < $len; $i++) {
        $bits .= str_pad(decbin(ord($bin[$i])), 8, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 5) as $chunk) {
        if (strlen($chunk) < 5) {
            $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
        }
        $out .= $alphabet[bindec($chunk)];
    }
    return $out;
}

function b32_decode($s) {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $s = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $s));
    $bits = '';
    $len = strlen($s);
    for ($i = 0; $i < $len; $i++) {
        $pos = strpos($alphabet, $s[$i]);
        if ($pos === false) {
            return '';
        }
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $out .= chr(bindec($byte));
        }
    }
    return $out;
}

function totp_at($secretBin, $step) {
    $msg = pack('N2', 0, $step);
    $h = hash_hmac('sha1', $msg, $secretBin, true);
    $off = ord($h[19]) & 0x0f;
    $bin = ((ord($h[$off]) & 0x7f) << 24)
        | ((ord($h[$off + 1]) & 0xff) << 16)
        | ((ord($h[$off + 2]) & 0xff) << 8)
        | (ord($h[$off + 3]) & 0xff);
    return str_pad((string) ($bin % 1000000), 6, '0', STR_PAD_LEFT);
}

function totp_check($secretB32, $code, &$lastStep) {
    $key = b32_decode($secretB32);
    if ($key === '' || !preg_match('/^[0-9]{6}$/', $code)) {
        return false;
    }
    $now = (int) floor(time() / 30);
    for ($d = -1; $d <= 1; $d++) {
        $step = $now + $d;
        if ($step <= $lastStep) {
            continue;
        }
        if (hash_equals(totp_at($key, $step), $code)) {
            $lastStep = $step;
            return true;
        }
    }
    return false;
}

function tf_new_recovery() {
    $plain = array();
    $hashes = array();
    for ($i = 0; $i < 8; $i++) {
        $raw = strtoupper(bin2hex(random_bytes(5)));
        $code = substr($raw, 0, 5) . '-' . substr($raw, 5, 5);
        $plain[] = $code;
        $hashes[] = hash('sha256', str_replace('-', '', $code));
    }
    return array($plain, $hashes);
}

function tf_use_recovery(&$st, $input) {
    $norm = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $input));
    if (strlen($norm) !== 10) {
        return false;
    }
    $h = hash('sha256', $norm);
    foreach ($st['recovery'] as $i => $stored) {
        if (hash_equals($stored, $h)) {
            array_splice($st['recovery'], $i, 1);
            return true;
        }
    }
    return false;
}

function tf_assert_not_locked($st) {
    $now = time();
    if ($st['locked_until'] > $now) {
        $min = (int) ceil(($st['locked_until'] - $now) / 60);
        fail(429, 'Demasiados intentos fallidos. Espera ' . $min . ' minuto(s) e inténtalo de nuevo.', 'twofa_locked');
    }
}

function tf_register_fail(&$st) {
    $st['fails'] = (int) $st['fails'] + 1;
    if ($st['fails'] >= 5) {
        $st['locked_until'] = time() + 900;
        $st['fails'] = 0;
    }
}

/* Devuelve true si el código (TOTP de 6 dígitos o código de recuperación) es válido. Quien llama debe guardar el estado. */
function tf_check_code(&$st, $input) {
    tf_assert_not_locked($st);
    $input = trim((string) $input);
    if (preg_match('/^[0-9]{6}$/', $input)) {
        $ok = totp_check($st['secret'], $input, $st['last_step']);
    } else {
        $ok = tf_use_recovery($st, $input);
    }
    if ($ok) {
        $st['fails'] = 0;
        return true;
    }
    tf_register_fail($st);
    return false;
}

function require_second_factor($cfg) {
    $st = tf_load($cfg);
    if ($st['enabled'] && $st['session_until'] <= time()) {
        fail(403, 'Falta la verificación en dos pasos. Introduce el código de tu app de autenticación.', 'twofa_required');
    }
}

function require_admin($cfg) {
    verify_admin_token($cfg);
    require_second_factor($cfg);
}

function action_twofa_state($cfg) {
    post_only();
    verify_admin_token($cfg);
    $st = tf_load($cfg);
    out(array(
        'ok' => true,
        'enabled' => (bool) $st['enabled'],
        'session' => ($st['enabled'] && $st['session_until'] > time()),
        'until' => (int) $st['session_until'],
        'recovery_left' => count($st['recovery'])
    ));
}

function action_twofa_verify($cfg) {
    post_only();
    verify_admin_token($cfg);
    $st = tf_load($cfg);
    if (!$st['enabled']) {
        out(array('ok' => true, 'enabled' => false));
    }
    $good = tf_check_code($st, isset($_POST['code']) ? $_POST['code'] : '');
    if ($good) {
        $st['session_until'] = time() + 8 * 3600;
    }
    tf_save($cfg, $st);
    if (!$good) {
        fail(401, 'Código incorrecto. Revisa que la hora de tu teléfono sea automática y vuelve a intentarlo.', 'twofa_bad_code');
    }
    out(array('ok' => true, 'enabled' => true, 'until' => (int) $st['session_until'], 'recovery_left' => count($st['recovery'])));
}

function action_twofa_setup_start($cfg) {
    post_only();
    verify_admin_token($cfg);
    $st = tf_load($cfg);
    if ($st['enabled']) {
        fail(409, 'La verificación en dos pasos ya está activada. Desactívala primero si quieres configurarla de nuevo.', 'twofa_already');
    }
    $secret = b32_encode(random_bytes(20));
    $st['pending'] = $secret;
    tf_save($cfg, $st);
    $issuer = 'Ofertas del Día';
    $account = 'Administrador';
    $uri = 'otpauth://totp/' . rawurlencode($issuer . ':' . $account)
        . '?secret=' . $secret
        . '&issuer=' . rawurlencode($issuer)
        . '&algorithm=SHA1&digits=6&period=30';
    out(array('ok' => true, 'secret' => $secret, 'uri' => $uri));
}

function action_twofa_setup_confirm($cfg) {
    post_only();
    verify_admin_token($cfg);
    $st = tf_load($cfg);
    if ($st['enabled']) {
        fail(409, 'La verificación en dos pasos ya está activada.', 'twofa_already');
    }
    if ($st['pending'] === '') {
        fail(400, 'Primero toca «Activar» para generar la clave.', 'twofa_no_pending');
    }
    tf_assert_not_locked($st);
    $code = isset($_POST['code']) ? trim((string) $_POST['code']) : '';
    $last = 0;
    if (!totp_check($st['pending'], $code, $last)) {
        tf_register_fail($st);
        tf_save($cfg, $st);
        fail(401, 'El código no coincide. Revisa que hayas añadido la clave en tu app y que la hora del teléfono sea automática.', 'twofa_bad_code');
    }
    $rec = tf_new_recovery();
    $st['enabled'] = true;
    $st['secret'] = $st['pending'];
    $st['pending'] = '';
    $st['last_step'] = $last;
    $st['recovery'] = $rec[1];
    $st['fails'] = 0;
    $st['session_until'] = time() + 8 * 3600;
    tf_save($cfg, $st);
    out(array('ok' => true, 'recovery' => $rec[0], 'until' => (int) $st['session_until']));
}

function action_twofa_disable($cfg) {
    post_only();
    verify_admin_token($cfg);
    $st = tf_load($cfg);
    if (!$st['enabled']) {
        out(array('ok' => true, 'enabled' => false));
    }
    $good = tf_check_code($st, isset($_POST['code']) ? $_POST['code'] : '');
    if (!$good) {
        tf_save($cfg, $st);
        fail(401, 'Código incorrecto. No se desactivó.', 'twofa_bad_code');
    }
    tf_save($cfg, tf_default());
    out(array('ok' => true, 'enabled' => false));
}

function action_twofa_logout($cfg) {
    post_only();
    verify_admin_token($cfg);
    $st = tf_load($cfg);
    if ($st['enabled']) {
        $st['session_until'] = 0;
        tf_save($cfg, $st);
    }
    out(array('ok' => true));
}

/* Prueba pública y sin secretos: comprueba que el cálculo del código es correcto con los vectores oficiales (RFC 6238). */
function action_totp_selftest() {
    $key = '12345678901234567890';
    $vec = array(
        '59' => '287082',
        '1111111109' => '081804',
        '1111111111' => '050471',
        '1234567890' => '005924',
        '2000000000' => '279037',
        '20000000000' => '353130'
    );
    $res = array();
    $all = true;
    foreach ($vec as $t => $expected) {
        $got = totp_at($key, (int) floor(((int) $t) / 30));
        $res[$t] = array('esperado' => $expected, 'obtenido' => $got, 'ok' => ($got === $expected));
        if ($got !== $expected) {
            $all = false;
        }
    }
    $b32 = b32_encode($key);
    $rt = (b32_decode($b32) === $key);
    out(array(
        'ok' => ($all && $rt),
        'vectores' => $res,
        'base32' => $b32,
        'base32_ida_y_vuelta' => $rt,
        'php' => PHP_VERSION,
        'hash_hmac' => function_exists('hash_hmac'),
        'random_bytes' => function_exists('random_bytes')
    ));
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
        'url_de_archivos' => media_url($cfg),
        'dos_pasos_activado' => (bool) tf_load($cfg)['enabled'],
        'carpeta_seguridad_escribible' => @is_writable(dirname($cfg['_path']))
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
    case 'twofa_state':
        action_twofa_state($cfg);
        break;
    case 'twofa_verify':
        action_twofa_verify($cfg);
        break;
    case 'twofa_setup_start':
        action_twofa_setup_start($cfg);
        break;
    case 'twofa_setup_confirm':
        action_twofa_setup_confirm($cfg);
        break;
    case 'twofa_disable':
        action_twofa_disable($cfg);
        break;
    case 'twofa_logout':
        action_twofa_logout($cfg);
        break;
    case 'totp_selftest':
        action_totp_selftest();
        break;
    default:
        fail(400, 'Acción no válida.');
}
