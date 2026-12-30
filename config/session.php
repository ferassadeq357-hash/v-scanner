<?php
$https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
ini_set('session.cookie_httponly', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.use_strict_mode', '1');
session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>$https,'httponly'=>true,'samesite'=>'Strict']);
if (session_status() !== PHP_SESSION_ACTIVE) session_start();
if (!isset($_SESSION['last_activity'])) $_SESSION['last_activity'] = time();
if (time() - (int)$_SESSION['last_activity'] > 1800) { $_SESSION=[]; session_regenerate_id(true); }
$_SESSION['last_activity'] = time();
$cspNonce = base64_encode(random_bytes(18));
if (!headers_sent()) {
    header('X-Frame-Options: DENY'); header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header("Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'nonce-{$cspNonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
}
function csrf_token(){ if(empty($_SESSION['csrf_token'])) $_SESSION['csrf_token']=bin2hex(random_bytes(32)); return $_SESSION['csrf_token']; }
function csrf_check($token){ return is_string($token)&&isset($_SESSION['csrf_token'])&&hash_equals($_SESSION['csrf_token'],$token); }
function require_authentication(){ if(empty($_SESSION['user_id'])||empty($_SESSION['role'])){header('Location: /FYP1/index.php');exit;} if(!empty($_SESSION['must_change_password']) && basename($_SERVER['PHP_SELF'])!=='change_password.php'){ $base= str_contains($_SERVER['PHP_SELF'],'/admin/')||str_contains($_SERVER['PHP_SELF'],'/developer/')||str_contains($_SERVER['PHP_SELF'],'/User/')?'../':''; header('Location: '.$base.'change_password.php');exit; } }
function require_role($roles){ require_authentication(); if(!in_array($_SESSION['role'],(array)$roles,true)){http_response_code(403);exit('Forbidden');} }
function dashboard_path_for_role($role){ return $role==='admin'?'admin/dashboard.php':'dashboard.php'; }
