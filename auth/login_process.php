<?php
require_once __DIR__.'/../config/db.php';require_once __DIR__.'/../config/session.php';require_once __DIR__.'/../config/security.php';
function login_fail($msg,$email=''){$_SESSION['login_error']=$msg;$_SESSION['login_email']=$email;header('Location: ../index.php');exit;}
if($_SERVER['REQUEST_METHOD']!=='POST') {header('Location: ../index.php');exit;}
$email=strtolower(trim($_POST['email']??''));$password=(string)($_POST['password']??'');if(!csrf_check($_POST['csrf_token']??''))login_fail('Invalid session token. Please try again.',$email);
$s=$pdo->prepare('SELECT *, (lock_until IS NOT NULL AND lock_until > NOW()) AS is_locked FROM users WHERE email=? LIMIT 1');$s->execute([$email]);$u=$s->fetch(PDO::FETCH_ASSOC);
if(!$u||empty($u['is_active'])||!empty($u['is_locked'])||!password_verify($password,$u['password']??'')){
 if($u&&empty($u['is_locked'])){$n=(int)$u['failed_attempts']+1;$pdo->prepare('UPDATE users SET failed_attempts=?,lock_until=IF(?,DATE_ADD(NOW(),INTERVAL 15 MINUTE),NULL) WHERE id=?')->execute([$n,$n>=5?1:0,$u['id']]);}
 audit_log($u['id']??null,'login_failed','email='.$email);login_fail('Invalid email or password.',$email);
}
$pdo->prepare('UPDATE users SET failed_attempts=0,lock_until=NULL WHERE id=?')->execute([$u['id']]);
session_regenerate_id(true);
$_SESSION['user_id']=$u['id'];
$_SESSION['full_name']=$u['full_name'];
$_SESSION['email']=$u['email'];
$_SESSION['role']=$u['role'];
$_SESSION['must_change_password']=(int)$u['must_change_password'];
audit_log($u['id'],'login_success');
header('Location: '.(!empty($u['must_change_password'])?'../change_password.php':'../'.dashboard_path_for_role($u['role'])));exit;
