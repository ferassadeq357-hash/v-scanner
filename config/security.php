<?php
require_once __DIR__.'/db.php';
function h($value){return htmlspecialchars((string)$value, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8');}
function client_ip(){return substr((string)($_SERVER['REMOTE_ADDR']??''),0,45);}
function audit_log($userId,$action,$details=''){global $pdo; try{$s=$pdo->prepare('INSERT INTO audit_log(user_id,action,details,ip) VALUES(?,?,?,?)');$s->execute([$userId,$action,$details,client_ip()]);}catch(Throwable $e){error_log('Audit log failed: '.$e->getMessage());}}
function ensure_upload_dir(){ $dir=dirname(__DIR__,3).DIRECTORY_SEPARATOR.'vscanner_uploads'; if(!is_dir($dir)&&!mkdir($dir,0700,true)&&!is_dir($dir)) throw new RuntimeException('Upload storage unavailable'); return $dir; }
function lab_mode_enabled(){global $pdo; $s=$pdo->query("SELECT `value` FROM settings WHERE `key`='lab_mode'"); return $s->fetchColumn()==='1';}
