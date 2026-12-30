<?php
if(PHP_SAPI!=='cli'){http_response_code(404);exit;}
require_once __DIR__.'/../config/db.php';
if($argc<3){fwrite(STDERR,"Usage: php database/seed_admin.php \"Full Name\" email@example.test\n");exit(2);}
$name=trim($argv[1]);$email=strtolower(trim($argv[2]));if($name===''||!filter_var($email,FILTER_VALIDATE_EMAIL)){fwrite(STDERR,"Invalid name or email.\n");exit(2);}
$check=$pdo->prepare('SELECT id FROM users WHERE email=?');$check->execute([$email]);if($check->fetchColumn()){fwrite(STDERR,"Email already exists.\n");exit(1);}
$temporary=bin2hex(random_bytes(12)).'A!';$s=$pdo->prepare("INSERT INTO users(full_name,email,password,role,is_active,must_change_password) VALUES(?,?,?,'admin',1,1)");$s->execute([$name,$email,password_hash($temporary,PASSWORD_DEFAULT)]);fwrite(STDOUT,"Admin created. Temporary password (show once): $temporary\n");
