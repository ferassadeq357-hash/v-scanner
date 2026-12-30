<?php

// Auto-detects the environment so the same file works locally and on the VPS:
//  - Local (Windows / XAMPP): username "root", empty password.
//  - Server (Linux / VPS):    username "vscanner_user"; password from the
//    VSCANNER_DB_PASS environment variable (set it on the server, never hard-code it).
$onServer = DIRECTORY_SEPARATOR === '/';
$host     = getenv('VSCANNER_DB_HOST') ?: "localhost";
$dbname   = getenv('VSCANNER_DB_NAME') ?: "vscanner";
$username = getenv('VSCANNER_DB_USER') ?: ($onServer ? "vscanner_user" : "root");
$password = getenv('VSCANNER_DB_PASS') ?: ($onServer ? "" : "");

try {

    $pdo = new PDO(
        "mysql:host=$host;dbname=$dbname;charset=utf8mb4",
        $username,
        $password
    );

    $pdo->setAttribute(
        PDO::ATTR_ERRMODE,
        PDO::ERRMODE_EXCEPTION
    );

} catch(PDOException $e){
    error_log('Database connection failed: '.$e->getMessage());
    http_response_code(500);
    die('The service is temporarily unavailable.');

}
