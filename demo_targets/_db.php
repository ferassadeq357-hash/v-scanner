<?php
/**
 * Shared SQLite bootstrap for the V-Scanner demo SQLi targets.
 * Intentionally vulnerable (error-based SQL injection) for AUTHORIZED
 * educational scanner demonstrations only. Served locally via Apache.
 */
function demo_db(): PDO {
    $file = __DIR__ . '/demo_store.sqlite';
    $fresh = !is_file($file);
    $pdo = new PDO('sqlite:' . $file);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    if ($fresh) {
        $pdo->exec('CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT, category TEXT)');
        $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT)');
        $pdo->exec('CREATE TABLE articles (id INTEGER PRIMARY KEY, title TEXT, body TEXT)');
        $pdo->exec('CREATE TABLE orders (id INTEGER PRIMARY KEY, product TEXT, total TEXT)');
        $pdo->exec("INSERT INTO products (name,price,category) VALUES ('Laptop','3200','electronics'),('Headphones','450','audio'),('Keyboard','180','accessories')");
        $pdo->exec("INSERT INTO users (username,email) VALUES ('admin','admin@example.com'),('sara','sara@example.com')");
        $pdo->exec("INSERT INTO articles (title,body) VALUES ('Welcome','First post'),('Security','Stay safe')");
        $pdo->exec("INSERT INTO orders (product,total) VALUES ('Laptop','3200'),('Keyboard','180')");
    }
    return $pdo;
}

/** Run a deliberately-unparameterised query and render rows or the raw DB error. */
function demo_vulnerable_query(string $sql): void {
    try {
        $pdo = demo_db();
        $rows = $pdo->query($sql)->fetchAll(PDO::FETCH_ASSOC);
        if (!$rows) { echo "<p>No results.</p>"; return; }
        echo "<table border='1' cellpadding='6'>";
        foreach ($rows as $r) {
            echo "<tr>";
            foreach ($r as $v) echo "<td>" . htmlspecialchars((string)$v) . "</td>";
            echo "</tr>";
        }
        echo "</table>";
    } catch (PDOException $e) {
        // Error-based SQL injection: the raw database error is reflected.
        echo "<p style='color:#b00'>Database error: " . $e->getMessage() . "</p>";
    }
}
