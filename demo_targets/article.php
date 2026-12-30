<?php require __DIR__ . '/_db.php'; $aid = $_GET['aid'] ?? '1'; ?>
<!DOCTYPE html><html><head><title>Demo Store - Article</title></head><body>
<h2>Article (aid = <?php echo htmlspecialchars($aid); ?>)</h2>
<?php demo_vulnerable_query("SELECT id, title, body FROM articles WHERE id = '" . $aid . "'"); ?>
</body></html>
