<?php require __DIR__ . '/_db.php'; $cat = $_GET['cat'] ?? 'electronics'; ?>
<!DOCTYPE html><html><head><title>Demo Store - Category</title></head><body>
<h2>Products in category (cat = <?php echo htmlspecialchars($cat); ?>)</h2>
<?php demo_vulnerable_query("SELECT id, name, category FROM products WHERE category = '" . $cat . "'"); ?>
</body></html>
