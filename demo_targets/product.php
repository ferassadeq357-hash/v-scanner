<?php require __DIR__ . '/_db.php'; $id = $_GET['id'] ?? '1'; ?>
<!DOCTYPE html><html><head><title>Demo Store - Product</title></head><body>
<h2>Product details (id = <?php echo htmlspecialchars($id); ?>)</h2>
<?php demo_vulnerable_query("SELECT id, name, price FROM products WHERE id = '" . $id . "'"); ?>
</body></html>
