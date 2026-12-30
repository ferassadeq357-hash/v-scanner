<?php require __DIR__ . '/_db.php'; $oid = $_GET['oid'] ?? '1'; ?>
<!DOCTYPE html><html><head><title>Demo Store - Order</title></head><body>
<h2>Order status (oid = <?php echo htmlspecialchars($oid); ?>)</h2>
<?php demo_vulnerable_query("SELECT id, product, total FROM orders WHERE id = '" . $oid . "'"); ?>
</body></html>
