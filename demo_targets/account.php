<?php require __DIR__ . '/_db.php'; $uid = $_GET['uid'] ?? '1'; ?>
<!DOCTYPE html><html><head><title>Demo Store - Account</title></head><body>
<h2>Account lookup (uid = <?php echo htmlspecialchars($uid); ?>)</h2>
<?php demo_vulnerable_query("SELECT id, username, email FROM users WHERE id = '" . $uid . "'"); ?>
</body></html>
