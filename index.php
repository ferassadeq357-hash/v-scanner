<?php
require_once "config/session.php";

$login_error = $_SESSION['login_error'] ?? '';
$login_email = $_SESSION['login_email'] ?? '';
unset($_SESSION['login_error']);
unset($_SESSION['login_email']);
?>

<!DOCTYPE html>
<html lang="en">

<head>

<title>Login</title>

<link rel="stylesheet" href="assets/assets/css/style.css?v=11">

</head>

<body class="login-page">

<div class="container">

<div class="card">

<img class="login-card-logo" src="assets/uthm-logo-2026.png?v=1" alt="UTHM — Universiti Tun Hussein Onn Malaysia" decoding="async">
  
<h1>Vulnerability Scanner</h1>

<p>Secure Authentication Portal</p>


<?php if ($login_error): ?>
<div class="alert error">
<?php echo htmlspecialchars($login_error); ?>
</div>
<?php endif; ?>

<form action="auth/login_process.php"
method="POST">

<input
type="hidden"
name="csrf_token"
value="<?php echo htmlspecialchars(csrf_token()); ?>">

<input
type="email"
name="email"
value="<?php echo htmlspecialchars($login_email); ?>"
placeholder="Email Address"
required>

<input
type="password"
name="password"
id="login-password"
placeholder="Password"
required>

<button type="submit">

Sign In

</button>

</form>

</div>

</div>

<script src="assets/js/password_visibility.js?v=5" defer></script>
<script src="assets/js/theme.js?v=2" defer></script>
</body>

</html>
