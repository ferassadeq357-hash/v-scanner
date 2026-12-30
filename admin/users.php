<?php
require_once __DIR__.'/../config/session.php';require_once __DIR__.'/../config/security.php';require_role('admin');$message='';$createdPassword=null;$createdEmail='';
if($_SERVER['REQUEST_METHOD']==='POST'){
 if(!csrf_check($_POST['csrf_token']??''))$message='Invalid security token.';
 else{$action=$_POST['action']??'';$id=(int)($_POST['id']??0);
  if($action==='create'){$name=trim($_POST['full_name']??'');$email=strtolower(trim($_POST['email']??''));$pw=(string)($_POST['password']??'');if($name===''||!filter_var($email,FILTER_VALIDATE_EMAIL)||strlen($pw)<12)$message='Enter a valid name and email, and a temporary password of at least 12 characters.';else{try{$s=$pdo->prepare("INSERT INTO users(full_name,email,password,role,is_active,must_change_password,created_by) VALUES(?,?,?,'developer',1,1,?)");$s->execute([$name,$email,password_hash($pw,PASSWORD_DEFAULT),$_SESSION['user_id']]);audit_log($_SESSION['user_id'],'user_created','user_id='.$pdo->lastInsertId());$_SESSION['staff_created_flash']=['email'=>$email,'password'=>$pw];$_SESSION['staff_message_flash']='Staff account created. Share this temporary password securely.';header('Location: users.php');exit;}catch(Throwable $e){error_log('Staff account create failed: '.$e->getMessage());$message='Account could not be created. Check that the email is unique.';}}}
  elseif($action==='edit'){$name=trim($_POST['full_name']??'');$email=strtolower(trim($_POST['email']??''));if($id>0&&$name!==''&&filter_var($email,FILTER_VALIDATE_EMAIL))try{$s=$pdo->prepare("UPDATE users SET full_name=?,email=? WHERE id=? AND role='developer'");$s->execute([$name,$email,$id]);audit_log($_SESSION['user_id'],'user_edited','user_id='.$id);$message='Staff account updated.';}catch(Throwable $e){$message='Account details could not be updated.';}else $message='Enter a valid name and email.';}
  elseif(in_array($action,['activate','deactivate','delete'],true)){if($id===$_SESSION['user_id'])$message='You cannot deactivate or delete your own account.';else{$s=$pdo->prepare("SELECT id FROM users WHERE id=? AND role='developer'");$s->execute([$id]);if($s->fetchColumn()){if($action==='activate'||$action==='deactivate')$pdo->prepare('UPDATE users SET is_active=? WHERE id=?')->execute([$action==='activate'?1:0,$id]);else $pdo->prepare('DELETE FROM users WHERE id=?')->execute([$id]);audit_log($_SESSION['user_id'],'user_'.$action,'user_id='.$id);$message='Staff account updated.';}}}
 }
}
if(isset($_SESSION['staff_message_flash'])){$message=(string)$_SESSION['staff_message_flash'];unset($_SESSION['staff_message_flash']);}
if(isset($_SESSION['staff_created_flash'])&&is_array($_SESSION['staff_created_flash'])){$createdEmail=(string)($_SESSION['staff_created_flash']['email']??'');$createdPassword=(string)($_SESSION['staff_created_flash']['password']??'');unset($_SESSION['staff_created_flash']);}
$users=$pdo->query("SELECT id,full_name,email,role,is_active,created_at FROM users WHERE role='developer' ORDER BY created_at DESC")->fetchAll(PDO::FETCH_ASSOC);
?><!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Manage Staff</title>
    <link rel="stylesheet" href="../assets/assets/css/style.css?v=10">
    <link rel="stylesheet" href="../assets/assets/css/users.css?v=3">
</head>
<body class="dashboard-page users-admin-page">
<?php include '../includes/sidebar.php'; ?>
<main class="main-content">
    <header class="users-page-header">
        <div>
            <span class="users-eyebrow">ADMINISTRATION</span>
            <h1>Manage Staff</h1>
            <p>Create staff accounts and manage access to the scanner.</p>
        </div>
        <div class="users-total"><strong><?=count($users)?></strong><span>staff accounts</span></div>
    </header>

    <?php if($message): ?><div class="alert success"><?=h($message)?></div><?php endif; ?>

    <?php if($createdPassword !== null && $createdPassword !== ''): ?>
        <section class="staff-temp-reveal" aria-live="polite">
            <div class="staff-temp-reveal-copy">
                <span class="staff-temp-eyebrow">ONE-TIME PASSWORD</span>
                <h2>Temporary password ready</h2>
                <p>Share this with <strong><?=h($createdEmail)?></strong>. It will not be shown again, and they must change it after signing in.</p>
                <code id="created-temp-password"><?=h($createdPassword)?></code>
            </div>
            <button class="users-btn users-btn-copy" type="button" data-copy-temporary-password>Copy password</button>
        </section>
    <?php endif; ?>

    <section class="users-panel users-create-panel">
        <div class="users-panel-heading">
            <div class="users-section-icon" aria-hidden="true">+</div>
            <div><h2>Create staff account</h2><p>New staff will be asked to change their temporary password.</p></div>
        </div>
        <form class="users-create-form" method="post">
            <input type="hidden" name="csrf_token" value="<?=h(csrf_token())?>">
            <input type="hidden" name="action" value="create">
            <label><span>Full name</span><input name="full_name" placeholder="e.g. Alex Morgan" autocomplete="name" required></label>
            <label><span>Email address</span><input type="email" name="email" placeholder="name@example.com" autocomplete="email" required></label>
            <label><span>Temporary password</span><span class="staff-password-field"><input id="staff-temp-password" type="password" name="password" minlength="12" placeholder="At least 12 characters" autocomplete="new-password" data-no-visibility required><button class="staff-password-toggle" type="button" data-toggle-staff-password aria-label="Show password" aria-pressed="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18M10.6 5.2A10.8 10.8 0 0 1 12 5c6.4 0 10 7 10 7a15 15 0 0 1-3.1 3.8M6.2 6.2C3.5 8.1 2 12 2 12s3.6 7 10 7a10 10 0 0 0 3.5-.6"/></svg></button></span></label>
            <button class="users-btn users-btn-primary" type="submit">Create account <span aria-hidden="true">→</span></button>
        </form>
    </section>

    <section class="users-panel users-list-panel">
        <div class="users-panel-heading users-list-heading">
            <div><h2>Staff accounts</h2><p>Update account details or change access status.</p></div>
        </div>
        <div class="users-table-wrap">
            <table class="users-table">
                <thead><tr><th>Staff member</th><th>Account details</th><th>Status</th><th>Access</th></tr></thead>
                <tbody>
                <?php if (!$users): ?>
                    <tr><td colspan="4" class="users-empty">No staff accounts yet. Create the first account above.</td></tr>
                <?php else: foreach($users as $u): ?>
                    <tr>
                        <td><div class="users-person"><span class="users-avatar" aria-hidden="true"><?=h(mb_strtoupper(mb_substr($u['full_name'],0,1)))?></span><strong><?=h($u['full_name'])?></strong></div></td>
                        <td>
                            <form class="users-edit-form" method="post">
                                <input type="hidden" name="csrf_token" value="<?=h(csrf_token())?>">
                                <input type="hidden" name="id" value="<?=$u['id']?>">
                                <input type="hidden" name="action" value="edit">
                                <label><span class="sr-only">Full name</span><input name="full_name" value="<?=h($u['full_name'])?>" aria-label="Full name for <?=h($u['email'])?>" required></label>
                                <label><span class="sr-only">Email address</span><input type="email" name="email" value="<?=h($u['email'])?>" aria-label="Email for <?=h($u['full_name'])?>" required></label>
                                <button class="users-btn users-btn-save" type="submit">Save</button>
                            </form>
                        </td>
                        <td><span class="users-status <?=$u['is_active'] ? 'is-active' : 'is-inactive'?>"><i></i><?=$u['is_active']?'Active':'Inactive'?></span></td>
                        <td>
                            <div class="users-access-actions">
                                <?php $accessAction=$u['is_active']?'deactivate':'activate'; $accessLabel=$u['is_active']?'Deactivate':'Activate'; ?>
                                <form method="post">
                                    <input type="hidden" name="csrf_token" value="<?=h(csrf_token())?>">
                                    <input type="hidden" name="id" value="<?=$u['id']?>">
                                    <input type="hidden" name="action" value="<?=$accessAction?>">
                                    <button class="users-btn <?=$u['is_active']?'users-btn-muted':'users-btn-activate'?>" type="submit"><?=$accessLabel?></button>
                                </form>
                                <form method="post">
                                    <input type="hidden" name="csrf_token" value="<?=h(csrf_token())?>">
                                    <input type="hidden" name="id" value="<?=$u['id']?>">
                                    <input type="hidden" name="action" value="delete">
                                    <button class="users-btn users-btn-danger" type="submit">Delete</button>
                                </form>
                            </div>
                        </td>
                    </tr>
                <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>
<script src="../assets/js/copy_temporary_password.js?v=2" defer></script>
</body>
</html>
