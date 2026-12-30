<?php
// Payload Test-Bed (report Figure 10): input goes through the ML interceptor.
require_once __DIR__.'/config/session.php';require_once __DIR__.'/config/security.php';require_once __DIR__.'/includes/ml_classifier.php';
require_role(['admin','developer']);
$payload='';$result=null;$blocked=null;$msg='';
if($_SERVER['REQUEST_METHOD']==='POST'){
  $payload=(string)($_POST['payload']??'');
  if(!csrf_check($_POST['csrf_token']??''))$msg='Invalid security token. Reload the page and try again.';
  elseif(trim($payload)==='')$msg='Enter a payload to analyze.';
  else{
    $guard=ml_guard(['payload'=>$payload],(int)$_SESSION['user_id']);  // sends 403 when malicious
    if($guard['blocked'])$blocked=$guard['result'];else $result=$guard['result'];
  }
}
$show=$blocked??$result;
?><!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Payload Test-Bed</title><link rel="stylesheet" href="assets/assets/css/style.css?v=10"><link rel="stylesheet" href="assets/assets/css/scan_target.css?v=modern-3">
<style>.verdict{padding:16px 18px;border-radius:10px;margin:16px 0;font-weight:600}.verdict.ok{background:#e7f7ec;color:#14632f;border:1px solid #9bd5ad}.verdict.bad{background:#fdeaea;color:#8a1414;border:1px solid #eea3a3}.verdict small{display:block;font-weight:400;margin-top:6px}.feat{width:100%;border-collapse:collapse;font-size:14px}.feat td{padding:5px 8px;border-bottom:1px solid rgba(127,127,127,.25)}.feat td:last-child{text-align:right;font-family:monospace}textarea{width:100%;min-height:110px;font-family:monospace}</style></head>
<body class="dashboard-page"><?php include 'includes/sidebar.php';?><main class="main-content"><header class="dashboard-header"><h1>Payload Test-Bed</h1></header>
<?php if($msg):?><div class="alert error"><?=h($msg)?></div><?php endif?>
<section class="scan-form-card"><h2>Enter Test Payload / Text Input</h2>
<p>The input is sent to the Random Forest model (Python). Benign input is allowed; SQL injection or XSS is blocked with <strong>403 Forbidden</strong> and recorded in the threat log.</p>
<form method="post"><input type="hidden" name="csrf_token" value="<?=h(csrf_token())?>">
<textarea name="payload" maxlength="2000" placeholder="e.g. ' OR '1'='1   or   &lt;img src=x onerror=alert(1)&gt;   or   hello world" required><?=h($payload)?></textarea>
<button type="submit" class="btn-primary">Analyze Request</button></form>
<?php if($blocked):?>
  <?php if(isset($blocked['error'])):?>
  <div class="verdict bad">Access Denied: Status 403 Forbidden. The input could not be verified, so it was blocked (fail-secure).<small><?=h($blocked['error'])?></small></div>
  <?php else:?>
  <div class="verdict bad">Access Denied: Status 403 Forbidden. Malicious structure detected and isolated.<small>Classification: <strong><?=h($blocked['label'])?></strong> &middot; Confidence: <?=h(number_format((float)$blocked['confidence'],2))?>% &middot; Model time: <?=h($blocked['elapsed_ms'])?> ms</small></div>
  <?php endif?>
<?php elseif($result):?>
  <div class="verdict ok">Request authorized. Status: 200 OK. Parameter verified safe.<small>Model label: <?=h($result['label'])?> &middot; Confidence: <?=h(number_format((float)$result['confidence'],2))?>%<?= $result['label']!=='Benign'?' (below the '.h(ML_CONFIDENCE_THRESHOLD).'% threshold, treated as benign)':'' ?> &middot; Model time: <?=h($result['elapsed_ms'])?> ms</small></div>
<?php endif?>
<?php if($show && !empty($show['features'])):?>
<h3>Extracted features</h3><table class="feat"><?php foreach($show['features'] as $k=>$v):?><tr><td><?=h(str_replace('_',' ',$k))?></td><td><?=h(is_float($v)?round($v,3):$v)?></td></tr><?php endforeach?></table>
<?php endif?>
</section></main></body></html>
