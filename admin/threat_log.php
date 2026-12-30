<?php
// Live Threat Ledger: everything the ML interceptor classified.
require_once __DIR__.'/../config/session.php';require_once __DIR__.'/../config/security.php';require_role('admin');
$counts=$pdo->query("SELECT attack_type,COUNT(*) n FROM threat_log GROUP BY attack_type")->fetchAll(PDO::FETCH_KEY_PAIR);
$total=array_sum($counts);
$rows=$pdo->query("SELECT t.log_id,t.`timestamp`,t.ip_address,t.source_field,t.raw_payload,t.attack_type,t.confidence,t.http_status,t.elapsed_ms,f.special_char_ratio,f.sql_keyword_count,f.html_tag_count,u.email FROM threat_log t LEFT JOIN payload_features f ON f.log_id=t.log_id LEFT JOIN users u ON u.id=t.user_id ORDER BY t.log_id DESC LIMIT 200")->fetchAll(PDO::FETCH_ASSOC);
$colors=['SQLi'=>'#c62828','XSS'=>'#e67e00','Benign'=>'#2e7d32','Error'=>'#555'];
?><!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Threat Log</title><link rel="stylesheet" href="../assets/assets/css/style.css?v=10">
<style>.stats{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:18px}.stat{flex:1;min-width:150px;padding:14px;border-radius:10px;border:1px solid rgba(127,127,127,.3)}.stat b{display:block;font-size:26px}.tl{width:100%;border-collapse:collapse;font-size:14px}.tl th,.tl td{padding:7px;border-bottom:1px solid rgba(127,127,127,.25);text-align:left;vertical-align:top}.tl code{word-break:break-all}.badge{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px}</style></head>
<body class="dashboard-page"><?php include '../includes/sidebar.php';?><main class="main-content"><header class="dashboard-header"><h1>ML Threat Log</h1></header>
<div class="stats"><div class="stat">Total intercepted requests<b><?=h($total)?></b></div><div class="stat">Blocked SQLi<b><?=h($counts['SQLi']??0)?></b></div><div class="stat">Blocked XSS<b><?=h($counts['XSS']??0)?></b></div><div class="stat">Allowed (benign)<b><?=h($counts['Benign']??0)?></b></div></div>
<section class="card"><table class="tl"><thead><tr><th>Timestamp</th><th>Source IP</th><th>User</th><th>Payload</th><th>Classification</th><th>Confidence</th><th>Status</th><th>Features (special ratio / SQL kw / HTML tags)</th></tr></thead><tbody>
<?php if(!$rows):?><tr><td colspan="8">No requests yet. Try the Payload Test-Bed.</td></tr><?php endif?>
<?php foreach($rows as $r):?><tr><td><?=h($r['timestamp'])?></td><td><?=h($r['ip_address'])?></td><td><?=h($r['email']??'—')?></td><td><code title="<?=h($r['raw_payload'])?>"><?=h(mb_strimwidth($r['raw_payload'],0,80,'…','UTF-8'))?></code></td><td><span class="badge" style="background:<?=h($colors[$r['attack_type']]??'#555')?>"><?=h($r['attack_type'])?></span></td><td><?=$r['confidence']!==null?h($r['confidence']).'%':'—'?></td><td><?=h($r['http_status'])?></td><td><?=$r['special_char_ratio']!==null?h($r['special_char_ratio'].' / '.$r['sql_keyword_count'].' / '.$r['html_tag_count']):'—'?></td></tr><?php endforeach?>
</tbody></table></section></main></body></html>
