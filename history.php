<?php
require_once __DIR__.'/config/session.php';require_once __DIR__.'/config/security.php';require_role(['admin','developer']);
$admin=$_SESSION['role']==='admin';$scope=($_GET['scope']??'')==='staff'?'staff':'all';$conds=[];$args=[];if(!$admin){$conds[]='user_id=?';$args[]=$_SESSION['user_id'];}elseif($scope==='staff'){$conds[]="user_id IN (SELECT id FROM users WHERE role='developer')";}foreach(['status'=>'status','type'=>'scan_type'] as $f=>$col){if(!empty($_GET[$f])){$conds[]="$col=?";$args[]=$_GET[$f];}}$where=$conds?' WHERE '.implode(' AND ',$conds):'';
$a=$pdo->prepare("SELECT 'url' kind,id,user_id,target_name name,scan_type type,scan_depth depth,status,created_at FROM scan_targets$where");$a->execute($args);$url=$a->fetchAll(PDO::FETCH_ASSOC);$b=$pdo->prepare("SELECT 'code' kind,id,user_id,scan_name name,scan_type type,'—' depth,status,created_at FROM code_scans$where");$b->execute($args);$rows=array_merge($url,$b->fetchAll(PDO::FETCH_ASSOC));
foreach($rows as &$r){$fk=$r['kind']==='url'?'scan_target_id':'code_scan_id';$s=$pdo->prepare("SELECT COUNT(*) FROM scan_findings WHERE $fk=?");$s->execute([$r['id']]);$r['findings']=(int)$s->fetchColumn();$s=$pdo->prepare('SELECT email FROM users WHERE id=?');$s->execute([$r['user_id']]);$r['email']=$s->fetchColumn();}unset($r);
$search=strtolower(trim($_GET['search']??''));$staff=(int)($_GET['staff']??0);$from=$_GET['from']??'';$to=$_GET['to']??'';$rows=array_values(array_filter($rows,function($r)use($search,$staff,$from,$to,$admin){if($search!==''&&!str_contains(strtolower($r['name'].' '.$r['email']),$search))return false;if($admin&&$staff>0&&(int)$r['user_id']!==$staff)return false;if($from!==''&&substr($r['created_at'],0,10)<$from)return false;if($to!==''&&substr($r['created_at'],0,10)>$to)return false;return true;}));usort($rows,fn($x,$y)=>strcmp($y['created_at'],$x['created_at']));$rows=array_slice($rows,0,200);
if(($_GET['export']??'')==='csv'){header('Content-Type: text/csv; charset=utf-8');header('Content-Disposition: attachment; filename="scan-history.csv"');$out=fopen('php://output','w');fputcsv($out,['Kind','Name','Type','Depth','Status','Findings','Date','Staff email']);foreach($rows as $r)fputcsv($out,[$r['kind'],$r['name'],$r['type'],$r['depth'],$r['status'],$r['findings'],$r['created_at'],$r['email']]);fclose($out);exit;}
$staffList=$admin?$pdo->query("SELECT id,email FROM users WHERE role='developer' ORDER BY email")->fetchAll(PDO::FETCH_ASSOC):[];
?><!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Scan History</title>
    <link rel="stylesheet" href="assets/assets/css/style.css?v=10">
    <link rel="stylesheet" href="assets/assets/css/history.css?v=2">
</head>
<body class="dashboard-page history-page">
<?php include 'includes/sidebar.php'; ?>
<main class="main-content">
    <header class="history-header">
        <div>
            <span class="history-eyebrow">ACTIVITY</span>
            <h1>Scan History</h1>
            <p><?=$admin?'Review administrator and staff scans, filter by staff member, and open reports.':'Review your past scans, check findings, and download your records.'?></p>
        </div>
        <span class="history-count"><?=count($rows)?> <span>scans</span></span>
    </header>

    <section class="history-panel">
        <form class="history-filters" method="get">
            <?php if($admin): ?>
                <label>
                    <span>Scan scope</span>
                    <select name="scope">
                        <option value="all" <?=$scope==='all'?'selected':''?>>All scans</option>
                        <option value="staff" <?=$scope==='staff'?'selected':''?>>Staff scans</option>
                    </select>
                </label>
            <?php endif; ?>
            <label class="history-search">
                <span>Search</span>
                <input name="search" placeholder="Search name or email" value="<?=h($search)?>">
            </label>
            <label>
                <span>Status</span>
                <select name="status">
                    <option value="">All statuses</option>
                    <?php foreach(['pending','in_progress','completed','failed'] as $v): ?>
                        <option value="<?=h($v)?>" <?=($_GET['status']??'')===$v?'selected':''?>><?=h(ucwords(str_replace('_',' ',$v)))?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>
                <span>Scan type</span>
                <select name="type">
                    <option value="">All types</option>
                    <?php foreach(['full','sql_injection','xss'] as $v): ?>
                        <option value="<?=h($v)?>" <?=($_GET['type']??'')===$v?'selected':''?>><?=h(ucwords(str_replace('_',' ',$v)))?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>
                <span>From</span>
                <input type="date" name="from" value="<?=h($from)?>">
            </label>
            <label>
                <span>To</span>
                <input type="date" name="to" value="<?=h($to)?>">
            </label>
            <?php if($admin): ?>
                <label>
                    <span>Staff member</span>
                    <select name="staff">
                        <option value="0">All staff</option>
                        <?php foreach($staffList as $person): ?>
                            <option value="<?=$person['id']?>" <?=((int)($_GET['staff']??0)===(int)$person['id'])?'selected':''?>><?=h($person['email'])?></option>
                        <?php endforeach; ?>
                    </select>
                </label>
            <?php endif; ?>
            <div class="history-filter-actions">
                <button class="history-btn history-btn-primary" type="submit">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5h16l-6.5 7.5V19l-3 1v-7.5L4 5Z"/></svg>
                    Apply filters
                </button>
                <a class="history-btn history-btn-secondary" href="history.php?<?=h(http_build_query(array_merge($_GET,['export'=>'csv'])))?>">
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v12m0 0 4-4m-4 4-4-4M5 16v4h14v-4"/></svg>
                    Download CSV
                </a>
            </div>
        </form>

        <div class="history-table-heading">
            <div><h2>Recent scans</h2><p>Showing up to 200 most recent records</p></div>
        </div>
        <div class="history-table-wrap">
            <table class="history-table">
                <thead><tr><th>Name</th><th>Type</th><th>Depth</th><th>Status</th><th>Findings</th><th>Date</th><?php if($admin): ?><th>Staff email</th><?php endif; ?><th>Report</th></tr></thead>
                <tbody>
                <?php if (!$rows): ?>
                    <tr><td class="history-empty" colspan="<?=$admin ? 8 : 7?>">No scans match these filters.</td></tr>
                <?php else: foreach($rows as $r): ?>
                    <tr>
                        <td class="history-name"><?=h($r['name'])?></td>
                        <td><span class="history-type"><?=h(ucwords(str_replace('_',' ',$r['type'])))?></span></td>
                        <td><?=h($r['depth'])?></td>
                        <td><span class="history-status status-<?=h($r['status'])?>"><?=h(ucwords(str_replace('_',' ',$r['status'])))?></span></td>
                        <td><span class="history-findings"><?=$r['findings']?></span></td>
                        <td class="history-date"><?=h(date('M j, Y · H:i', strtotime($r['created_at'])))?></td>
                        <?php if($admin): ?><td><?=h($r['email'])?></td><?php endif; ?>
                        <td><a class="history-report-btn" href="report.php?kind=<?=h($r['kind'])?>&amp;id=<?=$r['id']?>">Open report <span aria-hidden="true">↗</span></a></td>
                    </tr>
                <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
    </section>
</main>
</body>
</html>
