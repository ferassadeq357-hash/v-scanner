<?php
require_once __DIR__.'/../config/security.php';
require_once __DIR__.'/ml_classifier.php';
/** Text sent to the Random Forest: for XSS the reflected part of the response, for SQLi the probe. */
function scanner_ml_input(string $type,string $payload,string $body): string { if($type!=='xss')return $payload; $pos=strpos($body,$payload); if($pos===false)return $payload; $start=max(0,$pos-80); return substr($body,$start,strlen($payload)+160); }
/** Verify one rule-based finding with the model; returns [severity, ml_label, ml_confidence, note]. */
function scanner_ml_verify(string $type,string $ruleSeverity,string $text): array { $r=ml_classify($text); if(isset($r['error']))return [$ruleSeverity,'Error',null,'ML check failed: '.$r['error']]; $expected=$type==='xss'?'XSS':'SQLi'; $confirmed=$r['label']===$expected&&$r['confidence']>=ML_CONFIDENCE_THRESHOLD; return [$confirmed?$ruleSeverity:'medium',$r['label'],$r['confidence'],$confirmed?'Confirmed by Random Forest':'Not confirmed by Random Forest; review manually']; }
function scanner_ip_is_lab_private(string $ip): bool {
    if (!filter_var($ip, FILTER_VALIDATE_IP)) return false;
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $bytes = unpack('C4', inet_pton($ip));
        $a = $bytes[1]; $b = $bytes[2];
        return $a === 10 || ($a === 172 && $b >= 16 && $b <= 31) ||
            ($a === 192 && $b === 168) || $a === 127;
    }
    if ($ip === '::1') return true;
    $bytes = inet_pton($ip);
    return (ord($bytes[0]) & 0xfe) === 0xfc; // IPv6 unique-local fc00::/7
}
function scanner_ip_allowed($host, $lab) {
    $ips = [];
    if (filter_var($host, FILTER_VALIDATE_IP)) $ips[] = $host;
    else {
        $records = dns_get_record($host, DNS_A | DNS_AAAA);
        foreach ($records ?: [] as $record) {
            if (isset($record['ip'])) $ips[] = $record['ip'];
            if (isset($record['ipv6'])) $ips[] = $record['ipv6'];
        }
        if (!$ips) { $resolved = gethostbyname($host); if ($resolved !== $host && filter_var($resolved, FILTER_VALIDATE_IP)) $ips[] = $resolved; }
    }
    if (!$ips) return false;
    foreach (array_unique($ips) as $ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) continue;
        if ($lab && scanner_ip_is_lab_private($ip)) continue;
        return false;
    }
    return true;
}
function scanner_fetch($url,$data=null,$method='GET'){global $scanner_last_request;if(isset($scanner_last_request)){$delay=0.2-(microtime(true)-$scanner_last_request);if($delay>0)usleep((int)($delay*1000000));}$scanner_last_request=microtime(true);$ch=curl_init($url);$opts=[CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>5,CURLOPT_TIMEOUT=>12,CURLOPT_USERAGENT=>'FYP-Vulnerability-Scanner/1.0 (authorized security testing)',CURLOPT_MAXREDIRS=>0,CURLOPT_PROTOCOLS=>CURLPROTO_HTTP|CURLPROTO_HTTPS];if($method==='POST'){ $opts[CURLOPT_POST]=true;$opts[CURLOPT_POSTFIELDS]=$data;}curl_setopt_array($ch,$opts);$body=curl_exec($ch);$info=curl_getinfo($ch);curl_close($ch);return [is_string($body)?$body:'',$info];}
function scanner_dataset_payloads(): array {
    static $payloads = null;
    if ($payloads !== null) return $payloads;
    $path = __DIR__ . '/../datasets/url_scan_payloads.json';
    $data = is_file($path) ? json_decode((string)file_get_contents($path), true) : null;
    $payloads = is_array($data) ? $data : ['sqli' => [], 'xss' => []];
    return $payloads;
}
function run_url_scan(array $scan): array {global $pdo;$lab=lab_mode_enabled() && (($scan["scan_owner_role"] ?? "") === "admin");$start=$scan['target_url'];$p=parse_url($start);if(!$p||empty($p['host'])||!in_array($p['scheme']??'', ['http','https'],true)||!scanner_ip_allowed($p['host'],$lab))throw new RuntimeException('Target resolves to a private or unavailable address.');$limits=['basic'=>[1,10],'medium'=>[2,50],'deep'=>[3,150]];$depthLimit=$limits[$scan['scan_depth']][0]??1;$max=$limits[$scan['scan_depth']][1]??10;$queue=[[$start,0]];$seen=[];$forms=[];$req=0;$findings=[];$host=strtolower($p['host']);$last=0;
 while($queue&&count($seen)<$max&&$req<300){[$url,$depth]=array_shift($queue);if(isset($seen[$url]))continue;$up=parse_url($url);if(strtolower($up['host']??'')!==$host||!scanner_ip_allowed($host,$lab))continue;$seen[$url]=1;$wait=200000-(microtime(true)-$last)*1000000;if($wait>0)usleep((int)$wait);[$html,$info]=scanner_fetch($url);$last=microtime(true);$req++;if(!$html||($info['http_code']??0)>=400)continue;
  if(class_exists('DOMDocument')){$doc=new DOMDocument();libxml_use_internal_errors(true);$doc->loadHTML($html);libxml_clear_errors();foreach($doc->getElementsByTagName('a') as $a){$href=$a->getAttribute('href');if($href==='')continue;$next=html_entity_decode($href);if(str_starts_with($next,'/'))$next=($p['scheme'].'://'.$host).$next;elseif(!preg_match('#^https?://#i',$next))$next=rtrim(dirname($url),'/').'/'.$next;if(parse_url($next,PHP_URL_HOST)===$host&&$depth<$depthLimit)$queue[]=[$next,$depth+1];}foreach($doc->getElementsByTagName('form') as $form){$action=$form->getAttribute('action')?:$url;$action=str_starts_with($action,'/')?$p['scheme'].'://'.$host.$action:$action;$method=strtoupper($form->getAttribute('method')?:'GET');$fields=[];foreach($form->getElementsByTagName('input') as $el){$n=$el->getAttribute('name');if($n!=='')$fields[$n]=$el->getAttribute('value');}foreach($form->getElementsByTagName('textarea') as $el){$n=$el->getAttribute('name');if($n!=='')$fields[$n]=$el->textContent;}foreach($form->getElementsByTagName('select') as $el){$n=$el->getAttribute('name');if($n!=='')$fields[$n]='1';}if($fields)$forms[]=[$action,$method,$fields];}}
  parse_str($up['query']??'',$query);foreach($query as $key=>$value){if(!is_scalar($value))continue;$base=$query;$datasetPayloads=scanner_dataset_payloads();$payloadTests=[];if(in_array($scan['scan_type'],['full','sql_injection'],true))foreach(array_slice($datasetPayloads['sqli']??[],0,3) as $example)$payloadTests[]=['sqli',$example['payload']??''];if(in_array($scan['scan_type'],['full','xss'],true))foreach(array_slice($datasetPayloads['xss']??[],0,2) as $example)$payloadTests[]=['xss','vscan'.bin2hex(random_bytes(6)).($example['payload']??'')];foreach($payloadTests as [$type,$payload]){if($req>=300)break;$probe=$base;$probe[$key]=$payload;$test=$up['scheme'].'://'.$up['host'].(isset($up['port'])?':'.$up['port']:'').($up['path']??'/').'?'.http_build_query($probe);if(!scanner_ip_allowed($host,$lab))continue;[$body,$meta]=scanner_fetch($test);$req++;if($type==='sqli'&&preg_match('/SQL syntax.*MySQL|MariaDB server|PostgreSQL.*ERROR|SQLSTATE\[|SQLite.*error|ORA-\d+|Microsoft SQL Server/i',$body))$findings[]=['sqli','high',$url,$key,$payload,'Database error signature in response','error-based','Use parameterized queries; do not concatenate input into SQL.',scanner_ml_input('sqli',$payload,$body)];if($type==='xss'&&str_contains($body,$payload))$findings[]=['xss','high',$url,$key,$payload,'Unique marker and payload reflected in response','reflected HTML; verify context','Encode output for its HTML context; avoid unsafe sinks.',scanner_ml_input('xss',$payload,$body)];}}
 }
 foreach($forms as [$action,$method,$fields]){
  if($req>=300)break;
  if(!in_array($scan['scan_type'],['full','sql_injection','xss'],true)||strtoupper($method)!=='GET')continue;
  $actionHost=parse_url($action,PHP_URL_HOST);
  if($actionHost&&strtolower($actionHost)!==$host)continue;
  $datasetPayloads=scanner_dataset_payloads();
  $formTests=[];
  if(in_array($scan['scan_type'],['full','sql_injection'],true))foreach(array_slice($datasetPayloads['sqli']??[],0,1) as $example)$formTests[]=['sqli',$example['payload']??''];
  if(in_array($scan['scan_type'],['full','xss'],true))foreach(array_slice($datasetPayloads['xss']??[],0,1) as $example)$formTests[]=['xss','vscan'.bin2hex(random_bytes(6)).($example['payload']??'')];
  foreach(array_keys($fields) as $key){
   foreach($formTests as [$type,$payload]){
    if($req>=300)break 2;
    $values=$fields;$values[$key]=$payload;$test=$action.(str_contains($action,'?')?'&':'?').http_build_query($values);
    [$body]=scanner_fetch($test);$req++;
    if($type==='xss'&&str_contains($body,$payload))$findings[]=['xss','high',$action,$key,$payload,'Unique marker and dataset payload reflected','form reflection','Apply context-aware output encoding.',scanner_ml_input('xss',$payload,$body)];
    if($type==='sqli'&&preg_match('/SQL syntax.*MySQL|MariaDB server|PostgreSQL.*ERROR|SQLSTATE\\[|SQLite.*error|ORA-\\d+|Microsoft SQL Server/i',$body))$findings[]=['sqli','high',$action,$key,$payload,'Database error signature in response','dataset form probe','Use parameterized queries; do not concatenate input into SQL.',scanner_ml_input('sqli',$payload,$body)];
   }
  }
 } foreach($findings as $f){[$severity,$mlLabel,$mlConf,$note]=scanner_ml_verify($f[0],$f[1],$f[8]);$s=$pdo->prepare('INSERT INTO scan_findings(scan_target_id,vuln_type,severity,url_or_file,parameter_or_line,payload_or_snippet,evidence,context,recommendation,ml_label,ml_confidence,rule_severity) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)');$s->execute([$scan['id'],$f[0],$severity,$f[2],$f[3],$f[4],$f[5],substr($f[6].' | '.$note,0,255),$f[7],$mlLabel,$mlConf,$f[1]]);}return ['pages'=>count($seen),'requests'=>$req];}
