<?php
function analyze_source_file(string $path,string $display): array {
 $src=file_get_contents($path); if($src===false)return [];$ext=strtolower(pathinfo($path,PATHINFO_EXTENSION));$out=[];$lines=preg_split('/\R/',$src);
 $add=function($line,$type,$rule,$explain,$fix,$severity='high')use(&$out,$lines,$display){$out[]=['file'=>$display,'line'=>$line,'type'=>$type,'rule'=>$rule,'severity'=>$severity,'snippet'=>substr(trim($lines[$line-1]??''),0,1000),'explanation'=>$explain,'fix'=>$fix];};
 if($ext==='php'){
  $tokens=token_get_all($src);$line=1;$taint=[];$prev='';
  foreach($tokens as $i=>$t){if(is_array($t)){[$id,$text,$ln]=$t;$line=$ln;if($id===T_VARIABLE&&preg_match('/^\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)$/',$text))$taint[$text]=true;
   if($id===T_ECHO||$id===T_PRINT){$chunk='';for($j=$i+1;$j<count($tokens)&&$j<$i+12;$j++){ $q=$tokens[$j];$chunk.=is_array($q)?$q[1]:$q;if($q===';'||$q===')')break;} if(preg_match('/\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|\$[a-zA-Z_][\w]*/',$chunk)&&!preg_match('/htmlspecialchars|htmlentities|intval|json_encode|filter_var/',$chunk))$add($line,'xss','PHP-XSS-ECHO','User controlled data may be written into HTML without context appropriate encoding.','echo htmlspecialchars($value, ENT_QUOTES, "UTF-8");'); }
   if($id===T_STRING&&preg_match('/^(mysqli_query|mysql_query|pg_query)$/i',$text)){ $near='';for($j=$i;$j<min(count($tokens),$i+15);$j++)$near.=is_array($tokens[$j])?$tokens[$j][1]:$tokens[$j];if(str_contains($near,'.')||preg_match('/\$_(GET|POST|REQUEST)/',$near))$add($line,'sqli','PHP-SQLI-QUERY','Potential user input reaches a SQL query.','Use a prepared statement with bound parameters.'); }
  }}
  foreach($lines as $n=>$lineText){if(preg_match('/->\s*(query|exec)\s*\(|\b(PDO::query|pg_query|mysqli_query)\s*\(/i',$lineText)&&preg_match('/\.|\$_(GET|POST|REQUEST)|\$[a-zA-Z_]\w*/',$lineText))$add($n+1,'sqli','PHP-SQLI-DYNAMIC','Dynamic data may be concatenated into a database operation.','Use PDO prepare() and bindValue() for all data.');}
 }elseif($ext==='js'){
  $tainted=preg_match('/location\.|document\.(URL|referrer)|window\.name|URLSearchParams|postMessage|\.value\b/',$src);
  foreach($lines as $n=>$ln){if(preg_match('/(innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function|setTimeout\s*\(|setInterval\s*\(|\.html\s*\(|\.append\s*\()/',$ln)&&($tainted||preg_match('/location\.|\.value|document\.|\bdata\b/',$ln)))$add($n+1,'xss','JS-DOM-XSS','Potential user controlled data reaches an HTML or code execution sink.','Use textContent for text; validate URLs and avoid eval or HTML string sinks.');}
 }elseif(in_array($ext,['html','htm'],true)){
  foreach($lines as $n=>$ln){if(preg_match('/\bon\w+\s*=|javascript\s*:/i',$ln))$add($n+1,'xss','HTML-UNSAFE-CONTEXT','Inline handler or javascript URL can execute attacker controlled script.','Remove inline handlers and allow only safe URL schemes.');if(preg_match('/<form\b/i',$ln)&&!preg_match('/csrf/i',$ln))$add($n+1,'xss','HTML-CSRF-INFO','Form may not include an anti-CSRF token.','Add a server validated CSRF token.','low');}
 }
 return $out;
}
