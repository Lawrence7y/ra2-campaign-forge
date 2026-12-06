from pathlib import Path
import hashlib,re
root=Path('/home/t628/projects/ra2-campaign-forge')
checks=[]
def ck(name,got,exp): checks.append((name,got==exp,got,exp))
a=(root/'_r300m/cardA/result.txt').read_bytes()
b=(root/'_r300m/cardB/result.txt').read_bytes()
# audit A4: reconstructed hash after replacing report_sha256 line with placeholder
lines=a.decode('utf-8').splitlines(keepends=True)
idx=[i for i,l in enumerate(lines) if l.startswith('report_sha256=')]
ck('A4_single_hash_line',len(idx),1)
import re
declared_a=re.search(r'(?m)^report_sha256=([0-9a-f]{64})\s*$',a.decode('utf-8')).group(1)
rec=a.decode('utf-8')
rec=re.sub(r'report_sha256='+re.escape(declared_a)+r'\n\n','report_sha256_placeholder\n',rec)
rec_sha=hashlib.sha256(rec.encode('utf-8')).hexdigest()
ck('A4_reconstructed',rec_sha,'1dbec439fdbfc4a4fd9bd82c4a71851601aff117df12e4570cc3a7cbe769a9e6')
ck('A4_raw',hashlib.sha256(a).hexdigest(),'ee9644a88b03f75d439f54d8645fe393ad2fc32332495d601f67945cb7c8337b')
# audit B4: summary declared result hash
sumb=(root/'_r300m/cardB/SUMMARY_B.md').read_bytes()
m=re.search(rb'sha256_result=([0-9a-f]{64})',sumb)
ck('B4_declared',m.group(1).decode() if m else '',hashlib.sha256(b).hexdigest())
# audit A5/B5: report and summary verdict labels
suma=(root/'_r300m/cardA/SUMMARY_A.md').read_bytes().decode('utf-8')
ck('A5_report','H1_pairings=0' in a.decode('utf-8') and 'H2' in a.decode('utf-8'),True)
ck('A5_summary',('verdict: H2' in suma) or ('# R300M Card A verdict: H2' in suma),True)
ck('B5_report','VERDICT=H1' in b.decode('utf-8'),True)
ck('B5_summary','verdict=H1' in sumb.decode('utf-8'),True)
# audit C2: no whole-section capstone detail and no subprocess launch
for name,p in [('A',root/'_r300m/cardA/evidence.py'),('B',root/'_r300m/cardB/evidence.py')]:
    s=p.read_text()
    ck('C2_'+name+'_capstone',('detail=True' in s or 'md.disasm(' in s and 'detail' in s),False)
    ck('C2_'+name+'_launch',('subprocess' in s and 'gamemd' in s),False)
# audit file itself
au=(root/'_r300m/audit/AUDIT.md').read_bytes()
ck('audit_cr',au.count(b'\r'),0); ck('audit_ticks',au.count(b'`'),0)
ck('audit_sha',hashlib.sha256(au).hexdigest(),'17dacdb970fcc916864ddeea4b1098cd69b303e2b62dc4f26f2ac12dce528c8f')
ck('audit_final',b'AUDIT_FINAL PASS' in au,True)
lines=[]
for n,ok,g,e in checks: lines.append(('PASS' if ok else 'FAIL')+' '+n+' got='+str(g)+' exp='+str(e))
lines.append('TOTAL %d/%d PASS'%(sum(1 for _,ok,_,_ in checks if ok),len(checks)))
out='\n'.join(lines)+'\n'; (root/'_r300m/lead/lead_audit_recompute_run.txt').write_text(out,encoding='utf-8'); print(out)
