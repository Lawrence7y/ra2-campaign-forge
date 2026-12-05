from pathlib import Path
import hashlib, re, struct
root=Path('/home/t628/projects/ra2-campaign-forge')
tsv=root/'_r281_lead/insn.tsv'; pe=root/'ra2bench/gamemd.exe'
checks=[]
def ck(name, ok, detail=''):
    checks.append((name,bool(ok),detail))
    print(('PASS' if ok else 'FAIL'),name,detail)
cs=hashlib.sha256(tsv.read_bytes()).hexdigest(); ps=hashlib.sha256(pe.read_bytes()).hexdigest()
ck('corpus_hash',cs=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',cs)
ck('pe_hash',ps=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',ps)
rows={}; n=0; parsefail=0
with tsv.open('rb') as f:
    for line in f:
        n+=1; s=line.decode('utf-8','replace'); p=s.split('\t')
        if len(p)<4: parsefail+=1; continue
        try: a=int(p[0],16)
        except: parsefail+=1; continue
        if a in {0x7d13f7,0x7d13f8,0x7d13fc,0x7d1403,0x7d140a,0x7d144a,0x7d4881,0x7d4a6e,0x7d58f6,0x7c9441,0x7c944d,0x7c9461,0x7c946e,0x7c94b3,0x7c94bb,0x7e1278,0x7d06e7,0x7d06e8,0x7d06f5,0x7d06ff}:
            rows.setdefault(a,[]).append(s.strip())
ck('physical_rows',n==1392706,str(n)); ck('parsefail',parsefail==0,str(parsefail))
ck('helper_boundaries',all(len(rows.get(a,[]))==1 for a in (0x7d13f7,0x7d13f8,0x7d13fc,0x7d1403,0x7d140a)))
body_ok=all(rows.get(a,[''])[0].split('\t')[2:] == x for a,x in [(0x7d13f8,['mov','eax, dword ptr [esp + 4]']),(0x7d13fc,['mov','dword ptr [eax + 0x50], 0x87cb20']),(0x7d1403,['mov','dword ptr [eax + 0x14], 1'])])
ck('body_7d13f8_3rows',body_ok)
ck('helper_entry_7d13f8',rows.get(0x7d13f7,[''])[0].endswith('ret') and rows.get(0x7d140a,[''])[0].endswith('ret'))
ck('callback_row',rows.get(0x7c9461,[''])[0]=='7c9461\te882720000\tcall\t0x7d06e8')
ck('slot_row',rows.get(0x7c94b3,[''])[0]=='7c94b3\tff1578127e00\tcall\tdword ptr [0x7e1278]')
ck('bridge_row',rows.get(0x7d144a,[''])[0]=='7d144a\te8a9ffffff\tcall\t0x7d13f8')
ck('retry_call_eax',rows.get(0x7d06f5,[''])[0]=='7d06f5\tffd0\tcall\teax')
calls={'7d13fc':[], '7d13f8':[], '7d140b':[]}
with tsv.open('rb') as f:
    for line in f:
        s=line.decode('utf-8','replace'); p=s.split('\t')
        if len(p)>=4 and p[2]=='call':
            m=re.match(r'0x([0-9a-f]+)$',p[3])
            if m and m.group(1) in calls: calls[m.group(1)].append(p[0])
ck('no_direct_call_7d13fc',len(calls['7d13fc'])==0,str(calls['7d13fc'][:5]))
ck('two_calls_7d13f8',calls['7d13f8']==['7d13bf','7d144a'],str(calls['7d13f8']))
ck('18_calls_7d140b',len(calls['7d140b'])==18,str(calls['7d140b']))
ck('three_chainheads',all(hex(a)[2:] in calls['7d140b'] for a in (0x7d4881,0x7d4a6e,0x7d58f6)))
pb=pe.read_bytes()
def raw32(a):
    off=a-0x400000; return pb[off:off+4].hex(),struct.unpack('<I',pb[off:off+4])[0]
anchors={0x7d13fc:('c7405020',0x205040c7),0x7d144a:('e8a9ffff',0xffffa9e8),0x7d4881:('e885cbff',0xffcb85e8),0x7d4a6e:('e898c9ff',0xffc998e8),0x7d58f6:('e810bbff',0xffbb10e8),0x7c944d:('e81c0000',0x1ce8),0x7c9461:('e8827200',0x7282e8),0x7c94b3:('ff157812',0x127815ff),0x7e1278:('700c4100',0x410c70)}
for a,(h,d) in anchors.items(): ck('pe_'+hex(a),raw32(a)==(h,d),str(raw32(a)))
ck('slot_not_callback',raw32(0x7e1278)[1]!=0x7d06e8)
files=['_r323/r2/cardA/evidence.py','_r323/r2/cardA/result.txt','_r323/r2/cardA/SUMMARY_A.md','_r323/r2/cardB/evidence.py','_r323/r2/cardB/result.txt','_r323/r2/cardB/SUMMARY_B.md','_r323/r2/audit/evidence.py','_r323/r2/audit/result.txt','_r323/r2/audit/AUDIT.md']
for f in files:
    b=(root/f).read_bytes(); ck('hygiene_'+f,b.count(b'\r')==0 and b.count(bytes([96]))==0)
a=(root/'_r323/r2/audit/AUDIT.md').read_text()
ck('audit_10_4_1','AGREE 10' in a and 'DISAGREE 4' in a and 'UNSUPPORTED 1' in a)
for f,s in [('_r323/r2/audit/evidence.py','1d1d5742462a971047ca81077f3609151ff450e2bcbbe35960de9fde785ec478'),('_r323/r2/audit/result.txt','6ac29a4abba6f411215b8aa5a153c1a83e953cb250eaa3a6b4046c9fff81f50d'),('_r323/r2/audit/AUDIT.md','0ec7cfd6e5279f777222ace85153f17cf3cc1af14bc948240ca2b0bbacc9f580')]:
    ck('hash_'+f,hashlib.sha256((root/f).read_bytes()).hexdigest()==s)
neg=(rows.get(0x7d13fc,[''])[0]=='fake')
ck('negative_control',not neg,'neg_result=FAIL' if not neg else 'neg_result=PASS')
print('TOTAL',len(checks),'PASS',sum(1 for _,ok,_ in checks if ok),'FAIL',sum(1 for _,ok,_ in checks if not ok))
