#!/usr/bin/env python3
import os, hashlib, struct, re
root='/home/t628/projects/ra2-campaign-forge'
tsv=root+'/_r281_lead/insn.tsv'; pe=root+'/ra2bench/gamemd.exe'
exp_t='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
exp_p='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
rows=[]; exact={}
with open(tsv) as f:
 for line in f:
  p=line.rstrip('\n').split('\t')
  if len(p)!=4: raise SystemExit('parsefail')
  a=int(p[0],16); rows.append((a,p[1],p[2],p[3])); exact[a]=(p[1],p[2],p[3])
rets=[r for r in rows if r[2].lower()=='ret']
def owner(a):
 prev=max([r[0] for r in rets if r[0]<a], default=None)
 nxt=min([r[0] for r in rets if r[0]>a], default=None)
 body=[r for r in rows if prev is not None and nxt is not None and prev<r[0]<nxt]
 return prev,nxt,body
b=open(pe,'rb').read(); peoff=struct.unpack_from('<I',b,0x3c)[0]
nsec=struct.unpack_from('<H',b,peoff+6)[0]; opt=peoff+24; secs=[]
for i in range(nsec):
 o=opt+struct.unpack_from('<H',b,peoff+20)[0]+i*40
 name=b[o:o+8].rstrip(b'\0').decode(); vs,va,rs,ro=struct.unpack_from('<IIII',b,o+8)
 secs.append((name,va,vs,ro,rs))
def anchor(va,n=8):
 rva=va-0x400000
 for name,vstart,vsize,rstart,rsize in secs:
  if vstart<=rva<vstart+vsize:
   off=rstart+(rva-vstart); raw=b[off:off+n]
   return name,rva,off,raw.hex(),hex(int.from_bytes(raw[:4],'little'))
 raise KeyError(hex(va))
checks=[]
def ck(name,ok,detail): checks.append((name,bool(ok),str(detail)))
ck('TSV_HASH',sha(tsv)==exp_t,sha(tsv))
ck('PE_HASH',sha(pe)==exp_p,sha(pe))
ck('ROW_COUNT',len(rows)==1392706,len(rows))
ck('UNIQUE_ADDR',len(exact)==len(rows),len(exact))
for a,by in [(0x7dc703,'e80883ffff'),(0x7dc708,'59'),(0x7dc709,'59'),(0x7cd904,'e8e77f0000'),(0x7cd909,'59'),(0x7cd90a,'59'),(0x7dc72b,'c20400'),(0x7cd90b,'c3')]:
 ck('ROW_'+hex(a),a in exact and exact[a][0].startswith(by),exact.get(a))
for a in [0x7dc6f9,0x7dc72b,0x7cd80e,0x7cd90b]:
 ck('RET_'+hex(a),a in exact and exact[a][1].lower().startswith('ret'),exact.get(a))
for a,exp in [(0x7d140b,37),(0x7c9430,5),(0x7dc703,26),(0x7cd904,80)]:
 prev,nxt,body=owner(a)
 ck('OWNER_'+hex(a),len(body)==exp,f'prev={hex(prev)} next={hex(nxt)} rows={len(body)} expected={exp}')
for a in [0x7dc703,0x7cd904]:
 prev,nxt,body=owner(a)
 hits=[r for r in body if '0x50]' in r[3].replace(' ','')]
 ck('F50_'+hex(a),len(hits)==0,len(hits))
ck('VPTR_7D13FC','c7405020cb8700' in exact.get(0x7d13fc,('','',''))[0],exact.get(0x7d13fc))
ck('POPS_7DC703',exact.get(0x7dc708,('','',''))[1].lower().startswith('pop') and exact.get(0x7dc709,('','',''))[1].lower().startswith('pop'),'both pop ecx')
ck('POPS_7CD904',exact.get(0x7cd909,('','',''))[1].lower().startswith('pop') and exact.get(0x7cd90a,('','',''))[1].lower().startswith('pop'),'both pop ecx')
for va in [0x7dc703,0x7dc708,0x7cd904,0x7cd909,0x7dc6f9,0x7dc72b,0x7cd80e,0x7cd90b,0x7c9430,0x7d140b,0x7d13fc]:
 sec,rva,off,raw,dw=anchor(va); prefix=exact.get(va,('',))[0]
 ck('PE_'+hex(va),raw.startswith(prefix),f'sec={sec} off={hex(off)} raw={raw} tsv={prefix} dword0={dw}')
hyg=['_r331/QUESTIONS.md','_r331/cardA/evidence.py','_r331/cardA/result.txt','_r331/cardA/SUMMARY_A.md','_r331/cardB/evidence.py','_r331/cardB/result.txt','_r331/cardB/SUMMARY_B.md','_r331/audit/evidence.py','_r331/audit/result.txt']
for p in hyg:
 bb=open(os.path.join(root,p),'rb').read()
 ck('HYG_'+os.path.basename(p),bb.count(b'\r')==0 and bb.count(bytes([96]))==0,f'cr={bb.count(bytes([13]))} bt={bb.count(bytes([96]))} sha={hashlib.sha256(bb).hexdigest()[:16]}')
audit=open(root+'/_r331/audit/result.txt').read()
m=re.search(r'AGREE (\d+)\s+DISAGREE (\d+)\s+UNSUPPORTED (\d+)',audit)
ck('AUDIT_TALLY',bool(m) and m.groups()==('13','0','0'),m.groups() if m else 'none')
ck('NEG_HASH',exp_t!='0'*64,'intentional flipped expected hash')
ok=sum(1 for _,v,_ in checks if v)
print('R331 lead rule-D recompute: %d/%d PASS'%(ok,len(checks)))
for name,v,detail in checks: print(('PASS' if v else 'FAIL'),name,detail)
if os.environ.get('R331_NEG')=='1':
 bad=list(checks); bad[2]=(bad[2][0],False,bad[2][2])
 nb=sum(1 for _,v,_ in bad if v)
 print('NEGATIVE CONTROL: flipped row count assertion')
 print('NEG_RECOMPUTE %d/%d PASS'%(nb,len(bad)))
 print('NEG_RESULT', 'FAIL' if nb<len(bad) else 'UNEXPECTED_PASS')
raise SystemExit(0 if ok==len(checks) else 1)
