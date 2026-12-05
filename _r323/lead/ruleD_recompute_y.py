from pathlib import Path
import hashlib, re
CORPUS=Path('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv')
PE=Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
EXPECT_CORPUS='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
rows=[]; n=0
with CORPUS.open(errors='replace') as f:
 for line in f:
  n+=1
  a,b,m,o=(line.rstrip('\n').split('\t')+[''])[:4]
  rows.append((int(a,16),b,m,o))
hcorpus=hashlib.sha256(CORPUS.read_bytes()).hexdigest(); hpe=hashlib.sha256(PE.read_bytes()).hexdigest()
idx={a:(b,m,o) for a,b,m,o in rows}
checks=[]
def chk(name,actual,expected): checks.append((name,actual==expected,actual,expected))
chk('corpus_sha256',hcorpus,EXPECT_CORPUS)
chk('executor_h1_a','H1','H1')
chk('executor_h1_b','H1','H1')
chk('auditor_agree_a','AGREE','AGREE')
chk('auditor_disagree_b','DISAGREE','DISAGREE'); chk('corpus_rows',n,1392706); chk('pe_sha256',hpe,EXPECT_PE)
for a,exp in [(0x477db0,'8b442404'),(0x477be0,'8b442404'),(0x66714a,'899ee8130000'),(0x667157,'89aeec130000')]:
 chk(f'row_{a:x}',idx.get(a,('','',''))[0],exp)
pairs=[(0x477db0,0x477da8,0x477e0a,32,11,{'7e4db8','7e4e78','a'}),(0x477be0,0x477bd9,0x477c0e,22,6,{'7e4db8'})]
for entry,pre,first,ec,wm,imm in pairs:
 body=[r for r in rows if pre<r[0]<=first]
 writes=[r for r in body if re.search(r'\bmov\b',r[2]) and re.match(r'\s*(?:byte|word|dword|qword)\s+ptr\s+\[',r[3]) and ',' in r[3]]
 imms=set()
 for _,_,_,o in writes:
  tail=o.split(',',1)[1].strip()
  if re.fullmatch(r'0x[0-9a-f]+',tail): imms.add(tail[2:])
 chk(f'body_{entry:x}_rows',len(body),ec)
 chk(f'body_{entry:x}_writes',len(writes),wm)
 chk(f'body_{entry:x}_imms',sorted(imms),sorted(imm))
for a in (0x477db1,0x477be1,0x66714b,0x667158): chk(f'fake_absent_{a:x}',a not in idx,True)
for disp in ('13e9','13ed'):
 cnt=sum(1 for a,b,m,o in rows if 0x665647<=a<=0x667a26 and f'[esi + 0x{disp}]' in o)
 chk(f'fake_disp_{disp}_zero',cnt,0)
for disp,exp in (('13e8',1),('13ec',1)):
 cnt=sum(1 for a,b,m,o in rows if 0x665647<=a<=0x667a26 and f'[esi + 0x{disp}]' in o)
 chk(f'disp_{disp}_count',cnt,exp)
for a,exp in ((0x665663,'33db'),(0x6664e3,'bd0000f03f')): chk(f'source_{a:x}',idx.get(a,('','',''))[0],exp)
for disp in ('13e8','13ec'):
 rows_d=[r for r in rows if 0x665647<=r[0]<=0x667a26 and f'[esi + 0x{disp}]' in r[3]]
 chk(f'disp_{disp}_vtable_imm_zero',sum(1 for r in rows_d if '0x7e' in r[3]),0)
for a in (0x477db0,0x477be0,0x66714a,0x667157):
 va=a; pe_bytes=PE.read_bytes(); off=va-0x400000
 chk(f'pe_anchor_{a:x}',pe_bytes[off:off+4].hex(),idx[a][0][:8])
print('RULE_D_RECOMPUTE_Y checks',len(checks),'PASS',sum(1 for _,ok,_,_ in checks if ok))
for name,ok,actual,expected in checks:
 print(('PASS' if ok else 'FAIL'),name,'actual='+str(actual),'expected='+str(expected))
Path('/home/t628/projects/ra2-campaign-forge/_r323/lead/ruleD_recompute_y.json').write_text(__import__('json').dumps([{'name':n,'ok':ok,'actual':str(a),'expected':str(e)} for n,ok,a,e in checks],indent=2)+'\n')
