import hashlib, re, subprocess, sys
from pathlib import Path
root=Path('/home/t628/projects/ra2-campaign-forge')
gate=root/'lead/next_re_20261117_r14/check_disc.py'
txt=gate.read_text(errors='replace'); lines=txt.splitlines()
P=[];F=[]
def chk(n,c,d=''):
    (P if c else F).append(f'{n} | {d}'); print(('PASS' if c else 'FAIL'),n,'|',d)
sha=hashlib.sha256(gate.read_bytes()).hexdigest()
chk('gate_sha',sha=='2aa53930f5d1ca9dec8838ec29de6a232bdc5e65f544000cb40ae90db5276019',sha)
chk('gate_lines',len(lines)==1542,str(len(lines)))
for term in ('realpath','st_ino','os.stat'):
    cnt=txt.count(term); chk(f'no_{term}',cnt==0,str(cnt))
for term in ('os.path.normpath','C20_GR','C20_VDIR_RE'):
    cnt=txt.count(term); chk(f'has_{term}',cnt>0,str(cnt))
# C20 boundary self-note lines 1413-1415
for ln,key in ((1413,'已知盲区'),(1414,'exit 0'),(1415,'未取得项')):
    chk(f'c20_note_{ln}',key in lines[ln-1],lines[ln-1][:90])
# normpath compare lines 1496 and 1504
for ln in (1496,1504):
    chk(f'normpath_cmp_{ln}','os.path.normpath' in lines[ln-1],lines[ln-1].strip()[:90])
# R128/R129
for ln,name in ((423,'R128'),(433,'R129')):
    seg=' '.join(lines[ln-1:ln+7])
    chk(f'{name}_present',name in seg,f'line {ln}')
# live gate
r=subprocess.run([sys.executable,str(gate)],cwd=str(root),capture_output=True,text=True,timeout=120)
out=r.stdout+r.stderr
fails=[x.strip() for x in out.splitlines() if x.strip().startswith('FAIL')]
chk('live_exit_1',r.returncode==1,str(r.returncode))
chk('live_single_fail',len(fails)==1,str(len(fails)))
chk('only_c16b',len(fails)==1 and 'C16b' in fails[0],fails[0][:120] if fails else '')
m=re.search(r'unpinned sections (\d+) > (\d+) \(ids \[([^\]]+)\]\)',out)
if m:
    ids=[int(x) for x in re.findall(r'\d+',m.group(3))]
    chk('c16b_counts',m.group(1)=='9' and m.group(2)=='2',f'{m.group(1)}>{m.group(2)}')
    chk('c16b_ids',ids==list(range(391,399)),str(ids))
else:
    chk('c16b_counts',False,'no match'); chk('c16b_ids',False,'no match')
print(f'SUMMARY PASS={len(P)} FAIL={len(F)}')
sys.exit(0 if not F else 1)
