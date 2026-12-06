import hashlib, os, re, time
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/check_disc.py'
B='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
STAMP=time.strftime('%Y%m%d_%H%M%S')
src=open(P,'rb').read()
sha0=hashlib.sha256(src).hexdigest()
bak=B+'/check_disc.py.before_r281_C16_'+STAMP+'.bak'
fd=os.open(bak, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==sha0

txt=src.decode('utf-8')
assert txt.count('    334: 3259,\n}')==1
txt2=txt.replace('    334: 3259,\n}', '    334: 3259,\n    335: 3899,\n}')

# recompute normalized sha over C16_FLOORS by executing just that literal
m=re.search(r'C16_FLOORS = \{(.*?)\n\}', txt2, re.S)
d={}
for ln in m.group(1).split('\n'):
    ln=ln.strip()
    if not ln: continue
    k,v=ln.rstrip(',').split(':')
    d[int(k)]=int(v)
print('floors count', len(d), 'new 335 =', d.get(335), 'last three', sorted(d)[-3:])
norm='\n'.join('%d:%d'%(k,d[k]) for k in sorted(d))
newsha=hashlib.sha256(norm.encode()).hexdigest()
old='b6fda6a39eb8153d61b780dc3064bb6625a055752f05dbf3ee77d704d2a63dbe'
assert txt2.count(old)==1, txt2.count(old)
txt3=txt2.replace(old,newsha)
open(P,'wb').write(txt3.encode('utf-8'))
print('old floor sha', old[:16], '-> new', newsha[:16])
print('bytes', len(src), '->', os.path.getsize(P))
print('sha256 file', sha0[:16], '->', hashlib.sha256(open(P,'rb').read()).hexdigest()[:16])
print('backup', os.path.basename(bak))
