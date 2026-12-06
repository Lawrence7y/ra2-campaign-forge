"""R248 m21: re-pin C16 floor table for the new section 2.294, with wx-exclusive backup,
old-sha assertion, single write, readback verify, and section-size recompute from disk."""
import hashlib, os, time, re, sys
BASE='/home/t628/projects/ra2-campaign-forge'
G=BASE+'/lead/next_re_20261117_r14/check_disc.py'
BL=BASE+'/R17_LEAD_BASELINE'
NEW_ID, NEW_BYTES = 294, 6764
old=open(G,'rb').read()
old_sha=hashlib.sha256(old).hexdigest()
src=old.decode('utf-8')
rc=open(BASE+'/lead/next_re_20261117_r14/R14_COMMON.md','rb').read().decode('utf-8')
cur=None; buf=[]; sizes={}
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: sizes[cur]=len('\n'.join(buf).encode('utf-8'))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: sizes[cur]=len('\n'.join(buf).encode('utf-8'))
assert sizes[NEW_ID]==NEW_BYTES, (sizes[NEW_ID], NEW_BYTES)
floor=NEW_BYTES//2
if ('    %d: ' % NEW_ID) in src:
    print('ALREADY PINNED'); sys.exit(0)
assert ('    293: 3883,\n}' % ()) in src, 'anchor not found'
new=src.replace('    293: 3883,\n}', '    293: 3883,\n    %d: %d,\n}' % (NEW_ID, floor), 1)
assert new!=src
m=re.search(r'C16_FLOORS = \{(.*?)\n\}\n', new, re.S)
tab={}
for ln in m.group(1).split('\n'):
    ln=ln.strip()
    if not ln or ':' not in ln: continue
    k,v=ln.split(':',1); tab[int(k)]=int(v.strip().rstrip(','))
norm='\n'.join('%d:%d'%(k,tab[k]) for k in sorted(tab))
newsha=hashlib.sha256(norm.encode()).hexdigest()
oldsha_const=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]+)'", new).group(1)
new=new.replace("C16_FLOORS_SHA256 = '"+oldsha_const+"'", "C16_FLOORS_SHA256 = '"+newsha+"'",1)
assert newsha in new
stamp=time.strftime('%Y%m%d_%H%M%S')
bak='%s/SUPERSEDED.r248_check_disc.py.%s.bak'%(BL,stamp)
fd=os.open(bak, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
assert hashlib.sha256(open(bak,'rb').read()).hexdigest()==old_sha
open(G,'wb').write(new.encode())
assert open(G,'rb').read()==new.encode()
print('pinned %d: %d (section bytes %d) ; sections %d ; C16 sha %s -> %s'
      %(NEW_ID, floor, NEW_BYTES, len(tab), oldsha_const[:16], newsha[:16]))
print('gate sha %s -> %s ; backup %s'%(old_sha[:12], hashlib.sha256(new.encode()).hexdigest()[:12], os.path.basename(bak)))
