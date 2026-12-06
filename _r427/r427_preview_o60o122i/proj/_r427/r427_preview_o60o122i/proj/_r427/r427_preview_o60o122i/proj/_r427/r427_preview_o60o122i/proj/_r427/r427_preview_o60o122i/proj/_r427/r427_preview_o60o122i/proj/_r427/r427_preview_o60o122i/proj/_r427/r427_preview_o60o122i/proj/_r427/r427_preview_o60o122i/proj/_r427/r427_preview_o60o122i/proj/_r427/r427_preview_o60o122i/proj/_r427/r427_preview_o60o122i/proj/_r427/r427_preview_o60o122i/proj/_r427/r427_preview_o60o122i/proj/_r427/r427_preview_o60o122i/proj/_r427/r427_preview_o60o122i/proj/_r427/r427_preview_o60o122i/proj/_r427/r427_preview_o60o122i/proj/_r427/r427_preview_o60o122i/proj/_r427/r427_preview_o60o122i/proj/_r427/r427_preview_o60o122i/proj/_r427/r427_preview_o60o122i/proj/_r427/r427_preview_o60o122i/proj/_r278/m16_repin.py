# -*- coding: utf-8 -*-
"""R278: C16 floor re-pin for the new section 2.345 (floor = floor(bytes/2), same rule used at pin time).
Exclusive backup of check_disc.py, insert one line into C16_FLOORS, recompute C16_FLOORS_SHA256,
then assert the normalised string hash matches and the unpinned count stays <= 2."""
import hashlib,os,re,time
B='/home/t628/projects/ra2-campaign-forge/'
P=B+'lead/next_re_20261117_r14/check_disc.py'
BASE=B+'R17_LEAD_BASELINE/'
TS=time.strftime('%Y%m%dT%H%M%S')
old_sha=hashlib.sha256(open(P,'rb').read()).hexdigest()
print('old sha', old_sha[:16], 'CR', open(P,'rb').read().count(b'\r'))
sizes={}
for ln in open(B+'_r278/m15_sizes.txt'):
    a,b,c=ln.split(); sizes[int(a)]=int(b)
new_floor=sizes[345]//2
print('2.345 bytes', sizes[345], '-> floor', new_floor)
src=open(P,encoding='utf-8').read()
# 1. backup (wx)
dst=BASE+'check_disc.py.before_r278_C16_'+TS+'.bak'
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
with os.fdopen(fd,'wb') as f: f.write(open(P,'rb').read())
assert hashlib.sha256(open(dst,'rb').read()).hexdigest()==old_sha
# 2. insert floor line right after the 344 entry if present
m=re.search(r'^(\s*)342:\s*\d+,\s*$', src, re.M)
assert m, 'no 342 entry'
ind=m.group(1)
ins=m.group(0).rstrip('\n')+'\n'+ind+'%d: %d,'%(345,new_floor)
src2=src[:m.start()]+ins+src[m.end():]
# 3. recompute the pin from the dict literal
i=src2.index('C16_FLOORS = {'); j=src2.index('\n}\n',i)+2
ns={}; exec(src2[i:j],ns); F=ns['C16_FLOORS']
norm='\n'.join('%d:%d'%(k,F[k]) for k in sorted(F))
new_sha=hashlib.sha256(norm.encode()).hexdigest()
src3=re.sub(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'", "C16_FLOORS_SHA256 = '%s'"%new_sha, src2)
assert src3!=src2
open(P,'w',encoding='utf-8',newline='').write(src3)
# 4. read-back
back=open(P,encoding='utf-8').read()
i=back.index('C16_FLOORS = {'); j=back.index('\n}\n',i)+2
ns={}; exec(back[i:j],ns); F2=ns['C16_FLOORS']
norm2='\n'.join('%d:%d'%(k,F2[k]) for k in sorted(F2))
reg=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",back).group(1)
print('entries', len(F), '->', len(F2))
print('pin recomputed', norm2==norm, 'registered==computed', reg==hashlib.sha256(norm2.encode()).hexdigest())
d=open(B+'lead/next_re_20261117_r14/R14_COMMON.md',encoding='utf-8').read()
secs=set(int(x.group(1)) for x in re.finditer(r'^##\s+2\.(\d+)\b',d,re.M))
unp=sorted(secs-set(F2))
print('unpinned now', unp, 'count', len(unp), '<= 2:', len(unp)<=2)
print('new pin', reg[:16])
open(B+'_r278/m16_repin.txt','w').write('old %s\nnew %s\nentries %d->%d\nunpinned %s\n'%(old_sha,reg,len(F),len(F2),unp))
