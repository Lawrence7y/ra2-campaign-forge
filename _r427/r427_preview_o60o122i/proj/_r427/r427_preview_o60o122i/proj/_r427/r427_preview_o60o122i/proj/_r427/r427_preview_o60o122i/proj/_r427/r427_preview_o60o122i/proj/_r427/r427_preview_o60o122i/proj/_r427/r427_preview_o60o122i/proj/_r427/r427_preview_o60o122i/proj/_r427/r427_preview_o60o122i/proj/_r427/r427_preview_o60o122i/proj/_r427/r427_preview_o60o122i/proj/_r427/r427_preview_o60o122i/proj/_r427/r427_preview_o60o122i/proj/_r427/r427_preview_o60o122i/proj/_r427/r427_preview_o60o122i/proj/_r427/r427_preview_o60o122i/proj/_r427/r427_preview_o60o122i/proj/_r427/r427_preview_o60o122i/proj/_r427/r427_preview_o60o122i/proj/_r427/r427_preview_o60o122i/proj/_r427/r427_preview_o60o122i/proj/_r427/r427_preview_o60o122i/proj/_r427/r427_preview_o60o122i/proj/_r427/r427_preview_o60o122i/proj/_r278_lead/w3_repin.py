import os, re, hashlib, time
D='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
B=D+'/R17_LEAD_BASELINE'
CD=D+'/check_disc.py'
STAMP=time.strftime('%Y%m%d_%H%M%S')
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
src=open(CD,'rb').read()
old_sha=sha(CD)
txt=src.decode('utf-8')
assert '    335: 3899,\n}' in txt
# measure 2.336 body bytes exactly as check_disc does
rc=open(D+'/R14_COMMON.md','rb').read().decode('utf-8','replace')
secs=[];cur=None;buf=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: secs.append((cur,len('\n'.join(buf).encode('utf-8'))))
        cur=int(m.group(1));buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: secs.append((cur,len('\n'.join(buf).encode('utf-8'))))
d=dict(secs)
sz=d[336]; floor=sz//2
print('2.336 bytes=%d floor=%d'%(sz,floor))
# insert new floor line before closing brace
newtxt=txt.replace('    335: 3899,\n}', '    335: 3899,\n    336: %d,\n}'%floor, 1)
assert newtxt!=txt
# recompute the floor-table sha the same way check_disc does
body=newtxt
m=re.search(r'C16_FLOORS = \{(.*?)\n\}\n', body, re.S)
assert m
floors={}
for k,v in re.findall(r'\n\s*(\d+):\s*(\d+),', m.group(1)):
    floors[int(k)]=int(v)
norm='\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
new_sha=hashlib.sha256(norm.encode('utf-8')).hexdigest()
print('floors',len(floors),'last',sorted(floors)[-3:],'new_sha',new_sha[:16])
old_pin=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", body).group(1)
assert old_pin=='d336225fa025e8e7cc9f077c21e540c9cf484a9f96e7d4ec0dfebbb7a96f2624', old_pin
newtxt=newtxt.replace(old_pin,new_sha,1)
# CR invariants of check_disc must not change
cr0,lf0=src.count(b'\r'),src.count(b'\n')
b=B+'/check_disc.py.before_r282_'+STAMP+'.bak'
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old_sha
payload=newtxt.encode('utf-8')
assert payload.count(b'\r')==cr0, (payload.count(b'\r'),cr0)
fd=os.open(CD,os.O_WRONLY|os.O_TRUNC)
with os.fdopen(fd,'wb') as f: f.write(payload)
assert sha(CD)!=old_sha
print('repin ok backup=%s newfile_sha=%s'%(os.path.basename(b),sha(CD)[:16]))
