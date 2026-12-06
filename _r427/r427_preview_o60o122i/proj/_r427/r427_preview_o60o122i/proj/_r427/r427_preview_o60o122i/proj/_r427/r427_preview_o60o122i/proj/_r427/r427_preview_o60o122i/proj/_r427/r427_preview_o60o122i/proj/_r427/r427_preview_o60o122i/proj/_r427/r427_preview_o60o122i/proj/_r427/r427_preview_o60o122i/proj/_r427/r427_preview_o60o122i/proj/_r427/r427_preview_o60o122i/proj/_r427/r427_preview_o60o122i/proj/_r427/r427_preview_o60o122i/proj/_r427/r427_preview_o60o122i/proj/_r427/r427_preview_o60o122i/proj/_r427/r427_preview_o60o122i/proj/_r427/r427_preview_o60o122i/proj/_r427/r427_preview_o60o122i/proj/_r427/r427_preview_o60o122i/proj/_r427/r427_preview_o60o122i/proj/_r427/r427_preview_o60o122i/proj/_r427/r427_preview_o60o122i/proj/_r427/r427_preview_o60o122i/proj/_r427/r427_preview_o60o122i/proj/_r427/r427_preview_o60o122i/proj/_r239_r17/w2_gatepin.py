"""R239: deliberate re-pin of C16_FLOORS for the one new section (285)."""
import hashlib, os, re, time
BASE='/home/t628/projects/ra2-campaign-forge'
BKD=BASE+'/lead/R17_LEAD_BASELINE'
STAMP=time.strftime('%Y%m%d_%H%M%S')
CD=BASE+'/lead/next_re_20261117_r14/check_disc.py'
RC=BASE+'/lead/next_re_20261117_r14/R14_COMMON.md'
rc=open(RC,'rb').read().decode('utf-8').replace('\r','')
sizes={}; cur=None; buf=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: sizes[cur]=len('\n'.join(buf).encode('utf-8'))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: sizes[cur]=len('\n'.join(buf).encode('utf-8'))
src=open(CD,'rb').read().decode('utf-8')
head, rest = src.split('C16_FLOORS = {\n',1)
body, tail = rest.split('\n}\n',1)
floors={}; order=[]
for m in re.finditer(r'^\s*(\d+):\s*(\d+),\s*$', body, re.M):
    n=int(m.group(1)); floors[n]=int(m.group(2)); order.append(n)
print('pinned before %d ; measured %d' % (len(floors), len(sizes)))
missing=sorted(set(sizes)-set(floors))
extra=sorted(set(floors)-set(sizes))
print('unpinned (%d): %s ; pinned-but-gone (%d): %s' % (len(missing), missing, len(extra), extra))
assert missing==[285], missing
assert not extra
floors[285]=sizes[285]
newbody=''.join('    %d: %d,\n' % (n, floors[n]) for n in sorted(floors))
new_norm='\n'.join('%d:%d' % (n, floors[n]) for n in sorted(floors))
newsha=hashlib.sha256(new_norm.encode()).hexdigest()
m_old=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", tail)
oldsha=m_old.group(1)
newtail=tail.replace("C16_FLOORS_SHA256 = '%s'"%oldsha, "C16_FLOORS_SHA256 = '%s'"%newsha)
new=head+'C16_FLOORS = {\n'+newbody+'\n}\n'+newtail
chk=dict((int(a),int(b)) for a,b in re.findall(r'^\s*(\d+):\s*(\d+),\s*$', newbody, re.M))
assert hashlib.sha256('\n'.join('%d:%d'%(k,chk[k]) for k in sorted(chk)).encode()).hexdigest()==newsha
old=open(CD,'rb').read(); assert old==src.encode()
dst='%s/check_disc.py.before_r239_c16pin_%s.bak'%(BKD,STAMP)
fd=os.open(dst, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
with open(CD,'wb') as f: f.write(new.encode())
assert open(CD,'rb').read()==new.encode()
print('OK floors %d -> %d ; 285 floor=%d ; sha %s -> %s' % (len(order), len(floors), sizes[285], oldsha[:16], newsha[:16]))
