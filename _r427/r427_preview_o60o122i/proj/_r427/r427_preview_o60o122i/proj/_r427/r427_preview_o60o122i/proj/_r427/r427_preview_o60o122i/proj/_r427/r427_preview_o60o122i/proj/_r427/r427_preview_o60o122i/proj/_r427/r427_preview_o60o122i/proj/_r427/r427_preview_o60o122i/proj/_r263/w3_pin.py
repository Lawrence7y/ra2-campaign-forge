import os,re,hashlib,datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
P=os.path.join(ROOT,'lead/next_re_20261117_r14/check_disc.py')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
old=open(P,'rb').read(); oldsha=hashlib.sha256(old).hexdigest(); oldcr=old.count(b'\r')
print('before sha',oldsha[:12],'CR',oldcr)
src=old.decode('utf-8')
m=re.search(r'C16_FLOORS = \{(.*?)\n\}', src, re.S)
body=m.group(1)
pins={int(a):int(b) for a,b in re.findall(r'(\d+):\s*(\d+)', body)}
assert 309 not in pins
pins[309]=6180
new_lines=['C16_FLOORS = {']+['    %d: %d,'%(k,pins[k]) for k in sorted(pins)]+['}']
newbody='\n'.join(new_lines)
src2=src[:m.start()]+newbody+src[m.end():]
norm='\n'.join('%d:%d'%(k,pins[k]) for k in sorted(pins))
newsha=hashlib.sha256(norm.encode()).hexdigest()
old_pin=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", src2).group(1)
src2=src2.replace("C16_FLOORS_SHA256 = '%s'"%old_pin, "C16_FLOORS_SHA256 = '%s'"%newsha)
dst=os.path.join(BASE,'check_disc.py.before_r263_pin309_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
assert hashlib.sha256(open(dst,'rb').read()).hexdigest()==oldsha
open(P,'wb').write(src2.encode('utf-8'))
rb=open(P,'rb').read()
print('after  sha',hashlib.sha256(rb).hexdigest()[:12],'CR',rb.count(b'\r'),'pin old',old_pin[:12],'new',newsha[:12])
print('pins now',len(pins),'309 ->',pins[309])
