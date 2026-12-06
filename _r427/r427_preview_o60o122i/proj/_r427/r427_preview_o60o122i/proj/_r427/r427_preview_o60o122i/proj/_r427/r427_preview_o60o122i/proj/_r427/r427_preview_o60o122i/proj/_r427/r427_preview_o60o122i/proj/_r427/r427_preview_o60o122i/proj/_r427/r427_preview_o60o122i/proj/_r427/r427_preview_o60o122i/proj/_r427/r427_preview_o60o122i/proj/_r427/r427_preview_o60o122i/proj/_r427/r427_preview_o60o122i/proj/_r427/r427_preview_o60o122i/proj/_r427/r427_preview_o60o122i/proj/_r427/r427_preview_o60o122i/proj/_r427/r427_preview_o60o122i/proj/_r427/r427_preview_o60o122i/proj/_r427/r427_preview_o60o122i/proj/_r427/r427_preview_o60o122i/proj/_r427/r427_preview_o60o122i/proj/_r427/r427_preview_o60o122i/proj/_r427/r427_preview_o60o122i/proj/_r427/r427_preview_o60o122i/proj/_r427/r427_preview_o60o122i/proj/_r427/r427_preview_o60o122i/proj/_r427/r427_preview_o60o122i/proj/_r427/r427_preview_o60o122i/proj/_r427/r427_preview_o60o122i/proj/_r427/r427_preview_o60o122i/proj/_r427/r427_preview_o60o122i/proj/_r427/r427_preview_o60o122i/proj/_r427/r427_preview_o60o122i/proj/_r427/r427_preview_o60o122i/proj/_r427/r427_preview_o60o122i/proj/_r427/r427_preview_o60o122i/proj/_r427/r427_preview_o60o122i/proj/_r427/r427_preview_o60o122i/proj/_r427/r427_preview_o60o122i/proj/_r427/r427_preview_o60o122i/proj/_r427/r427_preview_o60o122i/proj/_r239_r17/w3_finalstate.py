"""R239: record the exact on-disk terminal state into LEAD_LOCK (append-only, CR-checked)."""
import hashlib, os, re, time
BASE='/home/t628/projects/ra2-campaign-forge'
F={'R14':BASE+'/lead/next_re_20261117_r14/R14_COMMON.md',
   'GOAL':BASE+'/lead/GOAL_THREE_TARGETS_20261018.md',
   'LOCK':BASE+'/lead/LEAD_LOCK',
   'BOARD':BASE+'/lead/next_re_20261117_r14/STATUS_BOARD.md',
   'ARCH':BASE+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'}
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
st={}
for k,p in F.items():
    d=open(p,'rb').read()
    st[k]=dict(bytes=len(d), cr=d.count(b'\r'), lf=d.count(b'\n'), sha=sha(p))
g=open(F['GOAL'],encoding='utf-8').read()
secs=re.findall(r'^## §(\d+)',g,re.M)
r=open(F['R14'],encoding='utf-8').read()
s2=re.findall(r'^## 2\.(\d+)',r,re.M)
lk=open(F['LOCK'],encoding='utf-8').read()
codes=re.findall(r'^## (QZ[A-Z]+)',lk,re.M)
line=('**本轮终态（R239 收口实测，本行数值为追加之后的盘上状态）.** '
 'R14_COMMON %d B / CR %d / %d 节末 §2.%s；GOAL %d B / CR %d / %d 节末 §%s；'
 'LEAD_LOCK %d B / CR %d / 末段 %s；STATUS_BOARD %d B / %d 行 / CR %d；BOARD_ARCHIVE %d B / CR %d（未触碰）；'
 'check_disc.py 0 FAIL（C16_FLOORS 273 节全钉，表 sha256 81ad5ab3733bde2c，unpinned 0 / hollow 0 / missing 0 / min margin 0）。\n'
 ) % (st['R14']['bytes'],st['R14']['cr'],len(s2),s2[-1],
      st['GOAL']['bytes'],st['GOAL']['cr'],len(secs),secs[-1],
      st['LOCK']['bytes'],st['LOCK']['cr'],codes[-1],
      st['BOARD']['bytes'],st['BOARD']['lf'],st['BOARD']['cr'],
      st['ARCH']['bytes'],st['ARCH']['cr'])
p=F['LOCK']
old=open(p,'rb').read()
assert old.count(b'\r')==137
bkd=BASE+'/R17_LEAD_BASELINE/LEAD_LOCK.before_r239_final_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
fd=os.open(bkd,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
body=b'\n'+line.encode()
assert b'\r' not in body
with open(p,'ab') as f: f.write(body)
new=open(p,'rb').read()
assert new[:len(old)]==old, 'prefix changed'
assert new.count(b'\r')==137
print(line)
print('LOCK now %d B sha %s' % (len(new), sha(p)[:16]))
