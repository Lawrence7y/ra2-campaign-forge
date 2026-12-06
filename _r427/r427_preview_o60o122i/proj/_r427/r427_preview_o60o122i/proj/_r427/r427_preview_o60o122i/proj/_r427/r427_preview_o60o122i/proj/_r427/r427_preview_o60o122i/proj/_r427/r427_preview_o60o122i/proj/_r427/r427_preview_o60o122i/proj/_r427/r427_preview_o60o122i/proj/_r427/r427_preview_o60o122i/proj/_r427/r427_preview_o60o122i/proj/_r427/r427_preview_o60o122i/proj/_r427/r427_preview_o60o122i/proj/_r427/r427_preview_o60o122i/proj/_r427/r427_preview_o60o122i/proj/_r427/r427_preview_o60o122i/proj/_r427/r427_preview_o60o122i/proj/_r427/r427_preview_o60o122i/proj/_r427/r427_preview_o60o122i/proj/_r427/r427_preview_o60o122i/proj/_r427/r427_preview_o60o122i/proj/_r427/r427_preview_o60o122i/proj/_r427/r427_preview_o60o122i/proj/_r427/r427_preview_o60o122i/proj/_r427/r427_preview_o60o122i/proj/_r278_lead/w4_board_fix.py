import os, hashlib, time
D='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
B=D+'/R17_LEAD_BASELINE'
BR=D+'/STATUS_BOARD.md'
STAMP=time.strftime('%Y%m%d_%H%M%S')
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def cnt(p):
    d=open(p,'rb').read(); return d.count(b'\r'),d.count(b'\n'),len(d)
old=open(BR,'rb').read()
old_sha=sha(BR); cr,lf,n=cnt(BR)
assert cr==0
t=old.decode('utf-8')
NEEDLE='(6) 门禁维护：R14_COMMON 新增 2.336 尚未进 C16 逐节下界表（unpinned 1 ≤ 上限 2），下轮须显式重钉 C16_FLOORS 并同步 C16_FLOORS_SHA256。禁投项与元审计红线不变'
REPL='(6) 门禁维护：本轮已完成 C16 显式重钉（补 336:5504 = 实测 11008 B 下取整一半），条目 323 -> 324，C16_FLOORS_SHA256 d336225f… -> da9c71b4…，重钉后 check_disc exit 0（31 项 live check、324 节全钉 unpinned 0、min margin 0）。禁投项与元审计红线不变'
assert NEEDLE in t
new=t.replace(NEEDLE,REPL,1).encode('utf-8')
assert new.count(b'\r')==0
b=B+'/STATUS_BOARD.md.before_r282c_C16_'+STAMP+'.bak'
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
assert sha(b)==old_sha
fd=os.open(BR,os.O_WRONLY|os.O_TRUNC)
with os.fdopen(fd,'wb') as f: f.write(new)
assert open(BR,'rb').read()==new
cr2,lf2,n2=cnt(BR)
print('board ok cr=%d lf=%d bytes=%d dLF=%+d'%(cr2,lf2,n2,lf2-lf))
