import os,hashlib
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
p='lead/next_re_20261117_r14/STATUS_BOARD.md'
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'STATUS_BOARD.md.r292d_boardfix.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
t=src.decode('utf-8')
assert t.count('看板第 292 轮（CR 0，188->198）')==1
t=t.replace('看板第 292 轮（CR 0，188->198）','看板第 292 轮（CR 0，188->204）')
open(p,'wb').write(t.encode('utf-8'))
back=open(p,'rb').read()
assert back.count(b'\r')==0
print("board fixed %s -> %s lf=%d bytes=%d"%(old[:8],sha(p)[:8],back.count(b'\n'),len(back)))
