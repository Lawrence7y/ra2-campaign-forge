import os,hashlib,re,time
BASE='R17_LEAD_BASELINE'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def backup(p,tag):
    b=os.path.join(BASE,os.path.basename(p)+'.r292_'+tag+'.bak')
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    return b
R14='lead/next_re_20261117_r14/R14_COMMON.md'
LED='lead/GOAL_THREE_TARGETS_20261018.md'
LCK='lead/LEAD_LOCK'
BRD='lead/next_re_20261117_r14/STATUS_BOARD.md'
for p in (R14,LED,LCK,BRD):
    d=open(p,'rb').read(); print("%-50s bytes=%d cr=%d lf=%d sha=%s"%(os.path.basename(p),len(d),d.count(b'\r'),d.count(b'\n'),sha(p)[:12]))
