import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t')
        v=int(a,16)
        if 0x52ba60<=v<=0x52ca00: rows.append((v,b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
def cstr(va,maxn=100):
    b=rd(va,maxn) or b''
    z=b.find(b'\0'); return (b[:z] if z>=0 else b).decode('latin1')
print("window insns",len(rows))
# epilogues: add esp,0x2f30 followed by ret  (or ret 0x10)
print("\n== epilogues (add esp, 0x2f30) ==")
for k,(a,b,m,o) in enumerate(rows):
    if m=='add' and o=='esp, 0x2f30':
        tail=rows[k+1:k+3]
        pre=rows[max(0,k-6):k]
        print(" @%x  next=%s"%(a,' | '.join("%s %s"%(t[2],t[3]) for t in tail)))
        for pa,pb,pm,po in pre: print("      %x %s %s"%(pa,pm,po))
print("\n== all calls with string args ==")
for k,(a,b,m,o) in enumerate(rows):
    if m=='call':
        s=''
        for pa,pb,pm,po in rows[max(0,k-2):k]:
            if pm=='push' and po.startswith('0x8'): s=cstr(int(po,16))
        if s: print(" %x call %s  \"%s\""%(a,o,s))
print("\n== callers of 0x52ba60 ==",[("%x"%r[0],r[2]) for r in rows if False])
