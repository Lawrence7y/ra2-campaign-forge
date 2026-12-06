import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
# 1) what is the callee that contains 0x52c59c? find function bounds and the return-check
def back(va):
    i=idx[va]
    for k in range(i,0,-1):
        if rows[k][2] in('ret','jmp') and rows[k+1][2]=='nop':
            return rows[k+1][0]
    return None
st=back(0x52c59c)
print("caller fn start (ret+nop boundary) = 0x%x"%st)
win=[r for r in rows if st<=r[0]<=0x52c9c3]
print("caller fn insns %d"%len(win))
print("\n== around 0x52c59c (call 0x530460) ==")
for a,b,m,o in win:
    if 0x52c580<=a<=0x52ca10: print(" %x %s %s"%(a,m,o))
