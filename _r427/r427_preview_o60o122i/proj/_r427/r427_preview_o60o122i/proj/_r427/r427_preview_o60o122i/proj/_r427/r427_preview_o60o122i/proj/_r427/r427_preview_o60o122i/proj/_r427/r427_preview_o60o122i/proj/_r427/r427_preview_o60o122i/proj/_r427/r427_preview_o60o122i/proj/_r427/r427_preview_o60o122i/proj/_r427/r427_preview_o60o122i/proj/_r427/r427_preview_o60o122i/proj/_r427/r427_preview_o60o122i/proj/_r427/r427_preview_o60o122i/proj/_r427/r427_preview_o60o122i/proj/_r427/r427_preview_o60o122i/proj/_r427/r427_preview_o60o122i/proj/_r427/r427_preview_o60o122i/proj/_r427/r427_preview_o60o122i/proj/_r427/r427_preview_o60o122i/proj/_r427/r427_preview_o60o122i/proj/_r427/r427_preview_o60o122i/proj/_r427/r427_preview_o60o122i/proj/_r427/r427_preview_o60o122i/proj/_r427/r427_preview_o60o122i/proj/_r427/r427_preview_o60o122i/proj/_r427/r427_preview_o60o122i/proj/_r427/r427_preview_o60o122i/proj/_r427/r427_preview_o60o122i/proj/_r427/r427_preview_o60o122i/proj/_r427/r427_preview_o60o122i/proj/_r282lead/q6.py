import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
print("insn at 0x52ba5a:",[(hex(rows[idx[0x52ba5a]+k][0]),rows[idx[0x52ba5a]+k][2],rows[idx[0x52ba5a]+k][3]) for k in range(3)])
print("bytes 0x52ba51..0x52ba5f:",rd(0x52ba51,15).hex())
def callers(t):
    s='0x%x'%t
    return [("%x"%a,m) for a,b,m,o in rows if m in('call','jmp') and o==s]
for t in (0x52ba5a,0x530460,0x531680,0x5312a0,0x52cb90,0x4791f0,0x5fa620,0x6be176):
    print("callers 0x%x = %s"%(t,callers(t)))
