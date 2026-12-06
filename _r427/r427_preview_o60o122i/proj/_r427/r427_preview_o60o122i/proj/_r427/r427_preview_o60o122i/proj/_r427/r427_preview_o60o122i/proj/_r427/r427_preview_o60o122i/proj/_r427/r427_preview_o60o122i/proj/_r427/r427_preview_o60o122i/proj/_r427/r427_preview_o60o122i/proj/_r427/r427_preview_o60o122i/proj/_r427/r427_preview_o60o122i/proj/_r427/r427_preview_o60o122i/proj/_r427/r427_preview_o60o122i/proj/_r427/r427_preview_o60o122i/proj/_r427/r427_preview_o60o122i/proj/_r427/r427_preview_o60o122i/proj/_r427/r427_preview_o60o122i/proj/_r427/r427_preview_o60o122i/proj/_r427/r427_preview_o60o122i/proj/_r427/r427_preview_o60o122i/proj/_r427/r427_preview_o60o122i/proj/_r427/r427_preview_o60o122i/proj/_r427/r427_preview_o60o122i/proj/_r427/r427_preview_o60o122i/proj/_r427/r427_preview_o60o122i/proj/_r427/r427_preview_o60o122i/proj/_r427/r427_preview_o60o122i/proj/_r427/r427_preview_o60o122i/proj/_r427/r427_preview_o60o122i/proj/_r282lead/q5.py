import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
def fn(va,lim=500):
    i=idx[va]; out=[]
    for k in range(i,min(i+lim,len(rows))):
        out.append(rows[k])
        if rows[k][2] in('ret','jmp','iretd'): break
    return out
for t in (0x4790b0,0x5312a0):
    B=fn(t,120)
    print("===== 0x%x  %d insns  first byte %s ====="%(t,len(B),rows[idx[t]][1]))
    for a,b,m,o in B[:70]: print(" %x %s %s"%(a,m,o))
    print("   rets:",[hex(a) for a,b,m,o in B if m=='ret'])
    print("   calls-imm:",[( "%x"%a,o) for a,b,m,o in B if m=='call' and o.startswith('0x')][:20])
    print("   globals:",[("%x"%a,o) for a,b,m,o in B if 'ptr [0x8' in o][:15])
print("\n== callers of 0x4790b0 ==",[("%x"%a,m) for a,b,m,o in rows if m in('call','jmp') and o=='0x4790b0'])
print("== callers of 0x5312a0 ==",[("%x"%a,m) for a,b,m,o in rows if m in('call','jmp') and o=='0x5312a0'])
