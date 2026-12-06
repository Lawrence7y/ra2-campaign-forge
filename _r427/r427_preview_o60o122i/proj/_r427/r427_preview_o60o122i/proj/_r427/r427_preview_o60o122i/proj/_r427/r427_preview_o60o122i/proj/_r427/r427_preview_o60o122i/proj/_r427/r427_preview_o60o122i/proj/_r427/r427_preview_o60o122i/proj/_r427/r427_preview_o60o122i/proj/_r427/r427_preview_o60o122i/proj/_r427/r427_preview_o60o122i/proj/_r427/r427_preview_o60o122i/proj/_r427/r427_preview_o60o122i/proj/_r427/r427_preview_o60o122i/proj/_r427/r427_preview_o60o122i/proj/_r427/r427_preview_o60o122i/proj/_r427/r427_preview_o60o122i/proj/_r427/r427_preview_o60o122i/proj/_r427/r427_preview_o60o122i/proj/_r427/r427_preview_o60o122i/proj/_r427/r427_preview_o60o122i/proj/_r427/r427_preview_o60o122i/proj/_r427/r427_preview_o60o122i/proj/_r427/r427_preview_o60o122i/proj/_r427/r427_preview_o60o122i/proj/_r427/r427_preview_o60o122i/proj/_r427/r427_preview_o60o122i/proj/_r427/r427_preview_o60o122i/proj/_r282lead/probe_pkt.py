import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),b,m,o))
idx={r[0]:i for i,r in enumerate(rows)}
def fn(va,lim=3000):
    i=idx[va]; out=[]
    for k in range(i,min(i+lim,len(rows))):
        out.append(rows[k])
        if rows[k][2] in('ret','jmp','iretd'): break
    return out
def callers(va):
    s='0x%x'%va
    return [("%x"%r[0],r[2]) for r in rows if r[2] in('call','jmp') and r[3]==s]
print("== callers of 0x699980 ==", callers(0x699980))
print("== callers of 0x697ad7-containing fn: window 0x697a80..0x697b40")
for a,b,m,o in rows:
    if 0x697a60<=a<=0x697b60: print(" %x %s %s"%(a,m,o))
B=fn(0x699980,400)
print("\n== 0x699980 body insns %d, head 60 =="%len(B))
for a,b,m,o in B[:60]: print(" %x %s %s"%(a,m,o))
print("\n== imm refs / strings inside body ==")
for a,b,m,o in B:
    if 'push 0x8' in o or ('mov ecx,' in o and '0x8' in o) or '0x7' in o or '0xa' in o: print(" %x %s %s"%(a,m,o))
print("\n== indirect calls in body ==")
for a,b,m,o in B:
    if m=='call' and 'ptr' in o: print(" %x %s %s"%(a,m,o))
