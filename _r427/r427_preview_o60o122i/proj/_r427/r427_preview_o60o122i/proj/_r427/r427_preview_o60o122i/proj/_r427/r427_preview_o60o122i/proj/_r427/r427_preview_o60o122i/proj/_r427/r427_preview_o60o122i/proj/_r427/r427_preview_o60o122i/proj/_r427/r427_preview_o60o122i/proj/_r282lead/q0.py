import collections
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),m,o))
idx={r[0]:i for i,r in enumerate(rows)}
print("total",len(rows))
# 1) 0x406d40 bounds: walk back to previous ret/nop pad, forward to ret/jmp
i=idx[0x406d40]
print("== 0x406d40 window ==")
for k in range(i, i+40):
    a,m,o=rows[k]; print(" %x %s %s"%(a,m,o))
# 2) callers of 0x406d40
print("\n== callers of 0x406d40 ==")
for a,m,o in rows:
    if m in('call','jmp') and o=='0x406d40': print(" %x %s"%(a,m))
# 3) all refs to 0x884da8 / 0x884de0 (as literal)
def refs(addr):
    s='0x%x'%addr; out=[]
    for a,m,o in rows:
        if s in o: out.append((a,m,o))
    return out
for t in (0x884da8,0x884de0,0x884dc0):
    r=refs(t); print("\n== refs to 0x%x : %d =="%(t,len(r)))
    for a,m,o in r: print(" %x %s %s"%(a,m,o))
