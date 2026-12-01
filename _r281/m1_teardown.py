import re,collections
P='_r281_lead/insn.tsv'
src=re.compile(r'^\W*0x[0-9a-f]+')
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t')
        rows.append((a,b,m,o))
print("rows",len(rows))
def win(lo,hi):
    out=[]
    for a,b,m,o in rows:
        if lo<=a<=hi: out.append((a,b,m,o))
    return out
def refs(target):
    # direct call/jmp and lea/mov/mov-chain refs to target
    pat=re.compile(r'(^|[\s,\[])'+re.escape(target)+r'($|[\s,\]])',re.I)
    hit=[]
    for a,b,m,o in rows:
        if pat.search(o): hit.append((a,m,o))
    return hit
for t in ['0x530460','0x531680','0x52cd70','0x5256f0','0x535a70','0x884d90','0x884da8','0x884dc0','0x884de0','0x884e50','0x884e54']:
    r=refs(t)
    kinds=collections.Counter(m for _,m,_ in r)
    print(f"\n## {t}: {len(r)} refs  {dict(kinds)}")
    for a,m,o in r[:40]:
        print("   ",a,m,o)
