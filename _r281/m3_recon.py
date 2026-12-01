import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
idx={a:i for i,(a,b,m,o) in enumerate(rows)}
def win(lo,hi,c=300):
    n=0
    for a,b,m,o in rows:
        if lo<=a<=hi:
            print(a,b,m,o); n+=1
            if n>c: print('...'); break
def refs(t):
    pat=re.compile(r'(^|[\s,\[])'+re.escape(t)+r'($|[\s,\]])',re.I)
    return [(a,m,o) for a,b,m,o in rows if pat.search(o)]
for t in ['0x884ddc','0x884e34','0x884e2c','0x884dd8','0x884e60','0x884e64','0x87e738','0x884e38','0x884e3c']:
    r=refs(t); print(f"## {t}: {len(r)}"); 
    for a,m,o in r: print("   ",a,m,o)
print("\n== 0x699cf0..0x699d80 ==")
win('699cf0','699d80')
