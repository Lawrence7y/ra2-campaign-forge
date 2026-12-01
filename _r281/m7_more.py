import re,collections
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
def win(lo,hi):
    for a,b,m,o in rows:
        if lo<=a<=hi: print(a,b,m,o)
def refs(t):
    pat=re.compile(r'(^|[\s,\[])'+re.escape(t)+r'($|[\s,\]])',re.I)
    return [(a,m,o) for a,b,m,o in rows if pat.search(o)]
print("== refs 0x40d540 / 0x40d3c0 / 0x40d400 / 0x40d340 / 0x40d380 ==")
for t in ['0x40d540','0x40d3c0','0x40d400','0x40d340','0x40d380']:
    print(t, refs(t))
print("\n== shutdown 0x6be8a0..0x6be920 ==")
win('6be8a0','6be920')
print("\n== 0x479340..0x4793e0 ==")
win('479340','4793e0')
print("\n== 0x530460 head 0x530460..0x5304ff ==")
win('530460','5304ff')
