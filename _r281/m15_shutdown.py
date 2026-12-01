import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
seg=[(a,b,m,o) for a,b,m,o in rows if '6be5d0'<=a<='6bea00']
rel=[];zero=[]
gm=re.compile(r'\[(0x8[0-9a-f]{5})\]')
for a,b,m,o in seg:
    g=gm.search(o)
    if not g: continue
    va=int(g.group(1),16)
    if m=='mov' and re.match(r'ecx, dword ptr',o): rel.append((a,va))
    if m=='mov' and re.match(r'dword ptr \[0x8[0-9a-f]{5}\], ebx',o): zero.append((a,va))
print("releases/free-load:",len(rel))
for a,va in rel: print("  ",a,hex(va))
print("zero-stores:",len(zero))
for a,va in zero: print("  ",a,hex(va))
rv={va for _,va in rel}; zv={va for _,va in zero}
print("\nreleased-not-zeroed:",[hex(v) for v in sorted(rv-zv)])
print("zeroed-not-released:",[hex(v) for v in sorted(zv-rv)])
# loader writes
ld=[(a,b,m,o) for a,b,m,o in rows if '530460'<=a<='531293']
wr={}
for a,b,m,o in ld:
    mm=re.match(r'dword ptr \[(0x8[0-9a-f]{5})\], (eax|ebp)$',o)
    if m=='mov' and mm: wr.setdefault(int(mm.group(1),16),[]).append(a)
print("\nloader-written globals (mov [g],eax|ebp):")
for v in sorted(wr): print("  ",hex(v),wr[v], "IN_SHUTDOWN_REL" if v in rv else "!!! NOT RELEASED")
