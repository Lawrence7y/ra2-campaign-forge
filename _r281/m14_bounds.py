import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,int(b,16),m,o))
# function starts: address after ret+nop padding, with prologue-ish first insn
starts=[]
for i in range(1,len(rows)):
    a,b,m,o=rows[i]
    pa,pb,pm,po=rows[i-1]
    if pm=='ret' or (pm=='nop' and pa>='530000'):
        if not ('530000'<=a<='531400'): continue
        starts.append((a,m,o))
print("== function starts in 0x530000..0x531400 (after ret/nop) ==")
for s in starts: print(s)
print("\n== 0x530460 exits ==")
i=[k for k,(a,b,m,o) in enumerate(rows) if a=='530460'][0]
j=[k for k,(a,b,m,o) in enumerate(rows) if a=='5312a0'][0]
cur=None
for a,b,m,o in rows[i:j]:
    if m in ('ret','jmp') and not (m=='jmp' and o.startswith('0x53')): print(a,m,o)
    if m=='ret': print("   ^ ret at",a)
print("\n== ctor 0x5b3c20 calls inside 0x530460..0x5312a0 ==")
cs=[a for a,b,m,o in rows[i:j] if m=='call' and o=='0x5b3c20']
print(len(cs),cs)
print("\n== 0x6be8b8..0x6be90d dtor call sites ==")
for a,b,m,o in rows:
    if '6be8b8'<=a<='6be910' and m=='call': print(a,m,o)
