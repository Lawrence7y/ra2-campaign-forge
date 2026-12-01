import re,collections
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
imm=re.compile(r'0x([0-9a-f]{6,8})',re.I)
tab=collections.defaultdict(list)
for a,b,m,o in rows:
    for h in imm.findall(o):
        v=int(h,16)
        if 0x884d80<=v<=0x884e80:
            tab[v].append((a,m,o))
print("== writes/reads to 0x884d80..0x884e80 (immediate operand) ==")
for v in sorted(tab):
    L=tab[v]
    wr=[x for x in L if re.match(r'mov|movzx|and|or|xor|add|sub|inc|dec|test|cmp|push|call|jmp|lea',x[1])]
    kinds=collections.Counter(x[1] for x in L)
    print(f"{v:#x}: n={len(L)} kinds={dict(kinds)}")
    if len(L)<=14:
        for a,m,o in L: print("    ",a,m,o)
print("\n== callers of 0x530460..0x531400 function starts ==")
starts=[a for a,b,m,o in rows if '530460'<=a<='531400' and m not in ()]
# just find call/jmp targeting that range
tgt=collections.defaultdict(list)
for a,b,m,o in rows:
    if m in ('call','jmp') and o.startswith('0x'):
        v=int(o,16)
        if 0x530460<=v<=0x531400:
            tgt[v].append((a,m))
for v in sorted(tgt):
    print(f"{v:#x}: {[(a,m) for a,m in tgt[v]]}")
