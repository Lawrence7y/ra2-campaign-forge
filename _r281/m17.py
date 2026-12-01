import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
seg=[(a,m,o) for a,b,m,o in rows if '6be5c0'<=a<='6bea10']
print("== is 0x87e738 in shutdown seg? ==", [x for x in seg if '87e738' in x[2]])
print("== is 0x884da* / 0x884de* referenced in seg? ==")
for x in seg:
    if re.search(r'884d(a[0-9a-f]|e[0-9a-f])', x[2]): print("  ",x)
print("\n== full release list (mov ecx,[g] then call [reg]) count ==")
gm=re.compile(r'^mov\s+ecx, dword ptr \[(0x8[0-9a-f]{5})\]$')
rel=[(a,int(gm.match(m+' '+o).group(1),16)) for a,m,o in seg if m=='mov' and gm.match(m+' '+o)]
print(len(rel), [hex(v) for a,v in rel])
print("\n== 0x884dc0 element drain sites (0x884dc4/0x884dd0) ==")
for a,b,m,o in rows:
    if re.search(r'(^|[\s,\[])0x884d(c4|c8|d0|d4)($|[\s,\]])',o): print(a,m,o)
