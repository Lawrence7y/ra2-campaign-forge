import re
ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
LO,HI=0x52d9a0,0x52e816
BODY=[r for r in rows if LO<=r[0]<=HI]
BS={r[0]:r for r in BODY}
def succ(a):
    r=BS[a]; m,o=r[2],r[3]
    i=IDX[a]; nxt=rows[i+1][0] if i+1<len(rows) else None
    out=[]
    if m in ('ret',): return out
    if m=='jmp':
        if re.match(r'^0x[0-9a-f]+$',o): out=[int(o,16)]
        return out
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o):
        t=int(o,16)
        if LO<=t<=HI: out.append(t)
        if nxt is not None and LO<=nxt<=HI: out.append(nxt)
        return out
    if nxt is not None and LO<=nxt<=HI: out.append(nxt)
    return out
# reachability from entry
seen={LO}; st=[LO]
while st:
    a=st.pop()
    for s in succ(a):
        if s not in seen: seen.add(s); st.append(s)
print("=== reachable insns from 0x52d9a0: %d / %d ==="%(len(seen),len(BODY)))
for t in (0x52db26,0x52db33,0x52db40,0x52db78,0x52dc07,0x52dce8,0x52dd08,0x52dd10,0x52e732,0x52e75f,0x52dcd5):
    print("   %#x reachable=%s"%(t,t in seen))
print()
print("=== does any reachable path reach 0x52db40 WITHOUT passing 0x52db33 ? ===")
# BFS tracking whether 52db33 visited
st=[(LO,False)]; ok=False; vis=set()
while st:
    a,v=st.pop()
    if a==0x52db40:
        if not v: ok=True
        continue
    for s in succ(a):
        k=(s, v or a==0x52db33)
        if k not in vis: vis.add(k); st.append(k)
print("   exists path to 0x52db40 avoiding 0x52db33:",ok)
print()
print("=== gate chain around 0x52db26..0x52db40 ===")
for a,b,m,o in BODY:
    if 0x52db19<=a<=0x52db40: print("   %#x %-12s %-6s %s"%(a,b,m,o))
print()
print("=== who jumps to 0x52db26 / falls into it ===")
for a,b,m,o in BODY:
    if m=='jmp' and o=='0x52db26': print("   %#x jmp 0x52db26"%a)
print("   prev insn before 0x52db26:",IDX[0x52db26],BS.get(rows[IDX[0x52db26]-1][0]))
print()
print("=== loop backedges and where 0x52d9c9 resumes to 0x52db09 ===")
print("   is 0x52db09 reachable from 0x52d9c9 without going through 0x52dc40? test path:")
print("   0x52d9c9..0x52da00 prefix:")
for a,b,m,o in BODY:
    if 0x52d9c9<=a<=0x52d9f0: print("      %#x %-6s %s"%(a,m,o))
