import re
TSV='_r281_lead/insn.tsv'
rows=[]
with open(TSV) as f:
    for ln in f:
        p=ln.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except: continue
        rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); idx={r[0]:i for i,r in enumerate(rows)}
calltgt={}
for a,b,m,o in rows:
    if m=='call':
        m2=re.match(r'^0x([0-9a-f]+)$',o)
        if m2: calltgt.setdefault(int(m2.group(1),16),[]).append(a)
def find_start(a):
    i=idx[a]; j=i
    while j>0:
        j-=1
        pa,pb,pm,po=rows[j]
        if pa in calltgt and pa<=a: return pa
        if pm=='ret':
            k=j+1
            while k<len(rows) and rows[k][2]=='nop': k+=1
            if k<len(rows) and rows[k][0]<=a: return rows[k][0]
            return None
    return None
print("== caller chain upward from 0x6bc08c ==")
cur=0x6bc08c
seen=set()
for depth in range(8):
    st=find_start(cur)
    if st is None:
        print("  depth%d: call@%#x -> start UNRESOLVED"%(depth,cur)); break
    cs=sorted(calltgt.get(st,[]))
    print("  depth%d: call@%#x -> func %#x ; direct callers=%d %s"%(depth,cur,st,len(cs),[hex(x) for x in cs[:14]]))
    if st in seen: break
    seen.add(st)
    if not cs: break
    cur=cs[0]
print()
print("== is 0x52f620 reachable from recording-loader 0x48cd91..0x48cfcb (direct only)? ==")
print("  direct callers of 0x52f620:",[hex(x) for x in sorted(calltgt.get(0x52f620,[]))])
print("  within 0x48cd00..0x48d000:",[hex(x) for x in sorted(calltgt.get(0x52f620,[])) if 0x48cd00<=x<0x48d000])
print()
print("== body of 0x52f620: does it touch 0xa8d5f8 / 0xa8ed6b / 0xa8d60e ==")
body=[r for r in rows if 0x52f620<=r[0]<=0x52fb40]
print("  insn count in [0x52f620,0x52fb40] =",len(body))
for a,b,m,o in body:
    if any(k in o for k in ('0xa8d5f8','0xa8ed6b','0xa8d60e','0xa8eb60','0xa8d58c','0xa8e960','0xa8eb88')):
        print("   %#x %-8s %-6s %s"%(a,b,m,o))
print()
print("== 0x52f9e0..0x52fa00 context (bit2 setter gate) ==")
for a,b,m,o in rows:
    if 0x52f9a0<=a<=0x52fa30: print("   %#x %-12s %-7s %s"%(a,b,m,o))
