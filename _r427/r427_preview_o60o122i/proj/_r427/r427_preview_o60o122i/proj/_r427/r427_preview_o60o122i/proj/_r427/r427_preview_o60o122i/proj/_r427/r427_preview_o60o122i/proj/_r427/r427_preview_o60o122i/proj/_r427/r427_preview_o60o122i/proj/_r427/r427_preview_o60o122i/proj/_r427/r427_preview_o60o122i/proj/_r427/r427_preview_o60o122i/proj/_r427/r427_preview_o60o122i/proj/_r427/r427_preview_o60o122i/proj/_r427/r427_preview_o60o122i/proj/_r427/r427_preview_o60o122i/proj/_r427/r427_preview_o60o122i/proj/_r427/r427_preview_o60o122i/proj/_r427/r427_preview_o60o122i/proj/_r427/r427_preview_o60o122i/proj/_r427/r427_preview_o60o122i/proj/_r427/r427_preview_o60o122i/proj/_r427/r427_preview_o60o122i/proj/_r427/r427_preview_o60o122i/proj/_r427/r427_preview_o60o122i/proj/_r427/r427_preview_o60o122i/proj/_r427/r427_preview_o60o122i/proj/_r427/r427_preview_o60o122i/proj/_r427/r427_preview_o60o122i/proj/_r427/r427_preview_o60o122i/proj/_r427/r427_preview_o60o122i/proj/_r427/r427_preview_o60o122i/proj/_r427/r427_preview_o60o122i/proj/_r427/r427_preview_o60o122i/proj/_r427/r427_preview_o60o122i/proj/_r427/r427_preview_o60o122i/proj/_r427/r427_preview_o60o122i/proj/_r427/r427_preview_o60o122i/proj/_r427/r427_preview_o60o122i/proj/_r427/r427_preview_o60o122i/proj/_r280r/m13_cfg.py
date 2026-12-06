import re,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
ADDR=[r[0] for r in rows]
CALL={};JTGT=set()
for a,b,m,o in rows:
    if m=='call':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm: CALL.setdefault(int(mm.group(1),16),[]).append(a)
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o): JTGT.add(int(o,16))
print("=== S1 owner boundary of call site 0x6bc08c ===")
for t in (0x6bb9a0,0x6bbf93,0x6bbfa0):
    print("   %#x : calltarget=%s jmptarget=%s callers=%s"%(t,t in CALL,t in JTGT,[hex(x) for x in sorted(CALL.get(t,[]))]))
print("   rets in [0x6bb9a0,0x6bc0a0]:",[hex(r[0]) for r in rows if 0x6bb9a0<=r[0]<=0x6bc0a0 and r[2]=='ret'])
print("   context around 0x6bbed3 and 0x6bbf93:")
for a,b,m,o in rows:
    if 0x6bbec0<=a<=0x6bbfb0: print("      %#x %-12s %-7s %s"%(a,b,m,o))
