import re
ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort()
JTGT=set();CALL={}
for a,b,m,o in rows:
    if m=='call':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm: CALL.setdefault(int(mm.group(1),16),[]).append(a)
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o): JTGT.add(int(o,16))
print("=== terminators in [0x6bb9a0,0x6bc0c0] ===")
for a,b,m,o in rows:
    if 0x6bb9a0<=a<=0x6bc0c0 and (m in ('ret','jmp') or (m.startswith('j') and m!='jmp')):
        tgt=int(o,16) if re.match(r'^0x[0-9a-f]+$',o) else None
        print("   %#x %-6s %-14s tgt_is_branchtarget=%s"%(a,m,o,(tgt in JTGT) if tgt else '-'))
print()
for t in (0x6bbed6,0x6bbf93,0x6bc033,0x6bb9a0,0x6bc08c):
    print("   %#x  jmptarget=%s calltarget=%s"%(t,t in JTGT,t in CALL))
print()
print("=== after 0x6bbed3 ret 0x10 ===")
for a,b,m,o in rows:
    if 0x6bbed3<=a<=0x6bbf00: print("   %#x %-6s %s"%(a,m,o))
