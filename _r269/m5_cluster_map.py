import re,struct,sys
d=open('ra2bench/gamemd.exe','rb').read()
lines=open('/tmp/r268_text.dis',encoding='utf-8',errors='replace').read().splitlines()
pat=re.compile(r'^\s*([0-9a-fA-F]{6,8}):\t(.*)$')
recs=[]
for i,l in enumerate(lines):
    m=pat.match(l)
    if m: recs.append((int(m.group(1),16),m.group(2).strip(),i+1))
addr2i={r[0]:k for k,r in enumerate(recs)}
START,END=0x40ad60,0x40b400
sel=[r for r in recs if START<=r[0]<END]
print("instructions in [%#x,%#x): %d"%(START,END,len(sel)))
STOPS={'ret','retl','nop','jmp','int3'}
def ops(t):
    # split mnemonic/operands
    t=t.replace('\t',' ')
    mm=re.match(r'^(\S+)\s*(.*)$',t)
    return mm.group(1),mm.group(2)
WRITE_PREFIX=('fst','mov','movl','movw','movb','fstp')
funcs=[];cur=None
for va,txt,ln in sel:
    mn,ops_s=ops(txt)
    if cur is None: cur={'va':va,'ins':[]}
    cur['ins'].append((va,mn,ops_s,txt,ln))
    if mn in ('ret','retl'):
        funcs.append(cur); cur=None
if cur: funcs.append(cur)
print("functions delimited by ret: %d"%len(funcs))
slot=re.compile(r'0x(8[0-9a-f]{6})\b')
rows=[]
for f in funcs:
    w=[];r=[];callees=[]
    for va,mn,o,txt,ln in f['ins']:
        for m in slot.finditer(o):
            v=int(m.group(1),16)
            if v<0x800000: continue
            if mn.startswith('fst') or mn.startswith('mov'):
                # destination is first operand
                first=o.split(',')[0]
                if ('0x%08x'%v) in first: w.append(v)
                else: r.append(v)
            else: r.append(v)
        if mn in ('call','jmp') and re.search(r'0x[0-9a-f]+',o): callees.append(o)
    rows.append((f['va'],f['ins'][-1][0],sorted(set(w)),sorted(set(r)),callees))
print("\nva        end       writes                                   reads(slots)                 callees")
for va,end,w,r,c in rows:
    print("%08x %08x  W=%s  R=%s  C=%s"%(va,end,",".join("%x"%x for x in w) or "-",",".join("%x"%x for x in r) or "-",",".join(c) or "-"))
allW={};allR={}
for va,end,w,r,c in rows:
    for x in w: allW.setdefault(x,[]).append(va)
    for x in r: allR.setdefault(x,[]).append(va)
print("\ndistinct write slots (%d):"%len(allW))
for k in sorted(allW): print("  %#010x <- %d funcs %s"%(k,len(allW[k]),",".join("%x"%v for v in allW[k])))
print("\nwrite slots outside 0x87f500..0x87f700 and 0x87e8a0..0x87e8d0:")
for k in sorted(allW):
    if not (0x87f500<=k<0x87f700 or 0x87e8a0<=k<0x87e8d0): print("  OUTSIDE %#010x"%k)
