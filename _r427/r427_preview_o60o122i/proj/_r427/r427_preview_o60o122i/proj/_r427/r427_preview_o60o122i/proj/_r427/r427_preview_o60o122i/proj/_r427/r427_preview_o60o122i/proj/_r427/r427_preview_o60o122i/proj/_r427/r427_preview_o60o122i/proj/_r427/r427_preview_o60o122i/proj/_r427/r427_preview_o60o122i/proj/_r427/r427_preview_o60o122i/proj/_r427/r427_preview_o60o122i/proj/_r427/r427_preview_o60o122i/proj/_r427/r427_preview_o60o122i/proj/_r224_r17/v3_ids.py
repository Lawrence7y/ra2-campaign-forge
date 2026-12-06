#!/usr/bin/env python3
"""R224 v3: first-hand id->dest-offset map, flag groups, and the
ANSI-arm decimal-string decoder of 0x7daf28 (arg1==0 path)."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r224_r17')
from lib_r224 import L
from collections import Counter, defaultdict

SITE_T=0x7daf28
sites=sorted(L.find_e8_calls_all_text(SITE_T))
lo,hi=0x7d6000,0x7d6d00
cands=set(); a=lo
while a<hi:
    i=L._insn(a)
    if i is None: a+=1; continue
    if i.mnemonic in ('ret','retf','int3'): cands.add(i.address+i.size)
    a=i.address+i.size
cands=sorted(cands)
def reach(e,s):
    p=e; ins=[]
    while p<s:
        i=L._insn(p)
        if i is None or i.mnemonic in ('ret','retf','int3'): return None
        ins.append(i); p=i.address+i.size
        if len(ins)>4000: return None
    return ins if p==s else None
def host(s):
    best=None
    for c in cands:
        if c>s: break
        ins=reach(c,s)
        if ins is not None and (best is None or c<best[0]): best=(c,ins)
    return best or (None,None)

recs=[]
for s in sites:
    h,ins=host(s)
    st=[]
    for i in ins:
        m=i.mnemonic
        if m=='push': st.append((i.op_str,i.address))
        elif m=='pop' and st: st.pop()
        elif m=='add' and i.op_str.startswith('esp, 0x'):
            v=int(i.op_str.split('0x')[1],16); st=st[:max(0,len(st)-v//4)]
        elif m=='lea' and i.op_str.startswith('esp, [esp - 0x'):
            v=int(i.op_str.split('- 0x')[1].rstrip(']'),16); st=st[:max(0,len(st)-v//4)]
    flag  = st[-1][0]
    locale= st[-2][0]
    lctype= st[-3][0]
    dest  = st[-4][0]
    if not lctype.startswith('0x'):
        print("SHIFT site %08x stack=%s" % (s, [x[0] for x in st[-6:]]))
    # resolve dest: previous 'lea reg,[esi+off]' or 'mov esi,imm' for the pushed text
    doff=None; dbase=None
    for i in reversed(ins):
        if i.address>=s: continue
        o=i.op_str
        if i.mnemonic=='lea' and o.startswith(dest+', [esi + 0x'):
            doff=int(o.split('0x')[-1].rstrip(']'),16); break
        if i.mnemonic=='lea' and o.startswith(dest+', [esi]'):
            doff=0; break
        if i.mnemonic=='lea' and o.startswith(dest+', [esi - 0x'):
            doff=-int(o.split('- 0x')[1].rstrip(']'),16); break
        if i.mnemonic=='lea' and o.startswith(dest+', [esi + 0x')==False and False: break
        if i.mnemonic=='mov' and o.startswith(dest+', 0x') and dest=='esi':
            dbase=int(o.split(', ')[1],16); break
    recs.append((int(lctype,16), s, h, flag, locale, dest, doff, dbase))

print("sha256",L.SHA)
print("sites=%d hosts=%s"%(len(recs), sorted({hex(r[2]) for r in recs})))
print("\nid      site      host      flag  Locale               dest   off   base")
for r in sorted(recs):
    print("0x%-5x %08x  %s  %-4s  %-20s %-5s %-5s %s"%(r[0],r[1],hex(r[2]),r[3],r[4],r[5],
          str(r[6]) if r[6] is not None else '-', hex(r[7]) if r[7] else '-'))
print("\nflag->id groups:")
g=defaultdict(list)
for r in recs: g[r[3]].append(r[0])
for k in g: print("  flag %-4s n=%d ids=%s"%(k,len(g[k])," ".join("0x%x"%x for x in sorted(g[k]))))
print("\noffset collisions (two ids -> same (host,off)):")
seen=defaultdict(list)
for r in recs:
    if r[6] is not None: seen[(r[2],r[6])].append(r[0])
for k in sorted(seen):
    if len(seen[k])>1: print("  host %s off %s -> ids %s"%(hex(k[0]),hex(k[1]),[hex(x) for x in seen[k]]))
print("  (none printed = injective)")
