#!/usr/bin/env python3
"""R224 v1: all E8 sites -> 0x7daf28 with host, 4 args, LCType id, dest expr.
Host detection = ret/retf/int3 boundary candidate whose LINEAR walk reaches the
site without crossing any ret/retf/int3 first (so it cannot jump across bodies).
Positive/negative controls included."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r224_r17')
from lib_r224 import L
from collections import Counter, defaultdict

SITE_T = 0x7daf28
sites = sorted(L.find_e8_calls_all_text(SITE_T))
print("sha256", L.SHA)
print("A0 total E8 sites -> 0x7daf28 : %d" % len(sites))

lo, hi = 0x7d6000, 0x7d6d00
cands = set()
a = lo
while a < hi:
    i = L._insn(a)
    if i is None:
        a += 1; continue
    if i.mnemonic in ('ret','retf','int3'):
        cands.add(i.address + i.size)
    a = i.address + i.size
cands = sorted(cands)
print("A1 ret-boundary entry candidates in [0x7d6000,0x7d6d00): %s" % [hex(x) for x in cands])

def reach(entry, site):
    p = entry; ins = []
    while p < site:
        i = L._insn(p)
        if i is None: return None
        if i.mnemonic in ('ret','retf','int3'): return None   # crossed a body end
        ins.append(i)
        p = i.address + i.size
        if len(ins) > 4000: return None
    return ins if p == site else None

def host_of(site):
    best = None
    for c in cands:
        if c > site: break
        ins = reach(c, site)
        if ins is not None and (best is None or c < best[0]):
            best = (c, ins)
    return best if best else (None, None)

rows = []
for s in sites:
    h, ins = host_of(s)
    if h is None:
        rows.append((s, None, None)); print("site %08x host UNKNOWN" % s); continue
    st = []
    for i in ins:
        m = i.mnemonic
        if m == 'push':
            st.append(i.op_str)
        elif m == 'pop' and st:
            st.pop()
        elif m == 'add' and i.op_str.startswith('esp, 0x'):
            v = int(i.op_str.split('0x')[1], 16); st = st[:max(0, len(st)-v//4)]
        elif m == 'sub' and i.op_str.startswith('esp, 0x'):
            pass
        elif m == 'lea' and i.op_str.startswith('esp, [esp - 0x'):
            v = int(i.op_str.split('- 0x')[1].rstrip(']'), 16); st = st[:max(0, len(st)-v//4)]
    rows.append((s, h, st))

print("\nA2 host map:")
byhost = defaultdict(list)
for s,h,st in rows: byhost[h].append(s)
for h in sorted(byhost, key=lambda x:(x is None, x or 0)):
    stt = L.stats(h) if h else {}
    print("  host %s insns=%s bytes=%s ret=%s rets=%s sites=%d" %
          (hex(h) if h else 'UNKNOWN', stt.get('insns'), stt.get('bytes'),
           stt.get('ret'), stt.get('rets'), len(byhost[h])))

print("\nA3 per-site table (arg1 flag / arg2 Locale / arg3 LCType / arg4 dest, plus depth):")
recs = []
for s,h,st in rows:
    if st is None: continue
    flag, locale, lctype, dest = st[-1], st[-2], st[-3], st[-4]
    print("  %08x host=%s depth=%d flag=%-4s Locale=%-22s LCType=%-8s dest=%s"
          % (s, hex(h) if h else 'UNK', len(st), flag, locale, lctype, dest))
    if lctype.startswith('0x'):
        recs.append((int(lctype,16), s, h, flag, locale, dest))

print("\nA4 LCType census:")
cnt = Counter(r[0] for r in recs)
print("  imm-LCType sites=%d  distinct ids=%d" % (len(recs), len(cnt)))
print("  ids: " + " ".join("0x%x" % k for k in sorted(cnt)))
print("  B1 bijection site<->id: %s" % ("TRUE" if len(recs)==len(cnt)==len(sites) else "FALSE"))
for r in sorted(recs):
    print("    id 0x%-5x site %08x host %s flag=%s Locale=%s dest=%s" % r)
print("\nA5 flag distribution:", dict(Counter(r[3] for r in recs)))
print("A6 Locale distribution:", dict(Counter(r[4] for r in recs)))
print("A7 dest distribution:", dict(Counter(r[5] for r in recs)))
print("\nA8 dest-vs-id injectivity (id -> set of dest):")
m = defaultdict(set)
for i,s,h,f,l,d in recs: m[i].add(d)
bad = {k:v for k,v in m.items() if len(v)>1}
print("  ids with >1 dest:", {hex(k):sorted(v) for k,v in bad.items()} or "none")

# --- controls ---
print("\n=== CONTROLS ===")
print("P1 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 :",
      L.SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
stt = L.stats(0x7daf28)
print("P2 0x7daf28 stats insns=123 rets=['0x7dafd4'] :",
      stt['insns']==123 and stt['rets']==['0x7dafd4'], stt['insns'], stt['rets'])
print("P3 every site's opcode byte is 0xE8 :", all(L.bytes_at(s,1)==b'\xe8' for s in sites))
# negative control: a call to a different target must not appear
other = L.find_e8_calls_all_text(0x7daf29)
print("N1 E8 sites -> 0x7daf29 (off-by-one target) =", len(other), "(expect 0):", len(other)==0)
print("N2 0x7daf28 itself is not inside its own site list:", 0x7daf28 not in sites)
print("N3 stack depth never < 4 at a site:", all(st is not None and len(st)>=4 for _,_,st in rows))
