#!/usr/bin/env python3
"""R224 AUDIT (deepseek, read-only). Independent re-measure of C1..C14.
No full-.text disasm(): naive byte scans + region-limited linear decode + L.cfg()."""
import sys, os
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import capstone, pefile
from collections import Counter, defaultdict

EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
print("S0 image sha256 =", L.SHA, "MATCH_EXPECT =", L.SHA == EXPECT)
print("S0 .text = [%#x,%#x) size=%d ; file_size=%d" % (L.TLO, L.THI, L.THI - L.TLO, len(L._DATA)))
print("S0 sections:", [(n, hex(v), vs, hex(raw), rsz) for n, v, vs, raw, rsz in L.SECS])

# light capstone (no detail) for region-limited linear decode
MDL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MDL.detail = False
MDL.skipdata = False

def lin(lo, hi):
    """linear decode of [lo,hi); returns list of (addr,size,mn,ops) plus stops on gap"""
    out, a = [], lo
    blob = L.bytes_at(lo, hi - lo)
    for i in MDL.disasm(blob, lo):
        out.append((i.address, i.size, i.mnemonic, i.op_str))
    return out

def off2va(off):
    for n, v, vs, raw, rsz in L.SECS:
        if raw <= off < raw + rsz:
            return v + (off - raw)
    return None

def va2off(va):
    return L.off_of(va)

IAT = {}
_PE = pefile.PE(L.PATH, fast_load=True)
_PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
for e in _PE.DIRECTORY_ENTRY_IMPORT:
    dn = e.dll.decode() if isinstance(e.dll, bytes) else e.dll
    for i in e.imports:
        IAT[i.address] = dn + "!" + (i.name.decode() if i.name else "ord%d" % i.ordinal)

def body(entry):
    ins = L.cfg(entry)
    return ins, set(i.address for i in ins)

def rets_of(ins):
    return [i.address for i in ins if i.mnemonic in ('ret', 'retf')]

# ---------------------------------------------------------------- C1 / C2
print("\n" + "=" * 78 + "\n[C1] 0x7daf28")
i1, s1 = body(0x7daf28)
st = L.stats(0x7daf28)
print("  insns=%d bytes=%d rets=%s last=%s" % (len(i1), st['bytes'], [hex(x) for x in rets_of(i1)], st['last']))
span_end = max(x.address + x.size for x in i1)
print("  span=[%#x,%#x) span_len=%d" % (0x7daf28, span_end, span_end - 0x7daf28))
print("  C1 insns==123 ->", len(i1) == 123, "| bytes==312 ->", st['bytes'] == 312,
      "| unique ret 0x7dafd4 ->", rets_of(i1) == [0x7dafd4])

print("\n[C2] 0x7dc5dc / 0x7dc4c9")
for e in (0x7dc5dc, 0x7dc4c9):
    ins = L.cfg(e); ste = L.stats(e)
    se = max(x.address + x.size for x in ins)
    print("  %#x insns=%d bytes=%d rets=%s span=[%#x,%#x)" % (e, len(ins), ste['bytes'],
          [hex(x) for x in rets_of(ins)], e, se))
    # look for pop eax; ret (58 c3) and any 'pop eax' immediately followed by ret in span
    raw = L.bytes_at(e, se - e)
    hits = []
    k = raw.find(b'\x58\xc3')
    while k >= 0:
        hits.append(e + k); k = raw.find(b'\x58\xc3', k + 1)
    print("     raw '58 c3' (pop eax;ret) inside span:", [hex(x) for x in hits])
    # disassemble from each SEH handler-ish address reported by e1, to end of span
    for h in ([0x7dc586] if e == 0x7dc4c9 else [0x7dc69f]):
        d = lin(h, se)
        print("     linear from SEH handler %#x (first 12): %s" % (h, [(hex(a), m, o) for a, s_, m, o in d[:12]]))
        print("     tail-of-handler region rets:", [hex(a) for a, s_, m, o in d if m in ('ret', 'retf')][:4])
        pops = [(hex(a), o) for a, s_, m, o in d if m == 'pop']
        print("     handler pop insns:", pops[:6])

# ---------------------------------------------------------------- C3
print("\n" + "=" * 78 + "\n[C3] E8 sites")
sites = sorted(L.find_e8_calls_all_text(0x7daf28))
sites29 = sorted(L.find_e8_calls_all_text(0x7daf29))
print("  naive .text E8-scan -> 0x7daf28 : %d" % len(sites))
print("  naive .text E8-scan -> 0x7daf29 : %d  %s" % (len(sites29), sites29))
lo_s, hi_s = min(sites), max(sites)
print("  site range: [%#x,%#x]" % (lo_s, hi_s))
# validate each is a real instruction start via region linear decode
W0, W1 = 0x7d5f00, 0x7d6c00
linw = lin(W0, W1)
lmap = {a: (s_, m, o) for a, s_, m, o in linw}
starts = set(lmap)
print("  linear decode [%#x,%#x): insns=%d ; last end=%#x" % (W0, W1, len(linw), linw[-1][0] + linw[-1][1]))
bad = [s for s in sites if s not in starts]
print("  sites NOT instruction-start-aligned in linear sweep: %s" % ([hex(x) for x in bad] or "none"))
print("  all sites' opcode byte == 0xE8:", all(L.bytes_at(s, 1) == b'\xe8' for s in sites))
calls_targeting = [(a, o) for a, s_, m, o in linw if m == 'call' and o == '0x7daf28']
print("  real 'call 0x7daf28' instructions in linear sweep: %d" % len(calls_targeting))
print("  C3 = 62 / 0 ->", len(sites) == 62 and len(sites29) == 0)

# ---------------------------------------------------------------- C4
print("\n" + "=" * 78 + "\n[C4] host functions")
# entry candidates = address right after ret/retf/int3 in the window
ent = sorted(set(a + lmap[a][0] for a in starts
                 if lmap[a][1] in ('ret', 'retf', 'int3') and a >= W0))
ent = [x for x in ent if x < W1]
print("  entry candidates in window (%d): %s" % (len(ent), [hex(x) for x in ent]))
cand_cfg = {}
def contain(entry, site):
    if entry not in cand_cfg:
        ins = L.cfg(entry)
        cand_cfg[entry] = (ins, set(i.address for i in ins))
    return cand_cfg[entry][1]

host = {}
for s in sites:
    ok = None
    for c in reversed([x for x in ent if x <= s]):
        if s in contain(c, s):
            ok = c; break
    host[s] = ok
byhost = defaultdict(list)
for s, h in host.items():
    byhost[h].append(s)
print("  host census:")
for h in sorted(byhost, key=lambda x: (x is None, x)):
    ins = cand_cfg.get(h, ([], set()))[0]
    r = rets_of(ins)
    print("    host %s sites=%d  body_insns=%d rets=%s span_end=%#x" %
          (hex(h) if h else 'NONE', len(byhost[h]),
           len(ins), [hex(x) for x in r][:4],
           (max(i.address + i.size for i in ins) if ins else 0)))
print("  expected 0x7d6146(43)/0x7d6624(3)/0x7d68fb(15)/0x7d6aa2(1) ->",
      {hex(k): len(v) for k, v in byhost.items()} == {0x7d6146: 43, 0x7d6624: 3, 0x7d68fb: 15, 0x7d6aa2: 1})
# cross-check with the linear-prev-ret method (v1 style)
lh = {}
for s in sites:
    prevs = [x for x in ent if x <= s]
    lh[s] = prevs[-1] if prevs else None
print("  linear-prev-ret-boundary host map == CFG-containment host map:",
      lh == host, "| linear counts:", dict(Counter(lh.values())))

# ---------------------------------------------------------------- C5 / C6
print("\n" + "=" * 78 + "\n[C5][C6] args at each site (backward 4 pushes in linear sweep)")
recs = []
fail = []
for s in sites:
    idx = [k for k, (a, s_, m, o) in enumerate(linw) if a == s]
    if not idx:
        fail.append((s, 'not-in-sweep')); continue
    k = idx[0]
    prev = linw[max(0, k - 4):k]
    if len(prev) != 4 or any(p[2] != 'push' for p in prev):
        fail.append((s, [(hex(p[0]), p[2], p[3]) for p in prev])); continue
    p1, p2, p3, p4 = prev  # push order: arg4,arg3,arg2,arg1
    def imm(p):
        o = p[3].strip()
        return int(o, 16) if o.startswith('0x') and ',' not in o and '[' not in o else None
    recs.append(dict(site=s, host=host[s], arg1=p4[3], arg2=p3[3], arg3=p2[3], arg4=p1[3],
                     i1=imm(p4), i2=imm(p3), i3=imm(p2), i4=imm(p1)))
print("  sites with 4 clean pushes: %d ; problem sites: %s" % (len(recs), fail[:6]))
ids = [r['i3'] for r in recs]
print("  arg3(LCType) all immediate:", all(x is not None for x in ids))
c5 = [x for x in ids if x is not None]
print("  distinct LCType = %d of %d" % (len(set(c5)), len(c5)))
print("  LCType set: " + ",".join(hex(x) for x in sorted(set(c5))))
EXP5 = [0xe, 0xf, 0x10] + list(range(0x14, 0x1b)) + [0x1f, 0x20] + list(range(0x28, 0x58)) + [0x1003, 0x1004]
print("  expected set size=%d ; measured size=%d ; equal=%s" % (len(EXP5), len(set(c5)), set(EXP5) == set(c5)))
print("  measured-minus-expected:", [hex(x) for x in sorted(set(c5) - set(EXP5))],
      " expected-minus-measured:", [hex(x) for x in sorted(set(EXP5) - set(c5))])
a1 = Counter(r['arg1'] for r in recs)
print("  arg1 (wide flag) distribution:", dict(a1))
zero = [r for r in recs if r['i1'] == 0]
print("  arg1==0 count=%d LCType set=%s" % (len(zero), sorted(hex(r['i3']) for r in zero)))
print("  C6 expected {0x19,0x1a,0x52..0x57} ->",
      sorted(r['i3'] for r in zero) == [0x19, 0x1a, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57])
print("  arg2 distribution:", dict(Counter(r['arg2'] for r in recs)))
print("  arg4 distribution:", dict(Counter(r['arg4'] for r in recs)))
print("  per-site dump (site host flag=|arg1| LCID=|arg2| LCType=|arg3| dest=|arg4|):")
for r in recs:
    print("    %08x %s %-6s %-12s %-8s %s" % (r['site'], hex(r['host']) if r['host'] else 'NONE',
          r['arg1'], r['arg2'], r['arg3'], r['arg4']))

# ---------------------------------------------------------------- C7
print("\n" + "=" * 78 + "\n[C7] 0x7daf28 internals")
for i in i1:
    if i.mnemonic == 'call' and '[' in i.op_str:
        slot = int(i.op_str.split('[')[1].split(']')[0], 16)
        print("  %#x %s %s -> IAT %s" % (i.address, i.mnemonic, i.op_str, IAT.get(slot)))
gla = [i for i in i1 if i.mnemonic == 'call' and '0x7e1200' in i.op_str]
if gla:
    gi = gla[0].address
    nxt = [x for x in i1 if gi <= x.address <= gi + 16]
    print("  after GetLastError call (%#x):" % gi, [(hex(x.address), x.mnemonic, x.op_str) for x in nxt[1:5]])
for tgt in (0x7dc5dc, 0x7dc4c9, 0x7d461e):
    hit = [(hex(i.address)) for i in i1 if i.mnemonic == 'call' and i.op_str == hex(tgt)]
    print("  calls to %#x inside 0x7daf28: %d %s" % (tgt, len(hit), hit))
ind = sum(1 for i in i1 if i.mnemonic == 'call' and '[' in i.op_str)
print("  indirect call count in 0x7daf28 =", ind)

# ---------------------------------------------------------------- C8 / C9
print("\n" + "=" * 78 + "\n[C8][C9] 0x7dc5dc / 0x7dc4c9 internals")
def whole_image_refs(val):
    needle = (val & 0xffffffff).to_bytes(4, 'little')
    out, k = [], L._DATA.find(needle)
    while k >= 0:
        out.append(k); k = L._DATA.find(needle, k + 1)
    return out

for entry, exp_slot in ((0x7dc5dc, 0x7e1338), (0x7dc4c9, 0x7e130c)):
    ins = L.cfg(entry)
    calls = [(i.address, i.op_str) for i in ins if i.mnemonic == 'call']
    print("  --- %#x : %d insns, %d ret ---" % (entry, len(ins), len(rets_of(ins))))
    print("      first call in body: %#x %s -> %s" % (calls[0][0], calls[0][1],
          IAT.get(int(calls[0][1].split('[')[1].split(']')[0], 16)) if '[' in calls[0][1] else '?'))
    print("      indirect calls:")
    for a, o in calls:
        if '[' in o:
            sl = int(o.split('[')[1].split(']')[0], 16)
            print("        %#x -> slot %#x = %s" % (a, sl, IAT.get(sl)))
# globals
for g in (0xb7859c, 0xb78598):
    refs = whole_image_refs(g)
    print("  global %#x static=%#x sec=%s whole-image-dword-refs=%d : %s" %
          (g, L.dword(g), L.sec_of(g), len(refs),
           [(hex(off2va(o)), hex(o)) for o in refs]))
    for o in refs:
        va = off2va(o)
        stc = None
        for back in range(1, 8):
            seg = L.bytes_at(va - back, back + 4)
            for cand in MDL.disasm(seg, va - back):
                if cand.address + cand.size == va + 4:
                    stc = (hex(cand.address), cand.mnemonic, cand.op_str); break
                break
            if stc: break
        print("        ref@%#x instr=%s" % (va, stc))
# C9 arms: which W/A functions called on which path
for entry in (0x7dc5dc, 0x7dc4c9):
    ins = L.cfg(entry)
    print("  %#x : tests on the two status globals:" % entry)
    for k, i in enumerate(ins):
        if i.mnemonic in ('cmp', 'test') and ('0xb7859c' in i.op_str or '0xb78598' in i.op_str):
            nb = [(hex(x.address), x.mnemonic, x.op_str) for x in ins[k + 1:k + 4]]
            print("     %#x %s %s  -> next %s" % (i.address, i.mnemonic, i.op_str, nb))

# ---------------------------------------------------------------- C10
print("\n" + "=" * 78 + "\n[C10] jump tables 0x7d0afc / 0x7d0b68")
t1 = [L.dword(0x7d0afc + 4 * k) for k in range(8)]
t2 = [L.dword(0x7d0b68 + 4 * k) for k in range(4)]
print("  tbl1 @0x7d0afc:", [hex(x) for x in t1])
print("  tbl1 all in .text:", all(L.TLO <= x < L.THI for x in t1), "secs:", [L.sec_of(x) for x in t1])
print("  expected tbl1 0x7d0b5f,0x7d0b4c,0x7d0b44,0x7d0b3c,0x7d0b34,0x7d0b2c,0x7d0b24,0x7d0b1c ->",
      t1 == [0x7d0b5f, 0x7d0b4c, 0x7d0b44, 0x7d0b3c, 0x7d0b34, 0x7d0b2c, 0x7d0b24, 0x7d0b1c])
print("  tbl2 @0x7d0b68:", [hex(x) for x in t2])
print("  expected tbl2 0x7d0b78,0x7d0b80,0x7d0b8c,0x7d0ba0 ->",
      t2 == [0x7d0b78, 0x7d0b80, 0x7d0b8c, 0x7d0ba0])
print("  tbl2 all in .text:", all(L.TLO <= x < L.THI for x in t2), [L.sec_of(x) for x in t2])
print("  tail disasm at each tbl2 target (to first ret):")
for ta in t2:
    d = lin(ta, ta + 0x40)
    cut = []
    for a, s_, m, o in d:
        cut.append((hex(a), m, o))
        if m in ('ret', 'retf'): break
    print("    %#x: %s" % (ta, cut))
print("  shared tail search: first 'ret' after 0x7d0b78:")
d = lin(0x7d0b78, 0x7d0bd0)
for k, (a, s_, m, o) in enumerate(d):
    if m in ('ret', 'retf'):
        print("    ret at %#x ; last 6 insns: %s" % (a, [(hex(x[0]), x[2], x[3]) for x in d[max(0, k - 6):k + 1]]))
        break

# ---------------------------------------------------------------- C11
print("\n" + "=" * 78 + "\n[C11] 0x7db030 region")
print("  [0x87c590]=%#x  [0x87c79c]=%#x" % (L.dword(0x87c590), L.dword(0x87c79c)))
for i in i1:
    if '0x87c590' in i.op_str or '0x87c79c' in i.op_str or '0x87c59a' in i.op_str:
        print("  %#x %s %s" % (i.address, i.mnemonic, i.op_str))
print("  window around 0x7db030 (linear, from body start):")
for i in i1:
    if 0x7db010 <= i.address <= 0x7db058:
        print("    %#x %-8s %s" % (i.address, i.mnemonic, i.op_str))

# ---------------------------------------------------------------- C12
print("\n" + "=" * 78 + "\n[C12] 0x7d461e <-> 0x7daf28")
si = L.find_e8_calls_all_text(0x7d461e)
print("  E8 sites -> 0x7d461e in .text: %d : %s" % (len(si), [hex(x) for x in si[:12]]))
print("  any such site inside 0x7daf28 body:", [hex(x) for x in si if x in s1])
si2 = L.find_e8_calls_all_text(0x7daf28)
i461e = L.cfg(0x7d461e); s461e = set(i.address for i in i461e)
print("  0x7d461e body: insns=%d rets=%s" % (len(i461e), [hex(x) for x in rets_of(i461e)]))
print("  any E8->0x7daf28 site inside 0x7d461e body:", [hex(x) for x in si2 if x in s461e])
print("  calls out of 0x7d461e body:", [(hex(i.address), i.op_str) for i in i461e if i.mnemonic == 'call'][:20])

# ---------------------------------------------------------------- C13 / C14
print("\n" + "=" * 78 + "\n[C13] 0x7cf7e8 / 0x7cfb13 / 0x7cffc8")
F = [0x7cf7e8, 0x7cfb13, 0x7cffc8]
FB = {}
for e in F:
    ins = L.cfg(e); ste = L.stats(e)
    FB[e] = (ins, set(i.address for i in ins))
    se = max(i.address + i.size for i in ins)
    print("  %#x insns=%d bytes=%d rets=%s span=[%#x,%#x)" %
          (e, len(ins), ste['bytes'], [hex(x) for x in rets_of(ins)], e, se))
allind = []
for e in F:
    for i in FB[e][0]:
        if i.mnemonic == 'call' and '[' in i.op_str:
            sl = int(i.op_str.split('[')[1].split(']')[0], 16)
            allind.append((e, i.address, sl, IAT.get(sl)))
print("  indirect call sites across 3 bodies: %d" % len(allind))
for r in allind:
    print("    fn %#x site %#x slot %#x = %s" % (r[0], r[1], r[2], r[3]))
print("  C13 insns==[264,275,259] ->", [len(FB[e][0]) for e in F] == [264, 275, 259])
print("  C13 rets==[0x7cfb12,0x7cfe1b,0x7d02bd] ->",
      [rets_of(FB[e][0]) for e in F] == [[0x7cfb12], [0x7cfe1b], [0x7d02bd]])

print("\n[C14] 0xb78b80..0xb78bb0 bookkeeping refs per body")
GR = list(range(0xb78b80, 0xb78bb0 + 1, 4))
print("  probe dwords (%d): %s" % (len(GR), [hex(x) for x in GR]))
per = defaultdict(list)
for g in GR:
    v = L.dword(g)
    for o in whole_image_refs(g):
        va = off2va(o)
        if va is None or not (L.TLO <= va < L.THI):
            print("    ref outside .text for %#x at file off %#x" % (g, o)); continue
        if L.sec_of(va) != '.text':
            print("    ref in %s for %#x @%#x" % (L.sec_of(va), g, va)); continue
        per[g].append(va)
tot = 0
for e in F:
    st_ = FB[e][1]
    sites_hit = set()
    detail = []
    for g in GR:
        for va in per.get(g, []):
            for back in range(1, 8):
                found = None
                seg = L.bytes_at(va - back, back + 4)
                for cand in MDL.disasm(seg, va - back):
                    if cand.address + cand.size == va + 4:
                        found = cand; break
                    break
                if found:
                    break
            ins_a = found.address if found else va
            if ins_a in st_:
                sites_hit.add(ins_a)
                detail.append((g, hex(ins_a), found.mnemonic if found else '?', found.op_str if found else '?'))
    print("  fn %#x : %d distinct in-body dword-ref sites ; %d refs ; %s" %
          (e, len(sites_hit), len(detail), detail[:24]))
    tot += len(sites_hit)
print("  total distinct sites over 3 bodies:", tot)
allref = sum(len(v) for v in per.values())
print("  total raw refs in .text for the 12 probe dwords:", allref,
      " by value:", {hex(g): len(per.get(g, [])) for g in GR if per.get(g)})
# unaligned (non-probe) hits inside the byte range
needle_lo, needle_hi = 0xb78b80, 0xb78bb0
unal = []
for g in range(needle_lo, needle_hi - 3):
    for o in whole_image_refs(g):
        unal.append((g, o))
print("  all byte-unaligned dword values also inside range:", len(unal))
print("\nDONE")
