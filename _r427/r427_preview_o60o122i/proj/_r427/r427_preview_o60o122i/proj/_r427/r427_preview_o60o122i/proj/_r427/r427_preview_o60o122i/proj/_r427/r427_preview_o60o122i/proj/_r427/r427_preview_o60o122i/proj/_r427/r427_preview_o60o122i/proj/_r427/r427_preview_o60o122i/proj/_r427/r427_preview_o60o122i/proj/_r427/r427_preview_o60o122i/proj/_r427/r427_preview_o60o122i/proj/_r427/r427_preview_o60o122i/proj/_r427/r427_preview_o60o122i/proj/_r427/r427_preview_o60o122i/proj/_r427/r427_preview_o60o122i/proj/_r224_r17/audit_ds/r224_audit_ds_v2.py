#!/usr/bin/env python3
"""R224 AUDIT v2: C5/C6 arg recovery via stack simulation + ebx provenance;
C9 arm structure; C13 full-span indirect calls; C14 operand-disp (alignment-correct)."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import capstone, pefile
from collections import Counter, defaultdict

MDL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); MDL.detail = False
sites = sorted(L.find_e8_calls_all_text(0x7daf28))
HOSTS = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]
print("sites=%d" % len(sites))

# ---------- stack simulation from host entry to each site ----------
def simulate(entry, site):
    """linear walk entry->site with a value stack (push/pop/esp-adjust).
    Returns (stack, trace) or None."""
    st, a, n = [], entry, 0
    while a < site:
        i = L._insn(a)
        if i is None: return None
        if i.mnemonic in ('ret', 'retf', 'int3'): return None
        m, o = i.mnemonic, i.op_str
        if m == 'push':
            st.append(o)
        elif m == 'pop':
            if not st: return None
            st.pop()
        elif m in ('add', 'sub') and o.startswith('esp, 0x') and m == 'add':
            v = int(o.split('0x')[1], 16); st = st[:max(0, len(st) - v // 4)]
        elif m == 'lea' and o.startswith('esp, [esp - 0x'):
            v = int(o.split('- 0x')[1].rstrip(']'), 16); st = st[:max(0, len(st) - v // 4)]
        a = i.address + i.size; n += 1
        if n > 5000: return None
    return (st if a == site else None)

rows = []
for e in HOSTS:
    for s in sites:
        if not (e <= s):
            continue
        ins = L.cfg(e); addrs = sorted(i.address for i in ins)
        if s not in addrs:
            continue
        r = simulate(e, s)
        if r is None:
            print("  !! simulate failed host %#x site %#x" % (e, s)); continue
        flag, loc, lct, dst = r[-1], r[-2], r[-3], r[-4]
        def imm(x):
            x = x.strip()
            return int(x, 16) if x.startswith('0x') and ',' not in x and '[' not in x else None
        rows.append(dict(site=s, host=e, flag=flag, loc=loc, lct=lct, dst=dst,
                         iflag=imm(flag), ilct=imm(lct)))
print("\n[S1] stack-sim recovered args for %d / %d sites" % (len(rows), len(sites)))
missing = [hex(s) for s in sites if s not in [r['site'] for r in rows]]
print("     missing:", missing or "none")
print("\n[S2] per-site (site host flag LCID LCType dest):")
for r in sorted(rows, key=lambda x: x['site']):
    print("    %08x %#x %-14s %-20s %-8s %s" % (r['site'], r['host'], r['flag'], r['loc'], r['lct'], r['dst']))

print("\n[S3] flag(第1实参) distribution:", dict(Counter(r['flag'] for r in rows)))
lct = [r['ilct'] for r in rows]
print("[S4] LCType: distinct=%d of %d ; all-imm=%s" % (len(set(lct)), len(lct), all(x is not None for x in lct)))
print("     set: " + ",".join(hex(x) for x in sorted(set(x for x in lct if x is not None))))
EXP = [0xe, 0xf, 0x10] + list(range(0x14, 0x1b)) + [0x1f, 0x20] + list(range(0x28, 0x58)) + [0x1003, 0x1004]
S = set(x for x in lct if x is not None)
print("     expected(%d)==measured(%d): %s ; extra=%s ; absent=%s" %
      (len(EXP), len(S), set(EXP) == S, sorted(S - set(EXP)), sorted(set(EXP) - S)))
z = [r for r in rows if r['flag'] == '0']
o1 = [r for r in rows if r['flag'] == '1']
print("[S5] flag==0 sites=%d LCType=%s" % (len(z), sorted(hex(r['ilct']) for r in z)))
print("     flag==1 sites=%d LCType=%s" % (len(o1), sorted(hex(r['ilct']) for r in o1)))
print("     flag==0 set == {19,1a,52..57}: %s" %
      (sorted(r['ilct'] for r in z) == [0x19, 0x1a, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57]))
print("     flag distribution by host:", {hex(h): dict(Counter(r['flag'] for r in rows if r['host'] == h)) for h in HOSTS})
print("     dest distribution:", dict(Counter(r['dst'] for r in rows)))
print("     loc distribution:", dict(Counter(r['loc'] for r in rows)))

# ---------- ebx provenance in each host ----------
print("\n[S6] writes to ebx inside each host body (does flag-prov reg hold 0/1?):")
for e in HOSTS:
    ins = L.cfg(e)
    w = [(hex(i.address), i.mnemonic, i.op_str) for i in ins
         if i.mnemonic in ('mov', 'xor', 'and', 'or', 'add', 'sub', 'lea', 'inc', 'dec')
         and (i.op_str.startswith('ebx') or i.op_str.split(',')[0].strip() == 'ebx')]
    print("  host %#x : %d ebx-writes %s" % (e, len(w), w[:10]))
    # any push of ebx as arg1 => flag comes from caller's ebx
    print("     'xor ebx,ebx'/'mov ebx,0'/'mov ebx,1' present:",
          [x for x in w if x[2] in ('ebx, ebx', 'ebx, 0', 'ebx, 1', 'ebx, 0x0', 'ebx, 0x1')])

# ---------- C9: arm structure ----------
print("\n" + "=" * 78 + "\n[C9] arm structure of the two wrappers")
for e in (0x7dc5dc, 0x7dc4c9):
    ins = L.cfg(e)
    print("  --- %#x ---" % e)
    # find the global load/test and the following branch
    for k, i in enumerate(ins):
        if i.mnemonic in ('cmp', 'test') and ('0xb7859' in i.op_str or '0xb78598' in i.op_str):
            print("     %#x %s %s" % (i.address, i.mnemonic, i.op_str))
    for k, i in enumerate(ins):
        if i.mnemonic == 'push' and 'ebx' in i.op_str:
            print("     push-ebx at %#x (%s)" % (i.address, i.op_str))
    # locate the branch that reaches each conversion call: predecessors
    for tgt in (0x7e124c, 0x7e11c4, 0x7e11c4):
        pass
    calls = [(i.address, i.op_str) for i in ins if i.mnemonic == 'call' and '[' in i.op_str]
    for a, o in calls:
        if '0x7e124c' in o or '0x7e11c4' in o:
            idx = [j for j, x in enumerate(ins) if x.address == a][0]
            print("     conversion call %#x %s ; preceding 12: %s" %
                  (a, o, [(hex(x.address), x.mnemonic, x.op_str) for x in ins[max(0, idx - 12):idx]]))
    # where does the wide arm return straight? show the early-return region
    print("     head of body: %s" % [(hex(x.address), x.mnemonic, x.op_str) for x in ins[:14]])

# ---------- C13 full-span indirect calls ----------
print("\n" + "=" * 78 + "\n[C13] full-span call census for the three heap funcs")
for e in (0x7cf7e8, 0x7cfb13, 0x7cffc8):
    ins = L.cfg(e)
    end = max(i.address + i.size for i in ins)
    span = L.bytes_at(e, end - e)
    det = [(i.address, i.mnemonic, i.op_str) for i in ins if i.mnemonic == 'call']
    span_calls = []
    a = e
    while a < end:
        i = L._insn(a)
        if i is None: a += 1; continue
        if i.mnemonic == 'call': span_calls.append((hex(a), i.op_str))
        a += i.size
    ind = [x for x in span_calls if '[' in x[1]]
    regi = [x for x in span_calls if '[' not in x[1] and not x[1].startswith('0x')]
    rel = [x for x in span_calls if x[1].startswith('0x')]
    print("  %#x span=[%#x,%#x) calls=%d indirect_mem=%d reg=%d rel32=%d" %
          (e, e, end, len(span_calls), len(ind), len(regi), len(rel)))
    print("     mem-indirect:", ind, " reg:", regi, " rel:", rel)

# ---------- C14 alignment-correct operand-disp counting ----------
print("\n" + "=" * 78 + "\n[C14] 0xb78b80..0xb78bb0 via operand displacement (detail per-insn)")
LO, HI = 0xb78b80, 0xb78bb0
def hits(insns, label):
    acc = []
    for i in insns:
        if not i.operands: continue
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.disp and LO <= op.mem.disp <= HI:
                acc.append((i.address, op.mem.disp, i.mnemonic, i.op_str))
                break
    al = [x for x in acc if (x[1] - LO) % 4 == 0]
    print("   %s : total_mem_hits=%d aligned4=%d  %s" %
          (label, len(acc), len(al), [(hex(a), hex(d)) for a, d, m, o in al]))
    return acc, al
tot = 0
for e in (0x7cf7e8, 0x7cfb13, 0x7cffc8):
    ins = L.cfg(e)
    acc, al = hits(ins, "fn %#x CFG-body" % e)
    tot += len(al)
    if al:
        d = Counter(hex(x[1]) for x in al)
        print("      by slot:", dict(d))
print("   TOTAL aligned hits over the 3 bodies =", tot)
# also: global census of aligned operand-displacement refs across whole .text (streaming, per-insn detail is too slow)
print("   (whole-.text operand census skipped: would need full disasm; not required by C14)")

# ---------- extra: are the 4 hosts consecutive / mutually exclusive? ----------
print("\n" + "=" * 78 + "\n[X] host layout")
for e in HOSTS:
    ins = L.cfg(e); end = max(i.address + i.size for i in ins)
    print("  host %#x span [%#x,%#x) insns=%d" % (e, e, end, len(ins)))
print("\nDONE")
