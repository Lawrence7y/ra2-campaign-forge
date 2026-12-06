#!/usr/bin/env python3
# R224-AUDIT phase7: close remaining evidence gaps. read-only.
import re, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

raw = open('ra2bench/gamemd.exe', 'rb').read()
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
S = {s.Name.rstrip(b'\0').decode(): (IB + s.VirtualAddress, s.PointerToRawData,
                                     s.SizeOfRawData, s.Misc_VirtualSize) for s in pe.sections}
TVA, TOFF, TSZ, TVSZ = S['.text']
TEND = TVA + min(TSZ, TVSZ)
W0, W1 = 0x7b1000, 0x7c8500
md = Cs(CS_ARCH_X86, CS_MODE_32)

def va2off(va):
    for v, o, rs, vs in S.values():
        if v <= va < v + rs:
            return o + (va - v)
    return None

CACHE = {}
def dec(va):
    if va in CACHE: return CACHE[va]
    o = va2off(va); r = None
    if o is not None:
        for a, sz, mn, op in md.disasm_lite(raw[o:o + 16], va):
            if a == va: r = (sz, mn, op)
            break
    CACHE[va] = r
    return r

def dump(a0, a1):
    va = a0
    while va < a1:
        i = dec(va)
        if i is None:
            print('   0x%06x  ?? %s' % (va, raw[va2off(va):va2off(va) + 8].hex())); va += 1; continue
        sz, mn, op = i
        print('   0x%06x  %-18s %-6s %s' % (va, raw[va2off(va):va2off(va) + sz].hex(), mn, op))
        va += sz

TARGETS = [0x7bf220, 0x7c39c0, 0x7c3d60, 0x7c3eb0, 0x7c4260, 0x7c43a0, 0x7c4730,
           0x7c4b80, 0x7c4f90, 0x7c53a0, 0x7c57d0, 0x7c6d40, 0x7c6dd6, 0x7c6e94, 0x7c6fc8]
TS = set(TARGETS)

print('=== 1. A1 boundary: any register-indirect call/jmp fed by a slot read? ===')
for slot in (0x784, 0x788):
    disp = slot.to_bytes(4, 'little')
    pos = TOFF
    while True:
        i = raw.find(disp, pos, TOFF + min(TSZ, TVSZ))
        if i < 0: break
        pos = i + 1
        vdisp = TVA + (i - TOFF)
        for k in (1, 2, 3, 4, 5, 6):
            ins = dec(vdisp - k)
            if not ins or ins[0] + (vdisp - k) <= vdisp or (vdisp - k) + ins[0] < vdisp + 4:
                continue
            sz, mn, op = ins
            if '0x%x]' % slot not in op: continue
            dst = op.split(',')[0].strip()
            if mn == 'mov' and dst in ('eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp'):
                found = None
                va = vdisp - k + sz
                for _ in range(48):
                    n = dec(va)
                    if n is None: break
                    s2, m2, o2 = n
                    if m2 in ('call', 'jmp') and o2.strip() == dst:
                        found = (va, m2, o2); break
                    if m2.startswith('ret') or (m2 == 'jmp' and re.fullmatch(r'0x[0-9a-f]+', o2)):
                        break
                    va += s2
                print('   [0x%x] %s %s -> reg=%s ; indirect use within block: %s'
                      % (vdisp - k, mn, op, dst, found))
            break

print('\n=== 2. every byte occurrence of each target address in .text, with owner instruction ===')
for t in TARGETS:
    b = t.to_bytes(4, 'little')
    pos = TOFF
    occ = []
    while True:
        j = raw.find(b, pos, TOFF + min(TSZ, TVSZ))
        if j < 0: break
        pos = j + 1
        v = TVA + (j - TOFF)
        owner = None
        for k in range(1, 12):
            ins = dec(v - k)
            if ins and (v - k) + ins[0] >= v + 4 and (v - k) <= v:
                owner = (v - k, ins); break
        occ.append((v, owner))
    aligned = [hex(v) for v, o in occ if (v - TVA) % 4 == 0]
    print('   0x%06x total=%d aligned=%s' % (t, len(occ), aligned))
    for v, o in occ:
        if o:
            print('       at 0x%x inside 0x%x: %s %s' % (v, o[0], o[1][1], o[1][2]))
        else:
            print('       at 0x%x NOT inside a decoded instruction' % v)

print('\n=== 3. C4 dumps ===')
for a0, a1, tag in ((0x7c7788, 0x7c77a0, 'dx=2 entry head'),
                    (0x7c7b4a, 0x7c7b7a, '2nd-pass state load'),
                    (0x7c7d52, 0x7c7d70, '2nd-pass state store'),
                    (0x7c798a, 0x7c7990, 'dx=2 pass1 state store'),
                    (0x7c73c3, 0x7c73d6, 'dx=1 entry head')):
    print('--- %s 0x%x..0x%x' % (tag, a0, a1))
    dump(a0, a1)

print('\n=== 4. C2 loop stride census (all esi/edi stride triples) ===')
va = 0x7c7371
while va < 0x7c8100:
    i = dec(va)
    if i is None: va += 1; continue
    sz, mn, op = i
    if mn == 'add' and re.fullmatch(r'(esi, 4|edi, 0x[0-9a-f]+)', op):
        window = []
        for k in range(va - 20, va + 24, 1):
            if k in ():
                pass
        print('   0x%06x %s %s' % (va, mn, op))
    va += sz

print('\n=== 5. M2 (ret-fallthrough) immediate predecessor of each target ===')
def disp_of(op):
    m = re.search(r'\[\s*([^\]]+)\]', op)
    if not m: return None
    last = None
    for mm in re.finditer(r'([+\-]?)\s*(?:0x([0-9a-fA-F]+)|(\d+))', m.group(1)):
        v = int(mm.group(2), 16) if mm.group(2) else int(mm.group(3))
        last = -v if mm.group(1) == '-' else v
    return last

tables, ranges = {}, []
for b in (0x7c6b58, 0x7c6b38, 0x7c7778, 0x7c7758, 0x7c7b3c, 0x7c7b1c, 0x7c7f10, 0x7c7ef0):
    e = []
    for i in range(1024):
        v = int.from_bytes(raw[va2off(b + 4 * i):va2off(b + 4 * i) + 4], 'little')
        if not (TVA <= v < TEND): break
        e.append(v)
    tables[b] = e; ranges.append((b, b + 4 * len(e)))

def closure(roots, ret_fall):
    seen, par = set(), {}
    st = [r for r in roots if W0 <= r < W1]
    while st:
        a = st.pop()
        if a in seen: continue
        if dec(a) is None: continue
        seen.add(a)
        sz, mn, op = dec(a)
        nxt = a + sz
        if nxt >= W1: nxt = None
        succs = []
        if mn == 'call':
            if re.fullmatch(r'0x[0-9a-f]+', op): succs.append(int(op, 16))
            if nxt: succs.append(nxt)
        elif mn == 'jmp':
            if re.fullmatch(r'0x[0-9a-f]+', op): succs.append(int(op, 16))
            else:
                d = disp_of(op)
                if 'ptr [' in op and d in tables: succs += tables[d]
        elif mn.startswith('j'):
            if re.fullmatch(r'0x[0-9a-f]+', op): succs.append(int(op, 16))
            if nxt: succs.append(nxt)
        elif mn.startswith('ret') or mn in ('int3', 'hlt'):
            if ret_fall and nxt: succs.append(nxt)
        else:
            if nxt: succs.append(nxt)
        for s in succs:
            if W0 <= s < W1 and s not in seen:
                par.setdefault(s, a); st.append(s)
    return seen, par

roots = set()
for i in range(TOFF, TOFF + min(TSZ, TVSZ) - 5):
    if raw[i] in (0xE8, 0xE9):
        src = TVA + (i - TOFF)
        tgt = src + 5 + struct.unpack('<i', raw[i + 1:i + 5])[0]
        if W0 <= tgt < W1: roots.add(tgt)
roots |= {v for b in tables for v in tables[b]}
s0, p0 = closure(roots, False)
s2, p2 = closure(roots, True)
print('   M0 reach=%d hit=%s' % (len(s0), [hex(t) for t in TARGETS if t in s0]))
print('   M2 reach=%d hit=%d' % (len(s2), len([t for t in TARGETS if t in s2])))
for t in TARGETS:
    if t in s2:
        p = p2.get(t)
        if p is None:
            print('   0x%x: is a ROOT itself' % t)
        else:
            sz, mn, op = dec(p)
            kind = 'ret-fallthrough' if mn.startswith('ret') else ('plain' if mn not in ('call', 'jmp') and not mn.startswith('j') else mn)
            print('   0x%x <- 0x%x (%s %s)  [%s]' % (t, p, mn, op, kind))
