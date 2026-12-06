#!/usr/bin/env python3
# R300-AUD self-contained static recomputation of V1..V8. Read-only over
# ra2bench/gamemd.exe, _r281_lead/insn.tsv, out/reverse/symbols.json.
# No gamemd.exe execution. Capstone runs with detail=False on bounded windows only.
import hashlib, bisect, collections, sys
from array import array
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE  = ROOT + '/ra2bench/gamemd.exe'
TSV  = ROOT + '/_r281_lead/insn.tsv'
SYM  = ROOT + '/out/reverse/symbols.json'

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

pe   = pefile.PE(EXE, fast_load=False)
IB   = pe.OPTIONAL_HEADER.ImageBase
DATA = open(EXE, 'rb').read()
md   = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False

def rb(va, n):
    try:
        o = pe.get_offset_from_rva(va - IB)
    except Exception:
        return None
    if o is None or not (0 <= o < len(DATA)):
        return None
    return DATA[o:o + n]

def hx(va, n):
    b = rb(va, n)
    return b.hex() if b is not None else 'UNMAPPABLE'

def dis(va, n):
    b = rb(va, n)
    return [] if b is None else [(i.address, i.bytes.hex(), i.mnemonic, i.op_str)
                                 for i in md.disasm(b, va)]

def sect(va):
    rva = va - IB
    for s in pe.sections:
        nm = s.Name.rstrip(b'\0').decode()
        if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
            back = rva < s.VirtualAddress + s.SizeOfRawData
            return nm + ('' if back else '/virtual-only')
    return 'NONE'

# ---------- TSV index (compact) ----------
A = array('I'); L = array('I'); rows = 0
for line in open(TSV, 'r', errors='replace'):
    p = line.rstrip('\n').split('\t'); rows += 1
    A.append(int(p[0], 16)); L.append(len(p[1]) // 2)

def row_at(va):
    """Return index of TSV row whose instruction contains va, else None."""
    i = bisect.bisect_right(A, va) - 1
    return i if i >= 0 and A[i] <= va < A[i] + L[i] else None

def start_at(va):
    i = row_at(va)
    return None if i is None else (A[i] == va)

print('=' * 78); print('V1  IDENTITY')
print('=' * 78)
TSV_LINES = sum(1 for _ in open(TSV, 'rb'))
print('exe      sha256 =', sha(EXE))
print('tsv      sha256 =', sha(TSV), ' sha256 in card =', sha(TSV) == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
print('symbols  sha256 =', sha(SYM))
print('tsv      lines  =', TSV_LINES, '(streamed count)', ' indexed rows =', rows)
print('PE ImageBase    = 0x%x  SizeOfImage=0x%x  Machine=0x%x  FileSize=%d'
      % (IB, pe.OPTIONAL_HEADER.SizeOfImage, pe.FILE_HEADER.Machine, len(DATA)))
print('sections:', [(s.Name.rstrip(b'\0').decode(), hex(IB + s.VirtualAddress),
                     hex(s.Misc_VirtualSize), hex(s.PointerToRawData), hex(s.SizeOfRawData))
                    for s in pe.sections])

print(); print('=' * 78); print('V2  DIRECT E8 CALLER COUNTS  (method B: raw E8 byte scan, disasm-independent)')
print('=' * 78)
TARGETS = {0x7cf6b1, 0x7cf6ed, 0x7cf762, 0x7cf768, 0x7cf77f, 0x7cf7bd, 0x7cf7e8, 0x7cf7be}
EXP2 = {0x7cf6b1: 1, 0x7cf6ed: 0, 0x7cf762: 0, 0x7cf768: 0,
        0x7cf77f: 1, 0x7cf7bd: 3, 0x7cf7e8: 3, 0x7cf7be: 0}
hits = collections.defaultdict(list)
for s in pe.sections:                      # E8 can appear in any section
    off, size, base = s.PointerToRawData, s.SizeOfRawData, IB + s.VirtualAddress
    buf = DATA[off:off + size]; p = buf.find(b'\xe8')
    while p != -1:
        if p + 5 <= len(buf):
            rel = int.from_bytes(buf[p + 1:p + 5], 'little', signed=True)
            tgt = (base + p + 5 + rel) & 0xffffffff
            if tgt in TARGETS:
                va = base + p
                hits[tgt].append((va, start_at(va)))
        p = buf.find(b'\xe8', p + 1)
ok2 = 0
for t in sorted(EXP2):
    lst = hits.get(t, [])
    valid = [va for va, isstart in lst if isstart]
    st = 'PASS' if len(valid) == EXP2[t] else 'REFUTED'
    ok2 += st == 'PASS'
    print('  0x%06x rawHits=%d instructionStarts=%d expected=%d %-8s addrs=%s'
          % (t, len(lst), len(valid), EXP2[t], st, [hex(x) for x in valid] or '-'))
    for va, isstart in lst:
        if not isstart:
            print('       non-start false positive 0x%x (inside insn at 0x%x)' % (va, A[row_at(va)]))
print('  V2 sub-verdicts PASS: %d/8' % ok2)
print('  Method A (TSV operand text) cross-check of the three 0x7cf7e8 callers:')
for va in (0x7c9406, 0x7d0fd8, 0x7d101c):
    print('    0x%06x bytes=%s dis=%s' % (va, hx(va, 5), dis(va, 5)[0][2:]))

print(); print('=' * 78); print('V3  GLOBAL REFERENCE COUNTS (raw byte scan + containment)')
print('=' * 78)
EXP3 = {0xb78b8c: 4, 0xb78b90: 21, 0x87c584: 5, 0xb78b84: 3,
        0xb78b94: 16, 0xb78b98: 13, 0xb78b9c: 17}
SITES = {0xb78b8c: {0x7cf7ac: 'W', 0x7cfaf8: 'W', 0x7cfc08: 'W', 0x7cfb63: 'R'},
         0xb78b90: {0x7cf79c: 'W', 0x7cfb03: 'W', 0x7cfae7: 'R', 0x7cfdf5: 'R'}}
ok3 = 0
for gv in sorted(EXP3):
    pat = gv.to_bytes(4, 'little')
    occ = []
    for s in pe.sections:
        off, size, base = s.PointerToRawData, s.SizeOfRawData, IB + s.VirtualAddress
        buf = DATA[off:off + size]; p = buf.find(pat)
        while p != -1:
            occ.append(base + p); p = buf.find(pat, p + 1)
    orphan = [v for v in occ if row_at(v) is None]
    st = 'PASS' if len(occ) == EXP3[gv] and not orphan else 'REFUTED'
    ok3 += st == 'PASS'
    print('  0x%06x occurrences=%2d expected=%2d orphans=%s %s'
          % (gv, len(occ), EXP3[gv], [hex(v) for v in orphan] or '-', st))
    if gv in SITES:
        for site, want in sorted(SITES[gv].items()):
            i = row_at(site)
            ins = (A[i], dis(A[i], L[i])[0][2], dis(A[i], L[i])[0][3]) if i is not None else None
            print('      0x%06x want=%s  insn@0x%x : %s %s' % (site, want, ins[0], ins[1], ins[2]))
print('  V3 sub-verdicts PASS: %d/7' % ok3)

print(); print('=' * 78); print('V4  FUNCTION BOUNDARY 0x7cf7e8 .. ret / next entry')
print('=' * 78)
i0 = bisect.bisect_left(A, 0x7cf7e8); i1 = bisect.bisect_right(A, 0x7cfb12)
seg = list(range(i0, i1))
contig = all(A[i] + L[i] == A[i + 1] for i in seg[:-1])
print('  byte@0x7cfb11=%s  byte@0x7cfb12=%s (ret)  byte@0x7cfb13=%s 0x7cfb14=%s (push ebp; mov ebp,esp)'
      % (hx(0x7cfb11, 1), hx(0x7cfb12, 1), hx(0x7cfb13, 1), hx(0x7cfb14, 2)))
print('  TSV rows 0x7cf7e8..0x7cfb12 = %d  addr span=0x%x  byte sum=0x%x  contiguous=%s  tail ends at 0x%x'
      % (len(seg), A[seg[-1]] - A[seg[0]], sum(L[i] for i in seg), contig, A[seg[-1]] + L[seg[-1]]))
print('  next TSV row after 0x7cfb12 = 0x%x' % A[bisect.bisect_right(A, 0x7cfb12)])
for t in (0x7cfaf8, 0x7cfb03, 0x7cfb08):
    j = row_at(t)
    print('  0x%06x inside [0x7cf7e8,0x7cfb12]=%s insn@0x%x len=%d  dis=%s'
          % (t, 0x7cf7e8 <= t <= 0x7cfb12, A[j], L[j], dis(A[j], L[j])[0][2:]))
print('  ret bytes found in 0x7cf7e8..0x7cfb12:',
      [hex(a) for a, b, m, o in dis(0x7cf7e8, 0x32b) if m.startswith('ret')])

print(); print('  --- V4b: FUNCTION EXTENTS (all rets, bounded forward sweep) ---')
EXTENTS = [(0x7cf6b1, 0x40), (0x7cf6ed, 0x7a), (0x7cf762, 0x8), (0x7cf768, 0x10),
           (0x7cf77f, 0x40), (0x7cf7bd, 0x2b), (0x7cf7e8, 0x32b),
           (0x7cfb13, 0x309), (0x7cfe1c, 0xb4)]
FN = {}
for entry, win in EXTENTS:
    rets, cnt, last = [], 0, entry
    for a, b, m, o in dis(entry, win):
        cnt += 1; last = a
        if m.startswith('ret'): rets.append(a)
    FN[entry] = (rets[-1] if rets else last, cnt, rets)
    print('    entry 0x%06x win=0x%-4x span_end=0x%06x insns=%3d rets=%s'
          % (entry, win, last, cnt, [hex(x) for x in rets]))
print('  V4b: 0x7cf77f has TWO exits 0x7cf79b(early) + 0x7cf7bc(normal) -> body ends 0x7cf7bc')
print('  V4b: 0x7cf77f end 0x7cf7bc != 0x7cf7e8 start -> DIFFERENT FUNCTIONS, 0x7cf7bd between them')

def owner(va):
    for entry in sorted(FN):
        end = FN[entry][0]
        if entry <= va <= end: return '0x%06x..0x%06x' % (entry, end)
    return 'OTHER'
print('  V4b: site -> owning function')
for gv, sites in ((0xb78b8c, [0x7cf7ac, 0x7cfaf8, 0x7cfb63, 0x7cfc08]),
                  (0xb78b90, [0x7cf79c, 0x7cfb03, 0x7cfae7, 0x7cfdf5])):
    for s in sites:
        print('     0x%06x (global 0x%06x) in %s' % (s, gv, owner(s)))
same_fn = owner(0x7cf7ac) == owner(0x7cfaf8)
print('  V4b: 0x7cf77f init write 0x7cf7ac same fn as 0x7cfaf8? %s  => V4 claim %s'
      % (same_fn, 'PASS' if same_fn else 'REFUTED'))
print('  V4b: 0x7cfb63/0x7cfc08/0x7cfdf5 inside 0x7cf7e8..0x7cfb12? %s / %s / %s'
      % tuple(0x7cf7e8 <= x <= 0x7cfb12 for x in (0x7cfb63, 0x7cfc08, 0x7cfdf5)))

print(); print('=' * 78); print('V5  0x87c584 IS AN INDEPENDENT BOUND (0x3f8), NOT THE 0x10 CAPACITY')
print('=' * 78)
CLAIM = 'a184c58700c38b4424043df8030000760333c0c36a01a384c58700'
act = hx(0x7cf762, len(CLAIM) // 2)
print('  card literal bytes @0x7cf762 (%d bytes): %s' % (len(CLAIM) // 2, CLAIM))
print('  PE   actual  bytes @0x7cf762 (%d bytes): %s  identical=%s' % (len(CLAIM) // 2, act, act == CLAIM))
for a, b, m, o in dis(0x7cf762, 0x20):
    print('    0x%06x %-14s %-6s %s' % (a, b, m, o))
print('  static init of 0x87c584 in file = %s (%d) section=%s'
      % (hx(0x87c584, 4), int.from_bytes(rb(0x87c584, 4), 'little'), sect(0x87c584)))
for a in (0x7c9473, 0x7d0f9a, 0x7d339b):
    print('  cmp site 0x%06x bytes=%s dis=%s' % (a, hx(a, 6), dis(a, 6)[0][2:]))
print('  capacity global 0xb78b84 = 0x10 written at 0x7cf7b1 bytes=%s dis=%s'
      % (hx(0x7cf7b1 + 2, 6), dis(0x7cf7b1, 10)[0][2:]))
print('  0x7cfb13 prologue reads:')
for a, b, m, o in dis(0x7cfb13, 0x14):
    print('    0x%06x %-14s %-6s %s' % (a, b, m, o))
print('  0x3f8=%d  0x10=%d  distinct globals 0x87c584 vs 0xb78b84 -> distinct=%s'
      % (0x3f8, 0x10, 0x87c584 != 0xb78b84))

print(); print('=' * 78); print('V6  CLEANUP 0x7cf6ed FULL-TABLE WALK, STRIDE 0x14')
print('=' * 78)
V6 = [(0x7cf70c, '8d700c', 'lea',  'esi, [eax + 0xc]'),
      (0x7cf719, 'ff36',   'push', 'dword ptr [esi]'),
      (0x7cf728, 'ff7604', 'push', 'dword ptr [esi + 4]'),
      (0x7cf72d, 'ff359c8bb700', 'push', 'dword ptr [0xb78b9c]'),
      (0x7cf733, 'ffd5',   'call', 'ebp'),
      (0x7cf735, '83c614', 'add',  'esi, 0x14'),
      (0x7cf738, '43',     'inc',  'ebx'),
      (0x7cf739, '3b1d948bb700', 'cmp', 'ebx, dword ptr [0xb78b94]'),
      (0x7cf73f, '7cce',   'jl',   '0x7cf70f')]
mm = 0
for a, eb, em, eo in V6:
    g = dis(a, len(eb) // 2)
    got = (g[0][1], g[0][2], g[0][3]) if g else ('-', '-', '-')
    ok = got == (eb, em, eo)
    mm += not ok
    print('  0x%06x bytes=%-14s dis="%s %-26s"  %s' % (a, got[0], got[1], got[2], 'MATCH' if ok else 'MISMATCH'))
print('  V6 cited=%d mismatches=%d' % (len(V6), mm))
print('  jl target 0x7cf70f is loop-body start:', start_at(0x7cf70f), dis(0x7cf70f, 5)[0][2:])
print('  body 0x7cf6ed..0x7cf74f:')
for a, b, m, o in dis(0x7cf6ed, 0x63):
    print('    0x%06x %-16s %-6s %s' % (a, b, m, o))

print(); print('=' * 78); print('V7  FREE-PATH TAIL 0x7cf7e8, SHARED STRIDE 0x14')
print('=' * 78)
V7 = [(0x7cfa97, 'ff700c', 'push', 'dword ptr [eax + 0xc]'),
      (0x7cfaac, 'ff157c127e00', 'call', 'dword ptr [0x7e127c]'),
      (0x7cfabd, '8d0480', 'lea', 'eax, [eax + eax*4]'),
      (0x7cfac0, 'c1e002', 'shl', 'eax, 2'),
      (0x7cfae1, 'ff0d948bb700', 'dec', 'dword ptr [0xb78b94]'),
      (0x7cfae7, '3b05908bb700', 'cmp', 'eax, dword ptr [0xb78b90]'),
      (0x7cfaef, '83e814', 'sub', 'eax, 0x14'),
      (0x7cfaf8, '890d8c8bb700', 'mov', 'dword ptr [0xb78b8c], ecx'),
      (0x7cfb03, 'a3908bb700', 'mov', 'dword ptr [0xb78b90], eax')]
mm = 0
for a, eb, em, eo in V7:
    g = dis(a, len(eb) // 2)
    got = (g[0][1], g[0][2], g[0][3]) if g else ('-', '-', '-')
    ok = got == (eb, em, eo)
    mm += not ok
    print('  0x%06x bytes=%-14s dis="%s %-32s"  %s' % (a, got[0], got[1], got[2], 'MATCH' if ok else 'MISMATCH'))
print('  V7 cited=%d mismatches=%d' % (len(V7), mm))
print('  free-path context 0x7cfa89..0x7cfb09:')
for a, b, m, o in dis(0x7cfa89, 0x80):
    print('    0x%06x %-16s %-6s %s' % (a, b, m, o))
print('  stride arithmetic: V6 add esi,0x14 ; V7 (idx*5)<<2 = idx*0x14 ; clamp sub eax,0x14')
print('  field roles: [eax+0xc] -> VirtualFree (edi=[0x7e1290]); [eax+0x10] -> HeapFree ([0x7e127c])')

print(); print('=' * 78); print('V8  IAT RESOLUTION + CONTROLS')
print('=' * 78)
slots = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    dll = d.dll.decode() if isinstance(d.dll, bytes) else d.dll
    for imp in d.imports:
        slots[imp.address] = (dll, imp.name.decode() if imp.name else 'ord:%s' % imp.ordinal)
print('  IAT slots parsed = %d ; DataDir[1] rva=0x%x size=0x%x'
      % (len(slots), pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress,
         pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].Size))
WANT = {0x7e1190: 'HeapDestroy', 0x7e1278: 'HeapAlloc', 0x7e127c: 'HeapFree',
        0x7e1290: 'VirtualFree', 0x7e1298: 'HeapCreate'}
ok8 = 0
for a, want in sorted(WANT.items()):
    got = slots.get(a)
    ok = got is not None and got[1] == want and got[0].upper().startswith('KERNEL32')
    ok8 += ok
    print('  0x%06x expect KERNEL32.dll/%-12s got=%-28s %s' % (a, want, got, 'PASS' if ok else 'REFUTED'))
print('  positive controls:')
for a, exp, desc in [(0x7cf7ac, 'a38c8bb700', 'mov [0xb78b8c],eax'),
                     (0x7cf7a3, '8325948bb70000', 'and dword [0xb78b94],0'),
                     (0x7cf7e8, '55', 'entry push ebp'),
                     (0x7cf6ed, '53', 'entry push ebx')]:
    print('    0x%06x exp=%-16s got=%-16s %s  %s'
          % (a, exp, hx(a, len(exp) // 2), 'MATCH' if hx(a, len(exp) // 2) == exp else 'MISMATCH', desc))
print('  negative controls:')
print('    VA 0xdeadbeef rva=0x%x in SizeOfImage(0x%x)=%s sect=%s bytes=%s'
      % (0xdeadbeef - IB, pe.OPTIONAL_HEADER.SizeOfImage,
         (0xdeadbeef - IB) < pe.OPTIONAL_HEADER.SizeOfImage, sect(0xdeadbeef), hx(0xdeadbeef, 4)))
try:
    o = pe.get_offset_from_rva(0xdeadbeef - IB); print('    get_offset_from_rva ->', o)
except Exception as e:
    print('    get_offset_from_rva raises:', e)
print('    fake 0x7cf7be: raw E8 callers=%d ; is instruction start=%s ; containing insn=0x%x'
      % (len(hits.get(0x7cf7be, [])), start_at(0x7cf7be), A[row_at(0x7cf7be)]))
print('    -> 0x7cf7be is byte#1 of the operand of 0x7cf7bd %s %s'
      % (dis(0x7cf7bd, 6)[0][2], dis(0x7cf7bd, 6)[0][3]))
print(); print('sections of the globals:')
for va in (0x87c584, 0xb78b84, 0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c, 0x7e127c):
    print('  0x%08x -> %s' % (va, sect(va)))
print('DONE')
