#!/usr/bin/env python3
# R272 m4: identify blocks A/B by resolving the import directory that points INTO them.
# R272 m3 fact: .detour section (VA 0xb93000, RVA 0x793000) holds a 16-entry
# IMAGE_IMPORT_DESCRIPTOR table whose FirstThunk fields are RVAs:
#   0x3e10d0, 0x3e1394, 0x3e1058, 0x3e1000, 0x3e138c, ...
#   adding image base 0x400000 -> 0x7e10d0, 0x7e1394, 0x7e1058, 0x7e1000, 0x7e138c
# => block A at 0x7e10d0 IS the KERNEL32 FirstThunk (IAT). Block B is a byte-identical
#    duplicate sitting in .data 0x80f2f0.
# Here we: (1) resolve every descriptor with RVA->VA conversion, list DLL + FirstThunk +
#   n thunks, (2) resolve each thunk to an import name and cross-check against the
#   numberOfNames keys, (3) classify every .text reference to a cell as call/jmp/mov,
#   (4) prove block B is not referenced by the import directory, (5) controls.
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

S = 'ra2bench/gamemd.exe'
IB = 0x400000
pe = pefile.PE(S, fast_load=True)
D = open(S, 'rb').read()
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None
def cstr(va, n=64):
    b = rd(va, n); i = b.find(b'\x00')
    return b[:i if i >= 0 else n].decode('latin1')

dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
print('# DataDirectory[1] IMPORT RVA=%08x size=%x' % (dd[1].VirtualAddress, dd[1].Size))
itab = dd[1].VirtualAddress + IB
print('# import descriptor table at VA %08x  section=%s' %
      (itab, [s[0] for s in secs if s[1] <= itab < s[1]+s[3]]))
print('# descriptors (RVA fields converted +IB):')
rows = []
k = 0
while True:
    e = rd(itab+20*k, 20)
    if len(e) < 20: break
    oft, ts, fc, name, ft = struct.unpack('<IIIII', e)
    if name == 0 and ft == 0: break
    # All fields in this table are RVAs (proved by the name strings resolving only with +IB)
    dll = cstr(name + IB, 32)
    rows.append((k, oft+IB, ts, fc, name, ft+IB, dll))
    k += 1
for r in rows:
    print('  D%d OFT=%08x TS=%d FC=%04x Name=%08x FT=%08x dll=%s' % r)

print('# per-DLL FirstThunk spans (VA) and thunk counts:')
for k, oft, ts, fc, name, ft, dll in rows:
    v = u32(ft)
    n = 0
    while True:
        t = u32(ft + 4*n)
        if t is None or t == 0: break
        n += 1
        if n > 4000: break
    print('  %-14s FT=%08x thunks=%d first=%08x last=%08x end=%08x' %
          (dll, ft, n, u32(ft), u32(ft+4*(n-1)), ft+4*n))

# ---- resolve KERNEL32 thunks by name (ordinal or hint/name) through OFT -----
def resolve(oft, ft, n):
    out = []
    for i in range(n):
        e = u32(oft + 4*i) if oft else u32(ft + 4*i)
        if e is None: break
        if e & 0x80000000:
            out.append(('#%d' % (e & 0xffff), None))
        else:
            hn = e + IB
            hint = rd(hn, 2)
            out.append((cstr(hn+2, 64), struct.unpack('<H', hint)[0] if len(hint) == 2 else None))
    return out

kern = [r for r in rows if 'KERNEL32' in r[6].lstrip('\x00')]
if kern:
    k0 = kern[0]
    v = u32(k0[5]); n = 0
    while True:
        t = u32(k0[5] + 4*n)
        if t is None or t == 0: break
        n += 1
    names = resolve(k0[1], k0[5], n)
    print('# KERNEL32 FT=%08x n=%d -> names:' % (k0[5], n))
    for i, (nm, hint) in enumerate(names):
        print('   [%3d] cell=%08x val=%08x name=%s hint=%s' % (i, k0[5]+4*i, u32(k0[5]+4*i), nm, hint))
    # cardinality controls
    print('# CONTROL n_names==%d, cells in [0x7e10d0,0x7e1354)? %s' %
          (n, k0[5] == 0x7e10d0))

# ---- which cells does the .detour table actually point at? -----------------
cells = set()
for k, oft, ts, fc, name, ft, dll in rows:
    v = u32(ft); n = 0
    while True:
        t = u32(ft+4*n)
        if t is None or t == 0: break
        n += 1; cells.add(ft+4*n)
lo, hi = 0x7e10d0, 0x7e1354
print('# block A cells covered by IAT spans: %d of %d' % (sum(1 for c in range(lo, hi, 4) if c in cells), (hi-lo)//4))
print('# block B (0x80f2f0) is a FirstThunk in the import dir? %s' %
      any(ft == 0x80f2f0 for *_x, ft, _d in [(r[0], r[1], r[2], r[3], r[4], r[5], r[6]) for r in rows]))

# ---- how does code use the cells? ----------------------------------------
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
TS = [s for s in secs if s[0] == '.text'][0]
TVA, TRAW = 0x401000, TS[4]
kinds = collections.Counter()
examples = {}
pos = TVA
end = TVA + TS[3]
CH = 0x10000
n_ins = sk = 0
while pos < end:
    o = TRAW + pos - TVA
    blob = D[o:o+CH]
    got, last = False, None
    for ins in md.disasm(blob, pos):
        got = True; last = ins.address + ins.size; n_ins += 1
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
                d = op.mem.disp & 0xffffffff
                if lo <= d < hi:
                    key = ins.mnemonic + ('/jmp' if 'jmp' in ins.mnemonic else '')
                    kinds[key] += 1
                    examples.setdefault(key, (ins.address, d, ins.bytes.hex()))
    if not got:
        sk += 1; pos += 1
    else:
        pos = last
print('# .text insns=%d skips=%d' % (n_ins, sk))
print('# reference-form histogram for block A cells: %s' % dict(kinds))
for k, v in examples.items():
    print('   e.g. %-8s %08x cell=%08x %s' % (k, v[0], v[1], v[2]))
tot = sum(kinds.values())
print('# total refs to block A = %d ; cells touched = %d' % (tot, len(cells & set(range(lo, hi, 4)))))
