#!/usr/bin/env python3
# R272 m5: consequence checking for the IAT identification (m4) and correction of
# the R271 statement "0x7e10d0..0x7e1354 / 0x80f2f0..0x80f574 是 C++ 虚表/静态方法表块".
#
# m4 measured: DataDirectory[1] (import) RVA=0x7955c0 -> VA 0xb955c0 in the APPENDED
# .detour section; the 16 IMAGE_IMPORT_DESCRIPTORs there give FirstThunk VAs
# 0x7e1000/0x7e1028/0x7e1048/0x7e1050/0x7e1058/0x7e10b4/0x7e10d0/0x7e135c/0x7e138c/
# 0x7e1394/0x7e1518/0x7e1528/0x7e1540/0x7e1590/0x7e15c8/0xb93758.
# So 0x7e10d0 is KERNEL32's IAT (162 thunks) and 0x7e1394 USER32's (96).
# Here: (C1) is block B a byte-identical copy of the whole IAT area at a fixed delta?
#       (C2) are block-A thunk targets members of the 3944-entry ctor table (R271 claim)?
#       (C3) what is in .detour besides the import table?
#       (C4) where would the ORIGINAL import table have been (pre-.detour)? look for a
#            second descriptor-like array whose Name field points at a DLL string.
import struct, collections
import pefile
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
def secof(va):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs: return nm
    return None

FTS = [0x7e1000, 0x7e1028, 0x7e1048, 0x7e1050, 0x7e1058, 0x7e10b4, 0x7e10d0, 0x7e135c,
       0x7e138c, 0x7e1394, 0x7e1518, 0x7e1528, 0x7e1540, 0x7e1590, 0x7e15c8, 0xb93758]
print('# C0 which section holds each FirstThunk:')
for f in FTS:
    print('   FT=%08x sec=%s' % (f, secof(f)))

# ---- C1: is 0x80f2f0.. the same bytes as 0x7e1000.. shifted by 0x2E2F0? -----
DELTA = 0x80f2f0 - 0x7e1000
print('# C1 delta = 0x%x' % DELTA)
same = diff = 0
firstdiff = None
for va in range(0x7e1000, 0x7e15c8 + 0x40):
    a = rd(va, 4); b = rd(va+DELTA, 4)
    if a == b: same += 1
    else:
        diff += 1
        if firstdiff is None: firstdiff = va
print('   dword-compare over IAT area [0x7e1000,0x7e1608): same=%d diff=%d firstdiff=%s' %
      (same, diff, hex(firstdiff) if firstdiff else 'none'))
print('   byte-identical whole .rdata? %s' % (rd(0x7e1000, 0x30074) == rd(0x7e1000+DELTA, 0x30074)))
print('   so the copy region is [0x%08x, 0x%08x) which ends at .rdata end 0x%08x' %
      (0x80f2f0, 0x80f2f0+0x30074, 0x811074))
print('   .rdata VirtualSize end = 0x%08x  (so copy tail is beyond vsz? %s)' %
      (0x7e1000+0x30074, 0x80f2f0+0x30074 > 0x7e1000+0x30074))

# ---- C2: are KERNEL32 thunk targets members of the 3944-entry ctor table? ---
pw = [s for s in secs if s[0] == '.data'][0]
# ctor table read from file image exactly as R271 did
tbl_raw = rd(0x812000, 3945*4)
tbl = list(struct.unpack('<3945I', tbl_raw))
print('# C2 ctor table n=%d first=%08x last=%08x' % (len(tbl), tbl[0], tbl[-1]))
# rebuild properly: the 3944 entries are at 0x812004..0x815da4 (first dword is terminator 0)
entries = list(struct.unpack('<3944I', rd(0x812004, 3944*4)))
print('   entries[0]=%08x entries[-1]=%08x strictly increasing? %s' %
      (entries[0], entries[-1], all(entries[i] < entries[i+1] for i in range(len(entries)-1))))
eset = set(entries)
kern = [u32(0x7e10d0 + 4*i) for i in range(162)]
print('   KERNEL32 thunk targets: %d, of which members of ctor table: %d %s' %
      (len(kern), sum(1 for t in kern if t in eset),
       [hex(t) for t in kern if t in eset]))
usr = [u32(0x7e1394 + 4*i) for i in range(96)]
print('   USER32 thunk targets: %d, of which members of ctor table: %d %s' %
      (len(usr), sum(1 for t in usr if t in eset), [hex(t) for t in usr if t in eset]))
allv = kern + usr
print('   union %d, members %d' % (len(set(allv)), sum(1 for t in set(allv) if t in eset)))
print('   range of thunk targets 0x%x..0x%x ; ctor entry range 0x%x..0x%x' %
      (min(allv), max(allv), entries[0], entries[-1]))

# ---- C3: .detour content --------------------------------------------------
det = [s for s in secs if s[0] == '.detour'][0]
nm, dva, dvs, drs, dpr = det
print('# C3 .detour VA=%08x vsz=%x rawsz=%x' % (dva, dvs, drs))
blob = D[dpr:dpr+drs]
print('   nonzero bytes: %d / %d' % (sum(1 for b in blob if b), drs))
# string table inside
strs = []
i = 0
while i < len(blob):
    if 32 <= blob[i] < 127:
        j = i
        while j < len(blob) and 32 <= blob[j] < 127: j += 1
        if j-i >= 4: strs.append((dva+i, blob[i:j].decode('latin1')))
        i = j
    else:
        i += 1
print('   printable runs >=4: %d' % len(strs))
for va, s in strs[:40]:
    print('     %08x %s' % (va, s))
# is there executable-looking code (call/jmp/push) in .detour?
code = blob
dens = collections.Counter()
for b in code[:0x200]:
    pass
pro = sum(1 for k in range(len(code)-1) if code[k:k+2] in (b'\x55\x8b', b'\x8b\xff', b'\x53\x8b', b'\xe8\x00'))
print('   bytes matching common prologue prefixes at even-ish offsets: %d' % pro)

# ---- C4: is there a SECOND descriptor array (original import table)? ------
print('# C4 scanning all sections for 20-byte records whose Name field resolves to <x>.dll')
found = []
for nm2, v, vs, rs, pr in secs:
    for a in range(v, v+rs-20, 4):
        e = rd(a, 20)
        oft, ts, fc, name, ft = struct.unpack('<IIIII', e)
        if not (0 < name < 0x800000): continue
        s = cstr(name + IB, 24)
        if s.lower().endswith('.dll') and len(s) >= 7:
            found.append((a, s, oft+IB, ft+IB))
print('   descriptor-like records with resolvable dll name: %d' % len(found))
for f in found[:20]:
    print('     %08x name=%s OFT=%08x FT=%08x' % f)
