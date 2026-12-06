#!/usr/bin/env python3
# R272 m6: pin down the THREE import-related structures found in this image and decide
# which is authoritative. This is the correction of R271's claim that
# 0x7e10d0..0x7e1354 and 0x80f2f0..0x80f574 are C++ vtables/static method tables.
#
# measured so far:
#  - DataDirectory[1] (import) RVA 0x7955c0 -> .detour VA 0xb955c0: 16 descriptors, RVAs.
#    Their FirstThunk fields -> .rdata: 0x7e1000/0x7e1028/0x7e1048/0x7e1050/0x7e1058/
#    0x7e10b4/0x7e10d0/0x7e135c/0x7e138c/0x7e1394/0x7e1518/0x7e1528/0x7e1540/0x7e1590/
#    0x7e15c8 and one -> .detour 0xb93758.
#  - 0x7e10d0 is KERNEL32's IAT: 162 thunks, names resolved (VirtualProtect first).
#  - a second 16-record descriptor table sits in .data at 0x80f0e0 with OFT -> 0x80f2f0.
#  - a third dll name "RNEL32.dll" exists at 0x81234c.
# Now: exact deltas, byte-equality of the duplicated IAT, who references each table,
#      and whether the .data copy is reachable at all (i.e. dead/anti-analysis or used).
import struct, collections
S = 'ra2bench/gamemd.exe'
IB = 0x400000
import pefile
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

DET_DESC = 0xb955c0     # active (DataDirectory[1])
DATA_DESC = 0x80f0e0    # inactive copy in .data

def dump_desc(tab, label):
    print('# %s descriptor table @ %08x (sec %s)' % (label, tab, secof(tab)))
    recs = []
    for k in range(24):
        e = rd(tab+20*k, 20)
        if len(e) < 20: break
        oft, ts, fc, name, ft = struct.unpack('<IIIII', e)
        if name == 0 and ft == 0 and oft == 0: break
        recs.append((k, oft, ts, fc, name, ft))
        print('  %s%d raw OFT=%08x TS=%d FC=%04x Name=%08x FT=%08x | VA OFT=%08x Name=%08x FT=%08x dll=%s'
              % (label, k, oft, ts, fc, name, ft, oft+IB, name+IB, ft+IB, cstr(name+IB, 24)))
    return recs

r_det = dump_desc(DET_DESC, 'DET')
r_dat = dump_desc(DATA_DESC, 'DAT')

print('# terminator check: DET next rec OFT/Name/FT = %08x/%08x/%08x' %
      tuple(struct.unpack('<III', rd(DET_DESC+20*len(r_det)+[0, 12, 16][0], 4) +
                          rd(DET_DESC+20*len(r_det)+12, 4) + rd(DET_DESC+20*len(r_det)+16, 4))))

# ---- delta and byte equality of the two thunk arrays ----------------------
print('# IAT duplication')
for (k1, oft1, _a, _b, _c, ft1), (k2, oft2, _d, _e, _f, ft2) in zip(r_det, r_dat):
    d = (oft2+IB) - (oft1+IB) if oft1 and oft2 else None
    print('  %2d  DET.OFT+IB=%08x  DAT.OFT+IB=%08x  delta=%s  DET.FT+IB=%08x DAT.FT+IB=%08x  same? %s'
          % (k1, oft1+IB if oft1 else 0, oft2+IB if oft2 else 0,
             ('%x' % d) if d is not None else '-', ft1+IB, ft2+IB, ft1 == ft2))

# byte equality of KERNEL32 thunk array (162) and USER32 (96)
print('# KERNEL32 array 162 dwords identical between 0x7e10d0 and 0x80f2f0 ?',
      rd(0x7e10d0, 648) == rd(0x80f2f0, 648))
print('# USER32 array 96 dwords identical between 0x7e1394 and 0x80f5b4 ?',
      rd(0x7e1394, 384) == rd(0x80f5b4, 384))
print('# whole region 0x7e1000..0x7e15c8 vs 0x80f220..0x80f7e8 (delta 0x%x) ?' % (0x80f220-0x7e1000),
      rd(0x7e1000, 0x5c8) == rd(0x80f220, 0x5c8))
print('#   (descriptor order differs between the two tables: DAT is sorted by dll, DET by first-thunk)')

# ---- RNEL32 -------------------------------------------------------------
print('# RNEL32 record')
va = 0x81234c
print('  cstr@%08x = %r  sec=%s' % (va, cstr(va, 24), secof(va)))
for k in range(24):
    e = rd(0x80f0e0+20*k, 20)
    oft, ts, fc, name, ft = struct.unpack('<IIIII', e)
    if name+IB == va:
        print('  found in DAT table at rec %d: OFT=%08x FT=%08x' % (k, oft+IB, ft+IB))
        n = 0
        while True:
            t = u32(oft+IB+4*n)
            if not t: break
            n += 1
        print('  RNEL32 thunks=%d first4=%s' % (n, [hex(u32(oft+IB+4*i)) for i in range(min(4, n))]))
        print('  FT cells first4=%s' % [hex(u32(ft+IB+4*i)) for i in range(4)])
        break

# ---- who references the .data descriptor table? -------------------------
print('# references to .data descriptor table 0x80f0e0 / to .data thunk area 0x80f2f0')
for target in (0x80f0e0, 0x80f2f0, 0x80f220):
    hits = []
    for nm, v, vs, rs, pr in secs:
        for a in range(v, v+rs-3, 4):
            if a == target: continue
            if u32(a) == target: hits.append((nm, a))
    print('  %08x -> %d %s' % (target, len(hits), [(h[0], hex(h[1])) for h in hits[:8]]))

# ---- .detour header: what is at the very start --------------------------
print('# .detour head')
det = [s for s in secs if s[0] == '.detour'][0]
nm, dva, dvs, drs, dpr = det
head = struct.unpack('<16I', rd(dva, 64))
print('  first 16 dwords:', [hex(x) for x in head])
print('  printable at +0x04:', rd(dva+4, 4))
print('  MZ at +0x40?', rd(dva+0x40, 2) == b'MZ')
print('  DOS header e_lfanew at +0x40+0x3c =', hex(u32(dva+0x40+0x3c)))
lf = u32(dva+0x40+0x3c)
print('  bytes at MZ+0x%x: %s' % (lf, rd(dva+0x40+lf, 24).hex() if lf and lf < 0x3000 else 'oob'))
