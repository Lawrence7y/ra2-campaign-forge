# -*- coding: utf-8 -*-
"""R276 lead: .detour 64-byte descriptor full semantics.
Tests:
 T1  [0x10]/[0x14] = 0x40f0e0/0x140 as RVA -> IMAGE_IMPORT_DESCRIPTOR array of 16 records
 T2  [0x20]/[0x24] = 0x3e1000/0x608 == PE DD[12] (IAT) RVA/size
 T3  [0x1c]/[0x18] and [0x04]/[0x08]/[0x0c] against checksums of candidate ranges
 T4  reference counts of the VAs/RVAs in the image (as little-endian dwords)
 T5  what 0x727444 is, under RVA / file-offset / size readings
"""
import sys, struct, zlib, binascii, collections
sys.path.insert(0, '_r275')
from common import B, sec_of, dw
import pefile

IB = 0x400000
REC = 0x497000
D = [struct.unpack_from('<I', B, REC + 4 * i)[0] for i in range(16)]
OUT = []
OUT.append('T0 descriptor: ' + ' '.join('%x' % x for x in D))
OUT.append('T0 file size = 0x%x (%d)' % (len(B), len(B)))

pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
OUT.append('T0 SizeOfImage=0x%x ; .detour VA=0x%x vsz=0x%x raw=0x%x rsz=unspec'
           % (pe.OPTIONAL_HEADER.SizeOfImage, IB + 0x793000, 0x2718, REC))

# ---- T1: import descriptor array ----
tbl_va = IB + D[4]
nrec = D[5] // 20
OUT.append('T1 0x%x/0x%x as RVA -> VA 0x%x (%s) ; %d x 20B records'
           % (D[4], D[5], tbl_va, sec_of(tbl_va)[0], nrec))


def readstr(va, ln=64):
    nm, o = sec_of(va)
    if o is None:
        return None
    e = B.find(b'\0', o, o + ln)
    if e < 0:
        return None
    raw = B[o:e]
    if not raw or any(c < 0x20 or c > 0x7e for c in raw):
        return None
    return raw.decode('ascii')


recs = []
for k in range(nrec):
    r = [dw(tbl_va + 20 * k + 4 * j) for j in range(5)]
    recs.append(r)
named = [(k, readstr(IB + r[3]), r[4]) for k, r in enumerate(recs) if r[3]]
OUT.append('T1 records with a readable ASCII name in dword3: %d / %d' % (len(named), nrec))
pf = {e.dll.decode(): e.struct.FirstThunk for e in pe.DIRECTORY_ENTRY_IMPORT}
mine = {nm: ft for k, nm, ft in named}
OUT.append('T1 pefile DLLs=%d ; descriptor-array DLLs=%d' % (len(pf), len(mine)))
OUT.append('T1 only in pefile: %s' % sorted(set(pf) - set(mine)))
OUT.append('T1 only in descriptor array: %s' % sorted(set(mine) - set(pf)))
OUT.append('T1 FirstThunk mismatches: %s'
           % [(k, pf[k], mine[k]) for k in pf if k in mine and pf[k] != mine[k]])
OUT.append('T1 per-record (OFT, TDS, Forwarder, NameRVA, FirstThunk):')
for k, r in enumerate(recs):
    OUT.append('   %2d %s  name=%s' % (k, [hex(x) if x is not None else None for x in r],
                                       readstr(IB + r[3]) if r[3] else None))

# ---- T2: DD[12] ----
dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
OUT.append('T2 DD[12] IAT RVA=0x%x size=0x%x ; descriptor 0x%x/0x%x equal=%s'
           % (dd[12].VirtualAddress, dd[12].Size, D[8], D[9],
              (dd[12].VirtualAddress, dd[12].Size) == (D[8], D[9])))
OUT.append('T2 DD[1] IMPORT RVA=0x%x size=0x%x ; descriptor[0x28]=0x%x  (DD[1] VA=0x%x sec=%s)'
           % (dd[1].VirtualAddress, dd[1].Size, D[10], IB + dd[1].VirtualAddress,
              sec_of(IB + dd[1].VirtualAddress)[0]))
# the live (post-injection) descriptor table at DD[1]
live = IB + dd[1].VirtualAddress
liven = dd[1].Size // 20
lnamed = []
for k in range(liven):
    r = [dw(live + 20 * k + 4 * j) for j in range(5)]
    if r[3]:
        lnamed.append((k, readstr(IB + r[3]), r[4]))
OUT.append('T2 live DD[1] table %d records, named=%d, first=%s'
           % (liven, len(lnamed), lnamed[:2]))
OUT.append('T2 live table DLLs minus original-array DLLs: %s'
           % sorted({nm for _, nm, _ in lnamed} - set(mine)))

# ---- T3: checksum hypotheses ----
targets = {D[1]: '0x727444', D[2]: '0x25c0', D[3]: '0x25c0b', D[11]: '0x108', D[0]: '0x40'}
ranges = [('whole file', 0, len(B)),
          ('original image (file[0:0x497000])', 0, REC),
          ('.detour raw 0x3000', REC, 0x3000),
          ('.detour vsz 0x2718', REC, 0x2718),
          ('.text', 0x1000, 0x3e0000),
          ('.rdata', 0x3e1000, 0x31000),
          ('.rdata vsz 0x30074', 0x3e1000, 0x30074),
          ('.data raw', 0x412000, 0x6c000)]
OUT.append('T3 checksum probes (crc32 / adler32 / sum32 / fletcher-ish xor):')
hit = []
for nm, off, ln in ranges:
    seg = B[off:off + ln]
    c = zlib.crc32(seg) & 0xffffffff
    a = zlib.adler32(seg) & 0xffffffff
    s = sum(seg) & 0xffffffff
    x = 0
    for v in struct.unpack_from('<%dI' % (len(seg) // 4), seg, 0):
        x ^= v
    OUT.append('   %-32s crc32=%08x adler=%08x sum=%08x xor=%08x' % (nm, c, a, s, x))
    for val, tag in targets.items():
        if val in (c, a, s, x):
            hit.append((nm, tag, val))
OUT.append('T3 checksum matches: %s' % (hit if hit else 'none'))

# ---- T4: reference counts ----
OUT.append('T4 little-endian dword reference counts in whole image:')
for val, tag in ((0x80f0e0, 'VA of import-desc array'), (0x40f0e0, 'RVA of import-desc array'),
                 (0x7e1000, 'VA of IAT block'), (0x3e1000, 'RVA of IAT block'),
                 (0xb93000, 'VA of .detour'), (0x793000, 'RVA of .detour'),
                 (0x727444, 'desc[0x04]'), (0x25c0, 'desc[0x08]')):
    pat = struct.pack('<I', val)
    cnt = B.count(pat)
    text_off = 0x1000
    tcnt = B[text_off:0x1000 + 0x3df38d].count(pat)
    pos = []
    s = 0
    while len(pos) < 6:
        i = B.find(pat, s)
        if i < 0:
            break
        pos.append(hex(i))
        s = i + 1
    OUT.append('   0x%-8x %-26s total=%-4d in.text=%-3d first_offsets=%s'
               % (val, tag, cnt, tcnt, pos))

# ---- T5: 0x727444 ----
OUT.append('T5 0x727444 readings:')
for tag, va in (('as RVA', IB + D[1]), ('as VA', D[1]), ('as file offset', D[1])):
    nm, o = sec_of(va)
    if tag == 'as file offset':
        nm, o = 'file', D[1]
        ok = D[1] + 16 <= len(B)
    else:
        ok = o is not None and o + 16 <= len(B)
    OUT.append('   %-15s -> off/VA 0x%x sec=%s readable=%s bytes=%s'
               % (tag, va, nm, ok, B[o:o + 16].hex(' ') if ok else 'n/a'))
# .data virtual tail check
OUT.append('T5 .data VA range 0x812000..0x%x ; 0x%x inside=%s'
           % (0x812000 + 0x367be4, IB + D[1], 0x812000 <= IB + D[1] < 0x812000 + 0x367be4))
OUT.append('T5 original file size (pre-.detour) = raw start of .detour = 0x%x ; equal to 0x727444 = %s'
           % (REC, REC == D[1]))

open('_r276/lead_descsem.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
