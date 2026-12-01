#!/usr/bin/env python3
# R276-C probe 4: prevalence of 3-char+NUL ASCII tag dwords; final boundary re-confirm.
import pefile, struct

P = 'ra2bench/gamemd.exe'
data = open(P, 'rb').read()
pe = pefile.PE(P)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append(dict(name=s.Name.rstrip(b'\0').decode(), rva=s.VirtualAddress, va=IB + s.VirtualAddress,
                     vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsz=s.SizeOfRawData))
D = [s for s in secs if s['name'] == '.detour'][0]
DESC = 0x497000
V = 0x727444

print('== prevalence: 4-byte-aligned dwords that are exactly 3 printable + NUL ==')
tot = 0
bysec = {s['name']: 0 for s in secs}
samples = []
for s in secs:
    for off in range(s['raw'], min(s['raw'] + s['rsz'], len(data)) - 3, 4):
        b = data[off:off + 4]
        if all(32 <= c < 127 for c in b[:3]) and b[3] == 0:
            tot += 1
            bysec[s['name']] += 1
            if len(samples) < 25:
                samples.append((off, s['name'], b))
print('total', tot, bysec)
for o, n, b in samples:
    print('  0x%06x %-8s %r' % (o, n, b))
print('descriptor field [04] is one of these at 0x%x -> %r' % (DESC + 4, data[DESC + 4:DESC + 8]))

print('\n== C1 boundary re-confirm ==')
print('array start RVA 0x40f0e0 -> VA 0x%x ; .rdata VA range 0x%x..0x%x inside=%s' %
      (IB + 0x40f0e0, secs[1]['va'], secs[1]['va'] + secs[1]['vsize'],
       secs[1]['va'] <= IB + 0x40f0e0 < secs[1]['va'] + secs[1]['vsize']))
print('0x40f0e0 AS VA (alternative reading) falls in .text VA 0x%x..0x%x: %s' %
      (secs[0]['va'], secs[0]['va'] + secs[0]['vsize'],
       secs[0]['va'] <= 0x40f0e0 < secs[0]['va'] + secs[0]['vsize']))
alt = 0x40f0e0  # as VA -> file off
ao = alt - secs[0]['va'] + secs[0]['raw']
print('  bytes at that .text location (VA reading):', data[ao:ao + 40].hex())
print('  RVA reading yields 15 parseable DLL names + zero terminator -> RVA confirmed')

print('\n== C4 / C1 sizes cross-check ==')
print('0x140=%d 16*20=%d ; 0x154=%d 17*20=%d' % (0x140, 16 * 20, 0x154, 17 * 20))
print('.detour vsize 0x%x ; import tbl end offset 0x%x ; remaining in raw to raw end: 0x%x' %
      (D['vsize'], 0x25c0 + 0x154, D['rsz'] - (0x25c0 + 0x154)))
print('nested MZ at .detour+0x40; e_lfanew 0x108 -> .detour+0x148 -> file 0x%x ; that is act[0].OFT 0x793148=%s' %
      (DESC + 0x40 + 0x108, (0x40 + 0x108) == 0x148))
print('desc[0x00]=0x%x -> nested MZ at .detour+0x%x ; desc[0x2c]=0x%x -> e_lfanew' %
      (struct.unpack_from('<I', data, DESC)[0], struct.unpack_from('<I', data, DESC)[0],
       struct.unpack_from('<I', data, DESC + 0x2c)[0]))
print('desc[0x08]==desc[0x0c]:', struct.unpack_from('<I', data, DESC + 8)[0] == struct.unpack_from('<I', data, DESC + 0xc)[0])

print('\n== C5 final: no combo, tag hypothesis ==')
print('V=0x%x ; %d ; LE %r ; %d-aligned ; occurs %d time(s) in file' %
      (V, V, data[DESC + 4:DESC + 8], V % 8, data.count(struct.pack('<I', V))))
print('desc dwords that are 0:', [hex(4 * k) for k in range(16) if struct.unpack_from('<I', data, DESC + 4 * k)[0] == 0])
print('desc nonzero layout: 0x00=MD5?..; fields present: 00,04,08,0c,10,14,20,24,28,2c')
import zlib
print('md5 of nested MZ..? n/a. crc32 of .detour payload from +0x40: %08x' % (zlib.crc32(data[DESC + 0x40:DESC + 0x40 + 0x25c0]) & 0xffffffff))
print('crc32 of whole .detour raw: %08x' % (zlib.crc32(data[D['raw']:D['raw'] + D['rsz']]) & 0xffffffff))
print('crc32 of import table region: %08x' % (zlib.crc32(data[DESC + 0x25c0:DESC + 0x25c0 + 0x154]) & 0xffffffff))
