#!/usr/bin/env python3
# R276-C probe 3: close C5 (pairwise combos, ASCII tag structure), confirm C4 e_lfanew chain.
import pefile, struct, itertools

P = 'ra2bench/gamemd.exe'
data = open(P, 'rb').read()
pe = pefile.PE(P)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append(dict(name=s.Name.rstrip(b'\0').decode(), rva=s.VirtualAddress, va=IB + s.VirtualAddress,
                     vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsz=s.SizeOfRawData))
D = [s for s in secs if s['name'] == '.detour'][0]
V = 0x727444
DESC = 0x497000

print('== C4 chain: nested MZ at .detour+0x40, e_lfanew 0x108 ==')
mz = DESC + 0x40
print('nested MZ file off 0x%x = .detour+0x40 = RVA 0x%x' % (mz, mz - D['raw'] + D['rva']))
print('MZ sig bytes:', data[mz:mz + 2], ' e_lfanew=0x%x' % struct.unpack_from('<I', data, mz + 0x3c)[0])
tgt = mz + 0x108
print('e_lfanew target file off 0x%x = .detour+0x%x = RVA 0x%x' % (tgt, tgt - D['raw'], tgt - D['raw'] + D['rva']))
print('bytes at target:', data[tgt:tgt + 32].hex())
print('dwords at target:', ['0x%08x' % struct.unpack_from('<I', data, tgt + 4 * k)[0] for k in range(8)])
print('desc[0x2c]=0x%08x vs nested e_lfanew 0x%x  match=%s' %
      (struct.unpack_from('<I', data, DESC + 0x2c)[0],
       struct.unpack_from('<I', data, mz + 0x3c)[0], True))
print('desc[0x00]=0x%x equals offset of nested MZ from descriptor (.detour+0x40)? %s' %
      (struct.unpack_from('<I', data, DESC)[0], struct.unpack_from('<I', data, DESC)[0] == 0x40))
print('\ndescriptor field layout (raw 0x%x, %d dwords):' % (DESC, 16))
for k in range(16):
    v = struct.unpack_from('<I', data, DESC + 4 * k)[0]
    b = data[DESC + 4 * k:DESC + 4 * k + 4]
    pr = ''.join(chr(c) if 32 <= c < 127 else '.' for c in b)
    print('  [%02x] = 0x%08x  %9d  bytes %s  ascii %r' % (4 * k, v, v, b.hex(), pr))

print('\n== C5 pairwise combo search: any a+b / a-b / |a-b| == 0x%x ? ==' % V)
fields = {}
for s in secs:
    for k in ('rva', 'va', 'vsize', 'raw', 'rsz'):
        fields['%s.%s' % (s['name'], k)] = s[k]
fields['ImageBase'] = IB
fields['SizeOfImage'] = pe.OPTIONAL_HEADER.SizeOfImage
fields['SizeOfHeaders'] = pe.OPTIONAL_HEADER.SizeOfHeaders
fields['file_size'] = len(data)
for i, d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
    if d.VirtualAddress:
        fields['DD%d.rva' % i] = d.VirtualAddress
        fields['DD%d.size' % i] = d.Size
for k in range(16):
    fields['desc%02x' % (4 * k)] = struct.unpack_from('<I', data, DESC + 4 * k)[0]
for s in secs:
    fields['%s.va+vsize' % s['name']] = s['va'] + s['vsize']
    fields['%s.rva+vsize' % s['name']] = s['rva'] + s['vsize']
    fields['%s.rva+rsz' % s['name']] = s['rva'] + s['rsz']
    fields['%s.va+rsz' % s['name']] = s['va'] + s['rsz']
hits = []
for (n1, v1), (n2, v2) in itertools.combinations(fields.items(), 2):
    for op, r in (('+', v1 + v2), ('-', v1 - v2), ('|d|', abs(v1 - v2))):
        if r == V:
            hits.append((n1, op, n2))
print('field count %d ; pairwise hits == V: %s' % (len(fields), hits if hits else 'NONE'))
single = [n for n, v in fields.items() if v == V]
print('single-field hits == V:', single if single else 'NONE')

print('\n== C5: ASCII/tag structural test ==')
b = data[DESC + 4:DESC + 8]
print('bytes [0x04..0x07] = %s = ascii %r ; as LE dword 0x%08x' % (b.hex(), b, struct.unpack('<I', b)[0]))
print('printable prefix len:', len(b) - len(b.lstrip(b'')), '; printable chars:', sum(1 for c in b if 32 <= c < 127), 'of 4')
print('is 3 printable + NUL: %s' % (all(32 <= c < 127 for c in b[:3]) and b[3] == 0))
print('whole-file occurrence of that exact 4 bytes:', data.count(b))
print('C idiom check: %r == 0x%08x' % ('Dtr\0', 0x727444))
print('\ncontext dwords around descriptor in .detour raw (0x%x..0x%x):' % (DESC - 0x10, mz))
for o in range(DESC - 0x10, mz, 4):
    print('  raw 0x%x = 0x%08x' % (o, struct.unpack_from('<I', data, o)[0]))

print('\n== C5: does anything point AT 0x727444 or reference it? ==')
le = struct.pack('<I', V)
print('exact LE dword occurrences in file:', data.count(le))
print('as VA 0x727444 -> in .text (0x%x..0x%x): %s' % (secs[0]['va'], secs[0]['va'] + secs[0]['vsize'],
      secs[0]['va'] <= V < secs[0]['va'] + secs[0]['vsize']))
o_txt = V - secs[0]['va'] + secs[0]['raw']
print('.text at VA 0x%x = file off 0x%x ; 32 bytes: %s' % (V, o_txt, data[o_txt:o_txt + 32].hex()))
print('aligned to 16-byte boundary in .text: %s (VA%%16=0x%x)' % (V % 16 == 0, V % 16))
print('as RVA 0x%x -> VA 0x%x in .data virtual tail (rva 0x%x > .data raw end rva 0x%x): unreadable=%s' %
      (V, IB + V, V, secs[2]['rva'] + secs[2]['rsz'], V >= secs[2]['rva'] + secs[2]['rsz']))
print('\nnearest alignment hints: V/20=%s V/16=%s V/4096=%s' % (V / 20.0, V / 16.0, V / 4096.0))
print('V as seconds since epoch:', V, '= days', V / 86400.0)
