#!/usr/bin/env python3
# R275-D audit item A4 - read only
import hashlib, struct
P='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data=open(P,'rb').read()
print('== env ==')
print('size', len(data))
print('sha256', hashlib.sha256(data).hexdigest())
try:
    import pefile
    pe=pefile.PE(P, fast_load=True)
    for s in pe.sections:
        print('sec %-8s VA %#x vsize %#x rawsize %#x rawptr %#x' % (
            s.Name.rstrip(b'\x00').decode(), s.VirtualAddress,
            s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))
    print('ImageBase', hex(pe.OPTIONAL_HEADER.ImageBase))
except Exception as e:
    print('pefile failed', e)

print('== A4-1 detour first 64 bytes as 16 dwords (raw 0x497000) ==')
off=0x497000
dw=struct.unpack('<16I', data[off:off+64])
for i,v in enumerate(dw):
    print('  dword[%2d] @0x%x = 0x%x' % (i, off+4*i, v))
print('  dwords in order:', ' '.join('0x%x'%v for v in dw))

print('== A4-2 whole-image byte scan for LE dword 0x727444 (44 74 72 00) ==')
pat=b'\x44\x74\x72\x00'
hits=[]
i=data.find(pat)
while i>=0:
    hits.append(i)
    i=data.find(pat, i+1)
print('  hit count:', len(hits))
for h in hits:
    print('  fileoff 0x%x  va~0x%x' % (h, h-0x1000+0x401000))
print('== A4-2b sanity: same scan for other anchors ==')
for v in (0x40, 0x25c0, 0x40f0e0, 0x140, 0x608, 0x108, 0x793000, 0x7f9594):
    p=struct.pack('<I', v)
    c=0; j=data.find(p)
    while j>=0:
        c+=1; j=data.find(p, j+1)
    print('  value 0x%-8x total occurrences %d' % (v, c))

print('== A4-3 MZ at fileoff 0x497040 ==')
mz=0x497040
print('  bytes[0x497040:0x497048] =', data[mz:mz+8].hex())
print('  is MZ:', data[mz:mz+2]==b'MZ')
elfanew=struct.unpack('<I', data[mz+0x3c:mz+0x40])[0]
print('  e_lfanew @0x49707c = 0x%x' % elfanew)
at=mz+elfanew
print('  target fileoff = 0x%x' % at)
print('  4 bytes there =', data[at:at+4].hex(), 'as dword = 0x%x' % struct.unpack('<I',data[at:at+4])[0])
print('  8 bytes there =', data[at:at+8].hex())
print('  size of embedded PE-ish region: .detour vsize 0x2718 rawsize end 0x499718, file end 0x%x' % len(data))
