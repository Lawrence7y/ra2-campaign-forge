import pefile, capstone, struct, re

b = open('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe', 'rb').read()
pe = pefile.PE(data=b)
ib = pe.OPTIONAL_HEADER.ImageBase
s = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
tva = ib + s.VirtualAddress
raw = s.PointerToRawData
size = s.SizeOfRawData
code = b[raw:raw + size]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
xs = list(md.disasm_lite(code, tva))
print('count', len(xs), 'sample', repr(xs[0]))
target = 0x7cf762
found = [x for x in xs if x[0] == target]
print('at target', found)
for x in found:
    seg = code[x[0] - tva:x[0] - tva + x[1]]
    print('seg', seg.hex(), 'pack', struct.pack('<I', 0x87c584).hex())
p = struct.pack('<I', 0x87c584)
hits = [x for x in xs if p in code[x[0] - tva:x[0] - tva + x[1]]]
print('token hits', len(hits), [(hex(x[0]), x[2], x[3]) for x in hits[:10]])
for a in (0x7cf762, 0x7cf778, 0x7cf768, 0x7cfe1c, 0x7cfecd, 0x7cfb13, 0x7d06e8, 0x7d06be):
    rs = [x for x in xs if x[2] in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', x[3] or '') and int(x[3], 16) == a]
    print('target', hex(a), 'direct', len(rs), [(hex(x[0]), x[2], x[3]) for x in rs[:12]])
