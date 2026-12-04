import pefile, capstone, hashlib, struct, re, json

PATH = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b = open(PATH, 'rb').read()
print('sha256', hashlib.sha256(b).hexdigest())
pe = pefile.PE(data=b)
ib = pe.OPTIONAL_HEADER.ImageBase
print('imagebase', hex(ib))
for s in pe.sections:
    print('sect', s.Name.rstrip(b'\0').decode(errors='replace'), hex(ib + s.VirtualAddress), hex(s.PointerToRawData), hex(s.SizeOfRawData), hex(s.Misc_VirtualSize))

s = next(x for x in pe.sections if x.Name.rstrip(b'\0') == b'.text')
tva = ib + s.VirtualAddress
raw = s.PointerToRawData
size = s.SizeOfRawData
print('offset target', hex(raw + 0x7cf762 - tva))
print('bytes around', b[raw + 0x7cf762 - tva - 4:raw + 0x7cf762 - tva + 16].hex())
code = b[raw:raw + size]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
xs = list(md.disasm_lite(code, tva))
print('xs len', len(xs), 'first', repr(xs[0]), 'last', repr(xs[-1]))
found = [x for x in xs if x[0] == 0x7cf762]
print('found', found)
p = struct.pack('<I', 0x87c584)
hits = [x for x in xs if p in code[x[0] - tva:x[0] - tva + x[1]]]
print('token hits', len(hits), [(hex(x[0]), x[2], x[3]) for x in hits])
