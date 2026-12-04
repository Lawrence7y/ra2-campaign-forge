import pefile, capstone, struct, hashlib, re

PATH = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b = open(PATH, 'rb').read()
pe = pefile.PE(data=b)
ib = pe.OPTIONAL_HEADER.ImageBase
s = next(x for x in pe.sections if x.Name.rstrip(b'\0') == b'.text')
tva = ib + s.VirtualAddress
raw = s.PointerToRawData
size = s.SizeOfRawData
code = b[raw:raw + size]
print('sha256', hashlib.sha256(b).hexdigest(), 'text_va', hex(tva), 'raw', hex(raw), 'size', hex(size))

def e8_callers(target):
    out = []
    pos = 0
    while True:
        k = code.find(b'\xe8', pos)
        if k < 0:
            break
        if k + 5 <= len(code):
            rel = struct.unpack('<i', code[k + 1:k + 5])[0]
            if tva + k + 5 + rel == target:
                out.append((hex(tva + k), code[k:k + 5].hex()))
        pos = k + 1
    return out

def e9_callers(target):
    out = []
    pos = 0
    while True:
        k = code.find(b'\xe9', pos)
        if k < 0:
            break
        if k + 5 <= len(code):
            rel = struct.unpack('<i', code[k + 1:k + 5])[0]
            if tva + k + 5 + rel == target:
                out.append((hex(tva + k), code[k:k + 5].hex()))
        pos = k + 1
    return out

def byte_token_rows(tok):
    pat = struct.pack('<I', tok)
    out = []
    pos = 0
    while True:
        k = code.find(pat, pos)
        if k < 0:
            break
        out.append(hex(tva + k))
        pos = k + 1
    return out

for a in (0x7cf762, 0x7cf778, 0x7cf768, 0x7cfe1c, 0x7cfecd, 0x7cfb13, 0x7d06e8, 0x7d06be):
    print('E8', hex(a), e8_callers(a))
    print('E9', hex(a), e9_callers(a))
for tok in (0x87c584, 0x87c585, 0x7cf762, 0x7cf778, 0x7cf768, 0x41c4):
    print('TOK', hex(tok), byte_token_rows(tok))

# detail disassembly of precise windows
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
for start, end in ((0x7cf760, 0x7cf780), (0x7cfe1c, 0x7cfecd), (0x7cfecd, 0x7cffc8), (0x7cff00, 0x7cff40)):
    seg = b[raw + start - tva:raw + end - tva]
    print('--- window', hex(start), hex(end), 'len', len(seg), 'first', seg[:16].hex())
    for x in md.disasm(seg, start):
        print(hex(x.address), x.bytes.hex(), x.mnemonic, x.op_str)
