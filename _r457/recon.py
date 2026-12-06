#!/usr/bin/env python3
"""R457 reconnaissance: local function decode + anchor/cross-ref census.
Memory-safe: detail decode only on 0x7CF7E8..0x7CFB20; linear scan uses disasm_lite on 64KB chunks.
"""
import hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
sec = pe.sections[0]
va0 = ib + sec.VirtualAddress
raw = sec.PointerToRawData
vsize = sec.Misc_VirtualSize
text = data[raw:raw + vsize]
md = Cs(CS_ARCH_X86, CS_MODE_32)

print('EXE_SHA256', hashlib.sha256(data).hexdigest())
print('TEXT_SHA256', hashlib.sha256(text).hexdigest())
print('IB', hex(ib), 'TEXT_VA', hex(va0), 'RAW', hex(raw), 'VSIZE', hex(vsize))

def off(va):
    return raw + va - va0

def hunks(va_a, va_b):
    return data[off(va_a):off(va_b)]

print('\n=== FULL LOCAL DECODE 0x7CF7E8..0x7CFB20 (detail on local window only) ===')
for i in md.disasm(hunks(0x7CF7E8, 0x7CFB20), 0x7CF7E8):
    print('%08X  %-20s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))

print('\n=== ANCHOR CENSUS ===')
anchors = {
    0x7CF821: '894df0', 0x7CF97A: '8b4df0', 0x7CF97D: '8d0cf9',
    0x7CF986: '8b4df0', 0x7CF989: '8d0cf9', 0x7CF98F: '895104',
    0x7CF995: '895108', 0x7CF998: '8b4a04', 0x7CF99B: '3b4a08',
    0x7CF99E: '7563', 0x7CF9A0: '8a4c0704', 0x7CF9AC: '884c0704',
    0x7CFA06: '891a', 0x7CFA0C: 'ff08',
}
for va, hx in anchors.items():
    b = bytes.fromhex(hx)
    here = data[off(va):off(va) + len(b)].hex() == hx
    ft = text.count(b)
    fa = data.count(b)
    w1 = data[off(va) + 1:off(va) + 1 + len(b)] == b
    print('%08X %-12s here=%s text=%d file=%d wrongVAplus1=%d' % (va, hx, here, ft, fa, int(w1)))
for hx in ['deadbeef', 'deadbeefbeefdead', '894f05', '8a4c0705']:
    print('CONTROL', hx, 'text=%d file=%d' % (text.count(bytes.fromhex(hx)), data.count(bytes.fromhex(hx))))

print('\n=== REGS/STACK TOUCHES eax edi [ebp-0x10] IN 0x7CF7E8..0x7CFB20 ===')
for i in md.disasm(hunks(0x7CF7E8, 0x7CFB20), 0x7CF7E8):
    s = i.op_str
    if ('eax' in s and i.mnemonic.startswith('mov')) or 'ebp - 0x10' in s or ('edi' in s and i.mnemonic in ('mov', 'lea', 'sar', 'inc', 'dec', 'cmp', 'push', 'pop')):
        print('%08X  %-20s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, s))

print('\n=== CROSS-REFS to 0x7CF7E8 (linear lite scan, 64KB chunks) ===')
target = 0x7CF7E8
hits = []
chunk = 65536
for start in range(0, len(text) - 15, chunk):
    part = text[start:start + chunk + 15]
    for i in md.disasm_lite(part, va0 + start):
        # disasm_lite yields (address, size, mnemonic, op_str)
        addr, size, mnemonic, op_str = i
        ops = op_str.strip().lower().lstrip('0x')
        if mnemonic in ('call', 'jmp') and ops == hex(target)[2:]:
            hits.append((addr, mnemonic, op_str))
for h in hits:
    print('%08X %s %s' % h)
print('DIRECT_XREF_COUNT', len(hits))
# Raw fallback: E8/EB/E9 rel32 byte-level candidates (must be cross-checked by disasm above)
raw_hits = []
for k in range(len(text) - 5):
    if text[k] in (0xE8, 0xE9):
        rel = int.from_bytes(text[k + 1:k + 5], 'little', signed=True)
        if va0 + k + 5 + rel == target:
            raw_hits.append(va0 + k)
print('RAW_REL32_CANDIDATES', [hex(x) for x in raw_hits], 'count', len(raw_hits))