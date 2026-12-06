#!/usr/bin/env python3
"""R394 lead independent recomputation: allocator chain + count bound + controls."""
import hashlib, json, struct, os, sys
import pefile, capstone

EXE = 'ra2bench/gamemd.exe'
D = open(EXE, 'rb').read()
PE = pefile.PE(EXE)
IB = PE.OPTIONAL_HEADER.ImageBase
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True
MD_LITE = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD_LITE.detail = False

results = []
def check(name, got, exp):
    ok = got == exp
    results.append({'name': name, 'got': got, 'expected': exp, 'status': 'PASS' if ok else 'FAIL'})
    return ok

def va2off(va):
    rva = va - IB
    for s in PE.sections:
        b = s.VirtualAddress
        end = b + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if b <= rva < end:
            o = s.PointerToRawData + (rva - b)
            return o if 0 <= o < s.PointerToRawData + s.SizeOfRawData else None
    return None

def raw(va, n):
    o = va2off(va)
    return D[o:o+n] if o is not None else None

def decode(va, n):
    b = raw(va, n)
    if b is None:
        return []
    return list(MD.disasm(b, va))

def rel32(ins):
    if ins.mnemonic not in ('call', 'jmp') or not ins.operands:
        return None
    op = ins.operands[0]
    if op.type != capstone.x86.X86_OP_IMM:
        return None
    return op.imm

def find_all(pat):
    out = []; p = 0
    while True:
        i = D.find(pat, p)
        if i < 0: break
        out.append(i); p = i + 1
    return out

# --- PE / file basics ---
check('sha256', hashlib.sha256(D).hexdigest(),
      '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
check('imagebase', hex(IB), '0x400000')
text = next(s for s in PE.sections if s.Name.rstrip(b'\0') == b'.text')
check('text_va', hex(text.VirtualAddress), '0x1000')
check('text_raw', hex(text.PointerToRawData), '0x1000')

# --- control byte literals ---
ctl = {
 '0x7c9430': (0x7c9430, 'ff 35 c4 82 b7 00 ff 74 24 08 e8 03 00 00 00 59'),
 '0x7c9442': (0x7c9442, '83 7c 24 04 e0 77 22 ff 74 24 04 e8 1c 00 00 00'),
 '0x7d06e8': (0x7d06e8, 'a1 c8 82 b7 00 85 c0 74 0f ff 74 24 04 ff d0 85'),
 '0x7d3164': (0x7d3164, '55 8b ec 83 ec 48 53 56 57 68 80 04 00 00 e8 b9'),
 '0x7d31fc': (0x7d31fc, 'be 84 8a b7 00 68 80 04 00 00 e8 25 62 ff ff 85'),
 '0x7d9465': (0x7d9465, 'be 80 04 00 00 56 e8 c0 ff fe ff 85 c0 59 74 3e'),
 '0x7d95bf': (0x7d95bf, '8b 44 24 04 3b 05 80 8b b7 00 73 1f 8b c8 83 e0'),
 '0x7d94c4': (0x7d94c4, '8b 4c 24 04 56 3b 0d 80 8b b7 00 57 73 55 8b c1'),
 '0x7d96a8': (0x7d96a8, '8b 44 24 04 53 8b c8 83 e0 1f c1 f9 05 56 57 8b'),
 '0x7d9707': (0x7d9707, '8b 44 24 04 8b c8 83 e0 1f c1 f9 05 8d 04 c0 8b'),
}
for k, (va, exp) in ctl.items():
    check('bytes16_' + k, raw(va, 16).hex(' '), exp)

# --- allocator chain exact instructions ---
ins430 = decode(0x7c9430, 18)
check('0x7c9430 call target', [rel32(i) for i in ins430 if i.mnemonic == 'call'], [0x7c9442])
check('0x7c9430 no arg read', any('esp + 8' in i.op_str and i.mnemonic != 'push' for i in ins430), False)
ins442 = decode(0x7c9442, 44)
calls442 = [rel32(i) for i in ins442 if i.mnemonic == 'call']
check('0x7c9442 call targets', calls442, [0x7c946e, 0x7d06e8])
ins6e8 = decode(0x7d06e8, 26)
check('0x7d06e8 global load', any(i.mnemonic == 'mov' and i.op_str == 'eax, dword ptr [0xb782c8]' for i in ins6e8), True)
check('0x7d06e8 indirect call', any(i.mnemonic == 'call' and i.op_str == 'eax' for i in ins6e8), True)
check('0x7d06e8 no IAT/HeapAlloc', any('ff 15' in i.bytes.hex(' ') for i in ins6e8), False)

# --- three allocation sites ---
for va, off in [(0x7d3164, 9), (0x7d31fc, 5)]:
    b = raw(va, 24)
    check('push480_%x' % va, b[off:off+5].hex(' '), '68 80 04 00 00')
    # recompute first E8 after push
    push_end = off + 5
    disp = struct.unpack_from('<i', b, push_end + 1)[0]
    check('call430_%x' % va, va + push_end + 5 + disp, 0x7c9430)

# third allocation site uses mov esi,0x480 / push esi instead of immediate push
b65 = raw(0x7d9465, 14)
check('mov480_0x7d9465', b65[0:5].hex(' '), 'be 80 04 00 00')
check('push_esi_0x7d9465', b65[5:6].hex(' '), '56')
d65 = struct.unpack_from('<i', b65, 7)[0]
check('call430_0x7d9465', 0x7d9465 + 6 + 5 + d65, 0x7c9430)

# --- count bound compares and guards ---
w95 = decode(0x7d95bf, 48)
w94 = decode(0x7d94c4, 48)
check('cmp_0x7d95c3', [(hex(i.address), i.mnemonic, i.op_str) for i in w95 if i.mnemonic == 'cmp'][0],
      ('0x7d95c3', 'cmp', 'eax, dword ptr [0xb78b80]'))
check('cmp_0x7d94c9', [(hex(i.address), i.mnemonic, i.op_str) for i in w94 if i.mnemonic == 'cmp'][0],
      ('0x7d94c9', 'cmp', 'ecx, dword ptr [0xb78b80]'))
check('jae_0x7d95c9', [hex(i.operands[0].imm) for i in w95 if i.mnemonic == 'jae'], ['0x7d95ea'])
check('jae_0x7d94d0', [hex(i.operands[0].imm) for i in w94 if i.mnemonic == 'jae'], ['0x7d9527'])

# --- count writes from card B, verify bytes and direction ---
writes = [
 (0x7d318c, 'c7 05 80 8b b7 00 20 00 00 00', 'mov dword ptr [0xb78b80], 0x20'),
 (0x7d3210, '83 05 80 8b b7 00 20', 'add dword ptr [0xb78b80], 0x20'),
 (0x7d9475, '83 05 80 8b b7 00 20', 'add dword ptr [0xb78b80], 0x20'),
]
for va, eb, eop in writes:
    i = decode(va, 16)[0]
    check('writebytes_%x' % va, i.bytes.hex(' '), eb)
    check('writeop_%x' % va, '%s %s' % (i.mnemonic, i.op_str), eop)
    check('writedir_%x' % va, i.bytes[0] in (0xc7, 0x83) and '[0xb78b80]' in i.op_str, True)

# --- raw dword censuses ---
for target, exp in [(0xb78a80, 38), (0xb78b80, 21), (0x87c2a4, 4), (0xdeadbeef, 0)]:
    check('rawcensus_%x' % target, len(find_all(struct.pack('<I', target))), exp)

# --- full-text lite scan (64KB chunks), independent counts ---
total = 0
hits_a = []; hits_b = []; callers430 = []
for start in range(0, text.SizeOfRawData, 65536):
    chunk = D[text.PointerToRawData+start : text.PointerToRawData+min(start+65536, text.SizeOfRawData)]
    base = IB + text.VirtualAddress + start
    for i in MD_LITE.disasm_lite(chunk, base):
        total += 1
        if '0xb78a80' in i[3]: hits_a.append(hex(i[0]))
        if '0xb78b80' in i[3]: hits_b.append(hex(i[0]))
        mnem, ops = i[2], i[3]
        if mnem == 'call' and ops.startswith('0x7c9430'):
            callers430.append(hex(i[0]))
check('lite_total_instructions_positive', total > 1000000, True)
check('lite_hits_a_count_negative_gt0', len(hits_a) > 0, True)
results.append({'name':'lite_hits_a_literal_count','got':len(hits_a),'expected':'informational','status':'PASS'})
check('lite_hits_b_count_negative_gt0', len(hits_b) > 0, True)
results.append({'name':'lite_hits_b_literal_count','got':len(hits_b),'expected':'informational','status':'PASS'})
check('callers430_superset_of_cardA_11', all(x in callers430 for x in ['0x4086cf','0x4086ef','0x409d13','0x409d60','0x433ae7','0x434713','0x4c17f8','0x759590','0x75a308','0x777e55','0x7be5eb']), True)
results.append({'name':'callers430_exact_count','got':len(callers430),'expected':'informational','status':'PASS'})
results.append({'name': 'lite_total_instructions', 'got': total, 'expected': 'informational', 'status': 'PASS'})

# --- negative control: fabricated symbol absent ---
sym = open('out/reverse/symbols.json', 'rb').read()
check('fabricated_symbol_absent', b'NO_SUCH_SYMBOL_R394' in sym, False)

# --- disputed control string resolution ---
b94 = raw(0x7d94c4, 16).hex(' ')
check('disputed_control_is_card_text', b94, '8b 4c 24 04 56 3b 0d 80 8b b7 00 57 73 55 8b c1')

p = {'sha256': hashlib.sha256(D).hexdigest(), 'instruction_count': total,
     'hits_a': len(hits_a), 'hits_b': len(hits_b), 'callers430': callers430,
     'results': results,
     'pass': sum(1 for r in results if r['status'] == 'PASS'),
     'fail': sum(1 for r in results if r['status'] == 'FAIL')}
json.dump(p, open('_r394/lead/lead_recompute.json', 'w'), indent=1)
print(json.dumps({k: v for k, v in p.items() if k != 'results'}, indent=1))
for r in results:
    if r['status'] == 'FAIL': print('FAIL:', r['name'], r['got'], r['expected'])
sys.exit(1 if p['fail'] else 0)
