#!/usr/bin/env python3
# R296H lead independent recomputation of executor/audit key assertions.
# Rule D: audit conclusions must be recomputed by the lead session itself.
import os, hashlib, struct, json, pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = os.path.join(ROOT, 'ra2bench/gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT = os.path.join(ROOT, '_r296h/lead/lead_recalc_r296h.txt')

b = open(PE_PATH, 'rb').read()
pe = pefile.PE(PE_PATH)
ib = pe.OPTIONAL_HEADER.ImageBase

def rva2off(rva):
    return pe.get_offset_from_rva(rva)

def va2off(va):
    return rva2off(va - ib)

def rd(va, n):
    return b[va2off(va):va2off(va) + n]

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

out = {'pe_sha': sha(PE_PATH), 'corpus_sha': sha(CORPUS)}
checks = []

def check(name, ok, detail):
    checks.append({'name': name, 'ok': bool(ok), 'detail': detail})

# A: PE byte anchors
for nm, va, exp in [
    ('A1 reader 8b4604', 0x5C5993, '8b4604'),
    ('A2 writer1 894604', 0x5C5A6D, '894604'),
    ('A3 writer2 894604', 0x477C1D, '894604'),
    ('A4 writer3 894604', 0x5C5ABD, '894604'),
    ('A5 call1 e890312000', 0x5C59A8, 'e890312000'),
    ('A6 call2 e86d312000', 0x5C59CB, 'e86d312000'),
    ('A7 push eax', 0x5C59A7, '50'),
    ('A8 push esi', 0x5C59CA, '56'),
    ('A9 ret4', 0x5C59D6, 'c20400'),
]:
    got = rd(va, len(exp) // 2).hex()
    check(nm, got == exp, got)

def e8_targets(target):
    hits = []
    for s in pe.sections:
        flags = int(s.Characteristics)
        if not (flags & 0x20000000 and flags & 0x20):
            continue
        data = b[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        base = ib + s.VirtualAddress
        for i in range(len(data) - 4):
            if data[i] == 0xE8:
                dest = base + i + 5 + struct.unpack_from('<i', data, i + 1)[0]
                if dest == target:
                    hits.append((hex(base + i), data[i:i + 5].hex()))
    return hits

check('A10 zero E8 calls to 5c5990', not e8_targets(0x5C5990), e8_targets(0x5C5990))

# B: corpus census and anchors
counts = {'abfda0': 0, 'abfda4': 0, 'abfdb0': 0, 'abfdb4': 0}
neighbor = 0
lines = 0
with open(CORPUS, 'r', encoding='utf-8', newline='') as f:
    for line in f:
        lines += 1
        for t in counts:
            if t in line:
                counts[t] += 1
        if 'abfdac' in line:
            neighbor += 1
check('B1 corpus lines 1392706', lines == 1392706, lines)
check('B2 four-global census', list(counts.values()) == [29, 22, 29, 18], counts)
check('B3 store c705a0fdab0020ed7e00', rd(0x5D5AF1, 10).hex() == 'c705a0fdab0020ed7e00', rd(0x5D5AF1, 10).hex())
check('B4 store a3b0fdab00', rd(0x5D5B05, 5).hex() == 'a3b0fdab00', rd(0x5D5B05, 5).hex())
reg = e8_targets(0x5D7CE0)
check('B5 unique registrar E8 caller', reg == [('0x52caf6', 'e8e5b10a00')], reg)
check('B6 registrar call bytes', rd(0x52CAF6, 5).hex() == 'e8e5b10a00', rd(0x52CAF6, 5).hex())
check('B7 neighbor 0xabfdac refs 10', neighbor == 10, neighbor)
out['checks'] = checks
out['passed'] = sum(c['ok'] for c in checks)
out['total'] = len(checks)
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    json.dump(out, f, indent=2, ensure_ascii=False)
print(json.dumps({'passed': out['passed'], 'total': out['total'],
                  'pe_sha': out['pe_sha'], 'corpus_sha': out['corpus_sha']}, indent=2))
assert out['passed'] == out['total'], 'lead recomputation failed'
