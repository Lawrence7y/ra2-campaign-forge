#!/usr/bin/env python3
"""R293X-A step 1: PE-raw-authoritative + TSV-boundary evidence collector."""
import hashlib, json, struct, os
import pefile
BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(BASE, 'ra2bench/gamemd.exe')
TSV = os.path.join(BASE, '_r281_lead/insn.tsv')
OUT = os.path.dirname(os.path.abspath(__file__))

data = open(EXE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE)
sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
text_base = pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress
raw_ptr = sec.PointerToRawData

def rawhex(va, n):
    off = raw_ptr + (va - text_base)
    return data[off:off+n].hex()

def raw1(va):
    return rawhex(va, 1)

rows = []
with open(TSV) as f:
    for line in f:
        va, hx, mn, op = line.rstrip('\n').split('\t')
        rows.append((int(va, 16), hx, mn, op))
idx = {r[0]: i for i, r in enumerate(rows)}

def rec(va):
    i = idx[va]
    r = rows[i]
    return {'va': va, 'tsv_bytes': r[1], 'pe_bytes': rawhex(va, len(r[1]) // 2),
            'mn': r[2], 'op': r[3], 'idx': i}

# all direct E8 calls to 0x58bdc0
calls = []
for i, (va, hx, mn, op) in enumerate(rows):
    if mn == 'call' and len(hx) == 10 and hx[:2] == 'e8':
        target = va + 5 + struct.unpack('<i', bytes.fromhex(hx[2:]))[0]
        if target == 0x58bdc0:
            pre = [rec(r[0]) for r in rows[max(0, i-45):i]]
            post = [rec(r[0]) for r in rows[i+1:i+51]]
            calls.append({'call_site': rec(va), 'target': target,
                          'before30': pre, 'after30': post})

# initializer body: from 0x58bdc0 up to and including first ret
i0 = idx[0x58bdc0]
j = i0
while rows[j][2] != 'ret':
    j += 1
init = [rec(rows[k][0]) for k in range(i0, j+1)]

# caller function of 0x585d4e: back to previous ret, forward to next ret
ci = idx[0x585d4e]
a = ci - 1
while a >= 0 and rows[a][2] != 'ret':
    a -= 1
b = ci
while b < len(rows) and rows[b][2] != 'ret':
    b += 1
func585d = [rec(rows[k][0]) for k in range(a+1, b+1)]

# alternate pointer-helper 0x58c2c0
k = idx[0x58c2c0]
while rows[k][2] != 'ret':
    k += 1
alt = [rec(rows[t][0]) for t in range(idx[0x58c2c0], k+1)]

# allocator 0x7c8e17 first 12 instructions
alloc = [rec(rows[t][0]) for t in range(idx[0x7c8e17], idx[0x7c8e17]+12)]
neg = rec(0x5f1966)

ev = {
    'exe_sha256': sha, 'text_base': text_base, 'text_raw_ptr': raw_ptr,
    'text_virtual_size': sec.Misc_VirtualSize, 'insn_total': len(rows),
    'init': init, 'calls': calls,
    'func585d': {'entry': func585d[0]['va'], 'ret': func585d[-1]['va'],
                 'count': len(func585d), 'instrs': func585d},
    'alt_ctor': alt, 'alloc': alloc, 'negative_control': neg,
}
json.dump(ev, open(os.path.join(OUT, 'evidence.json'), 'w'), indent=1)
print('evidence.py OK sha=%s insns=%d callers=%d init=%d func585d=%d alt=%d' %
      (sha, len(rows), len(calls), len(init), len(func585d), len(alt)))
