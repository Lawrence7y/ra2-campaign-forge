#!/usr/bin/env python3
# R293Y card B -- byte-level positive/negative controls, PE raw authority.
import hashlib, pefile, os, json, bisect

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
exe_sha = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
pe = pefile.PE(EXE)
sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
BASE = pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress
RAW = sec.PointerToRawData
blob = open(EXE, 'rb').read()

def rawbytes(va, n):
    off = RAW + (va - BASE)
    return blob[off:off+n].hex()

rows = []
with open(TSV) as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1].lower(), p[2].lower(), p[3]))
vas = [r[0] for r in rows]
def at(va):
    i = bisect.bisect_left(vas, va)
    return rows[i] if i < len(rows) and rows[i][0] == va else None

CHECKS = [
    (0x59e2ea, '8b4c1138', 'POS', 'grid slot read [ecx+edx+0x38]'),
    (0x58bdef, '894838',   'POS', 'init write [eax+0x38]'),
    (0x58be0e, 'c6404a01', 'POS', 'init write byte [eax+0x4a]=1'),
    (0x5f1966, '8b4e38',   'NEG', 'ESI-based read, must be excluded from grid stats'),
]
results = []
for va, expect, kind, note in CHECKS:
    rb = rawbytes(va, len(expect)//2)
    row = at(va)
    tsvb = row[1] if row else 'N/A'
    dis = f'{row[2]} {row[3]}' if row else 'N/A'
    ok = rb == expect and tsvb == expect
    results.append({'va': f'{va:08x}', 'expected': expect, 'kind': kind,
                    'pe_raw': rb, 'tsv_bytes': tsvb, 'disasm': dis,
                    'pass': ok, 'note': note})
    print(f"{kind} {va:08x} expect={expect} pe_raw={rb} tsv={tsvb} "
          f"disasm={dis} {'PASS' if ok else 'FAIL'} -- {note}")

# explicit: 0x5f1966 uses ESI base, not the [0xabed10] grid base; confirm no abed10 in 20 prior insns
i = bisect.bisect_left(vas, 0x5f1966)
prior = rows[max(0, i-20):i]
has_ref = any('abed10' in r[3].lower() for r in prior)
print(f"NEG 0x5f1966 upstream20 abed10_ref={has_ref} (expected False)")
results.append({'va': '005f1966', 'check': 'upstream20_no_abed10',
                'pass': (not has_ref), 'abed10_ref': has_ref})

npass = sum(1 for r in results if r['pass'])
nfail = len(results) - npass
print(f'CONTROL_PASS={npass} CONTROL_FAIL={nfail}')
json.dump({'exe_sha256': exe_sha, 'checks': results,
           'pass': npass, 'fail': nfail},
          open(os.path.join(os.path.dirname(__file__), 'verify_result.json'), 'w'), indent=1)
