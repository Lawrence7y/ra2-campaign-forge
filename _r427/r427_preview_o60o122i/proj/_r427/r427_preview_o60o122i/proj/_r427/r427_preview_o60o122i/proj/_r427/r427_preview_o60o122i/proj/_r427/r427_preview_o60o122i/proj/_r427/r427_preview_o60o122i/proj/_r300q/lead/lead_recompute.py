#!/usr/bin/env python3
# Lead independent recomputation for R300Q. Positive and negative controls are embedded.
# Never launches gamemd.exe; no Capstone detail on whole .text.
from pathlib import Path
import hashlib, re, struct, sys

BASE = Path('/home/t628/projects/ra2-campaign-forge')
PEP = BASE / 'ra2bench/gamemd.exe'
TSVP = BASE / '_r281_lead/insn.tsv'
PE = PEP.read_bytes()
TSV_SHA = hashlib.sha256(TSVP.read_bytes()).hexdigest()
PE_SHA = hashlib.sha256(PE).hexdigest()
IB = 0x400000
SECS = [
    ('.text',  0x1000,   0x3df38d, 0x1000,   0x3e0000),
    ('.rdata', 0x3e1000, 0x30074,  0x3e1000, 0x31000),
    ('.data',  0x412000, 0x367be4, 0x412000, 0x6c000),
    ('.rsrc',  0x77a000, 0x18128,  0x47e000, 0x19000),
    ('.detour',0x793000, 0x2718,   0x497000, 0x3000),
]
PASS = 0
FAIL = 0

def chk(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f'PASS {name} {detail}')
    else:
        FAIL += 1
        print(f'FAIL {name} {detail}')

def sec_of(va):
    r = va - IB
    for n, rv, vs, ro, rs in SECS:
        if rv <= r < rv + vs:
            o = ro + (r - rv)
            return n, r, o, (ro <= o < ro + rs and o + 32 <= len(PE))
    return None

ROWS = []
with TSVP.open() as f:
    for ln in f:
        a = ln.rstrip('\n').split('\t')
        if len(a) >= 4:
            ROWS.append(a)

def refs(tok):
    pat = re.compile(r'(?<![0-9a-f])' + re.escape(tok) + r'(?![0-9a-f])')
    return [r for r in ROWS if pat.search(r[3])]

def main():
    print('TSV_SHA', TSV_SHA)
    print('PE_SHA', PE_SHA)
    chk('tsv_sha', TSV_SHA == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
    chk('pe_sha', PE_SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
    chk('tsv_lines', len(ROWS) == 1392706, str(len(ROWS)))

    # Section mapping: BSS globals have no file bytes; 0x87c2a8 does.
    for va in (0xb78bc4, 0xb78a80, 0xb78bc0):
        s = sec_of(va)
        chk(f'bss_no_raw_{va:x}', s is not None and not s[3], str(s))
    s = sec_of(0x87c2a8)
    chk('c2a8_has_raw', s is not None and s[3], str(s))
    if s and s[3]:
        print('C2A8_BYTES', PE[s[2]:s[2]+32].hex())

    # Reference counts.
    for tok, exp in [('0xb78bc4', 19), ('0xb78a80', None), ('0x87c2a8', 4), ('0x87c2a9', 0)]:
        rr = refs(tok)
        print(f'REF {tok} {len(rr)}')
        if exp is not None:
            chk(f'ref_count_{tok}', len(rr) == exp, f'expected {exp} got {len(rr)}')

    # C7 writers with immediate in 0x800000..0x8fffff.
    writers = []
    for r in ROWS:
        if r[2].lower() == 'mov' and r[1].lower().startswith('c7') and 'dword ptr' in r[3].lower():
            m = re.search(r',\s*(0x[0-9a-f]+)', r[3])
            if m and 0x800000 <= int(m.group(1), 16) <= 0x8fffff:
                writers.append(r)
    print('C7_WRITERS', len(writers))
    sub = []
    for r in writers:
        m = re.search(r',\s*(0x[0-9a-f]+)', r[3])
        if 0x87bf50 <= int(m.group(1), 16) <= 0x87c1d0:
            sub.append(r)
    print('SUBSET_IMM_IN_ARRAY', len(sub))
    for r in sub[:20]:
        print('SUB\t' + '\t'.join(r))

    # Positive-control byte anchors.
    for va, expect in [
        (0x87bf50, 'e08bb70000000000e08bb70001010000'),
        (0x87c1d0, '20059319'),
    ]:
        s = sec_of(va)
        if s and s[3]:
            got = PE[s[2]:s[2]+len(expect)//2].hex()
            chk(f'bytes_{va:x}', got == expect, f'{got}')
        else:
            chk(f'bytes_{va:x}', False, 'no raw')

    print(f'LEAD_RECOMPUTE_SUMMARY PASS={PASS} FAIL={FAIL}')
    return 0 if FAIL == 0 else 1

if __name__ == '__main__':
    sys.exit(main())
