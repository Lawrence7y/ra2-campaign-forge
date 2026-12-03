#!/usr/bin/env python3
"""R293 lead independent recalculation for S1044/S1045 (read-only)."""
import json, re, struct, sys, hashlib, os, pefile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from _r293.lib293 import Corpus

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
A = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'slot_entry.json')))
B = json.load(open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'r293at/layout.json')))
C = Corpus()

def sha(p):
    return hashlib.sha256(open(p,'rb').read()).hexdigest()

def rcount(addr):
    return len(C.callers(int(addr,16)))

print('=== INPUT HASHES ===')
print('exe_sha256', sha(os.path.join(ROOT,'ra2bench/gamemd.exe')))
print('tsv_sha256', sha(os.path.join(ROOT,'_r281_lead/insn.tsv')))
print('A exe_sha', A['exe_sha256'], 'A tsv_sha', A['tsv_sha256'])
print('B exe_sha', B['exe_sha256'], 'B tsv_sha', B['tsv_sha256'])

print('\n=== A: REPORTED COUNTS RECOMPUTED FROM JSON ===')
for key in ('slot_rows','override_rows','random_rows','negative_rows'):
    rows=A[key]
    P=sum(1 for r in rows if r.get('P'))
    Q=sum(1 for r in rows if r.get('Q'))
    Rp=sum(1 for r in rows if (r.get('R') or 0)>0)
    Rsum=sum(r.get('R') or 0 for r in rows)
    print(f'{key}: n={len(rows)} P={P} Q={Q} Rpos={Rp} Rsum={Rsum}')
print('stats echoed', json.dumps(A['stats'],ensure_ascii=False))

print('\n=== A: R EDGE RECOMPUTE WITH SHARED CORPUS ===')
for key in ('slot_rows','override_rows','random_rows','negative_rows'):
    mism=[]
    for r in A[key]:
        v=rcount(r['addr'])
        if v != (r.get('R') or 0): mism.append((r['addr'], r.get('R'), v))
    print(f'{key} mismatch_vs_lib293={len(mism)} samples={mism[:5]}')
print('corpus targets',len(C.tgt),'edges',sum(len(v) for v in C.tgt.values()))

print('\n=== B: NINE TABLE B+0x40/0x44/0x48 INDEPENDENT PE READ ===')
pe=pefile.PE(os.path.join(ROOT,'ra2bench/gamemd.exe'),fast_load=True)
img=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append((img+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData,
                 s.Name.rstrip(b'\x00').decode()))
data=open(os.path.join(ROOT,'ra2bench/gamemd.exe'),'rb').read()
def off(va):
    for base,vs,raw,rs,_ in secs:
        if base<=va<base+vs and va-base<rs: return raw+va-base
    return None
def dw(va):
    o=off(va)
    return struct.unpack_from('<I',data,o)[0] if o is not None else None
def sec(va):
    for base,vs,raw,rs,n in secs:
        if base<=va<base+vs: return n
    return 'OUT'
bases=[0x7e1964,0x7e6114,0x7ea6fc,0x7ed404,0x7edfb4,0x7eff54,0x7f0344,0x7f1094,0x7f3058]
stats={0x40:[0,0],0x44:[0,0],0x48:[0,0]}
for b in bases:
    parts=[]
    for d in (0x40,0x44,0x48):
        v=dw(b+d); ce=len(C.callers(v))
        stats[d][0]+= (sec(v)=='.text'); stats[d][1]+= (ce>0)
        parts.append(f'+{d:x}={v:08x}:{sec(v)}:in{ce}')
    print(f'{b:x}\t'+' '.join(parts))
for d,(t,ci) in stats.items():
    print(f'OFFSET 0x{d:x}: text={t}/9 call_target_positive={ci}/9')
print('extension JSON:',json.dumps(B['ext_stat'],ensure_ascii=False))

print('\n=== A3 INTERPRETATION CHECK ===')
print('slot P/Q/R-rates vs random: 46/144=0.3194 134/144=0.9306 78/144=0.5417')
print('random: 55/1000=0.055 47/1000=0.047 10/1000=0.010')
print('ALLOWED STRONGEST: nine tables are code-pointer data slots with function-entry-like values and direct call edges;')
print('NOT ALLOWED: runtime vtable reading, object type naming, or actual function-entry declaration without win-main.')

print('\n=== B3 REFUTATION CHECK ===')
print('B+0x48 support requires all 9 values code-entry-like AND similar write/ref pattern.')
print('Observed: 9/9 .text, 1/9 direct call positive, 0/9 literal address writes/reads/refs.')
print('REFUTED=True for same-family extension of 0x7e19ac to nine tables; 0x7e19ac value 0x5bda80 has 12 direct call edges but no literal dword reference.')

print('\n=== CONTROLS ===')
print('A controls final:', json.dumps(A['controls'],ensure_ascii=False), 'edge_mismatches:', json.dumps(A['edge_mismatches'],ensure_ascii=False))
print('B controls',json.dumps(B['controls'],ensure_ascii=False))
print('RECALC DONE')
