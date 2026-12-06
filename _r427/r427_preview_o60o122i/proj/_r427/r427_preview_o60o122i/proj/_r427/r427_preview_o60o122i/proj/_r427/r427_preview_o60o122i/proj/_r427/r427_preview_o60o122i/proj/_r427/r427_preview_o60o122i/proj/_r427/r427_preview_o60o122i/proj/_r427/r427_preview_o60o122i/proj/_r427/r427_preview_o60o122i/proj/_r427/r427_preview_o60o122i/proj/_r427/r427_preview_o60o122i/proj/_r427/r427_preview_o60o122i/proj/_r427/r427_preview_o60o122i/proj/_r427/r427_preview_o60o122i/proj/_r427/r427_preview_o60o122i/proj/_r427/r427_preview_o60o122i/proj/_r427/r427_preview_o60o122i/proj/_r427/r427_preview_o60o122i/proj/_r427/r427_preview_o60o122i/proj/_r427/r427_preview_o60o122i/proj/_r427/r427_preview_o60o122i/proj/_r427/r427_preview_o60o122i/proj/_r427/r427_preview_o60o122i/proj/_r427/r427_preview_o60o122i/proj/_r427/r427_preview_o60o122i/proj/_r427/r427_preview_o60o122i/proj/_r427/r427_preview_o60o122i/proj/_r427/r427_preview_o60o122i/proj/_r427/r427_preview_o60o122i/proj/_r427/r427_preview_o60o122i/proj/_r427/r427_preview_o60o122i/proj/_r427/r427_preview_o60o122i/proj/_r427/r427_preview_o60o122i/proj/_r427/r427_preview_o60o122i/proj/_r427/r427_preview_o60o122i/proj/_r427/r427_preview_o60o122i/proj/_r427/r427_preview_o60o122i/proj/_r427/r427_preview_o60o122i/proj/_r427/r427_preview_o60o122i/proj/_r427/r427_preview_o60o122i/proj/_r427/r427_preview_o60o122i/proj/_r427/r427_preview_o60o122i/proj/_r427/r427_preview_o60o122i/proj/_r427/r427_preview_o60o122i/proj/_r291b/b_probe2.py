#!/usr/bin/env python3
# Focused second-pass classifier: global write sites and semantics.
import re
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
GLOBALS=[0xa8da78,0xa8da84,0xa8b274,0xa8b29c,0xa8b25c,0xa8b27c,0xa8b2bc]
# target global names as they appear in operands (lowercase)
TARGET={g:('0x%x'%g).lower() for g in GLOBALS}
# operand forms: [0xa8da78], [0xa8da78 + ...], [ebx + 0x...] etc.
# collect candidate refs by exact hex-token occurrence in operand string
rows=[]
with open(TSV,errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        op=p[3]
        low=op.lower()
        for g,name in TARGET.items():
            # word-boundary-ish: hex token must be followed by non-hex-digit
            if re.search(re.escape(name)+r'(?![0-9a-f])',low):
                rows.append((int(p[0],16),p[1],p[2],op,g))

def classify(mn,op,g):
    """Return 'W' if instruction writes global memory at g, 'R' if reads, 'A' if address-taken."""
    low=op.lower(); name=TARGET[g]
    m=mn.lower()
    parts=[x.strip() for x in low.split(',')]
    # find which operand contains the global token
    idx=[i for i,x in enumerate(parts) if re.search(re.escape(name)+r'(?![0-9a-f])',x)]
    if not idx: return '?'
    i=idx[0]
    opnd=parts[i]
    # [0xa8da78] or [0xa8da78 + idx*4] in bracket -> memory operand
    mem='[' in opnd
    # LEA with bracket => address taken (used as pointer) not a data write
    if m.startswith('lea'): return 'A'
    # destination is operand 0 for Intel syntax
    if i!=0: return 'R'
    # operand 0 is memory containing global
    if m.startswith('mov') or m.startswith('add') or m.startswith('sub') or m.startswith('inc') or m.startswith('dec') or m.startswith('and') or m.startswith('or') or m.startswith('xor') or m.startswith('cmp') or m.startswith('test') or m.startswith('neg') or m.startswith('not') or m.startswith('shl') or m.startswith('shr') or m.startswith('imul') or m.startswith('xchg'):
        if m.startswith(('cmp','test')): return 'R'
        if m.startswith('xchg'): return 'W'
        return 'W'
    if m.startswith('push'): return 'R'
    if m.startswith('pop'): return 'W'
    return '?'

from collections import defaultdict
cnt=defaultdict(lambda:defaultdict(int))
samples=defaultdict(lambda:defaultdict(list))
for a,b,m,o,g in rows:
    c=classify(m,o,g)
    cnt[g][c]+=1
    if len(samples[g][c])<12: samples[g][c].append((a,b,m,o))

print('=== GLOBAL CLASSIFICATION (strict operand-token match) ===')
for g in GLOBALS:
    print('\n-- %08x total_refs=%d W=%d R=%d A=%d ?=%d --'%(
        g,len([r for r in rows if r[4]==g]),cnt[g]['W'],cnt[g]['R'],cnt[g]['A'],cnt[g]['?']))
    for c in ('W','A','?'):
        for a,b,m,o in samples[g][c]:
            print('  %s %08x %-14s %-8s %s'%(c,a,b,m,o))

# targeted: 0xa8b29c exact direct writes (mov [0xa8b29c], reg/imm)
print('\n=== 0xa8b29c ALL REFS (full) ===')
for a,b,m,o,g in rows:
    if g==0xa8b29c:
        print('%08x %-14s %-8s %s'%(a,b,m,o))

# a8b274 / a8da84 write sites full
for g in (0xa8da84,0xa8b274,0xa8da78,0xa8b25c,0xa8b27c,0xa8b2bc):
    print('\n=== %08x WRITE SITES FULL ==='%g)
    for a,b,m,o,gg in rows:
        if gg==g and classify(m,o,g)=='W':
            print('%08x %-14s %-8s %s'%(a,b,m,o))
