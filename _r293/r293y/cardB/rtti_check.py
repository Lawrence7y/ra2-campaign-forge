#!/usr/bin/env python3
# R293Y card B -- RTTI check for vptr-write evidence at 0x7c8e17 allocation and 0x58bdc0.
import json, os, bisect, re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')

rows = []
with open(TSV) as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) >= 4:
            rows.append((int(p[0], 16), p[1].lower(), p[2].lower(), p[3]))
vas = [r[0] for r in rows]
def fetch(lo, hi):
    i = bisect.bisect_left(vas, lo); o = []
    while i < len(rows) and rows[i][0] <= hi:
        o.append(rows[i]); i += 1
    return o

syms = json.load(open(SYM))
s = json.dumps(syms).lower()
# direct textual presence of key addresses
presence = {k: k in s for k in ['7c8e17', '58bdc0', 'abed10']}
# classes that mention any vtable near the alloc routine's code region is not meaningful:
# RTTI stores vtable VAs (.rdata), not code VAs. Report structural facts only.
diag = syms.get('diagnostics', {})
classes = syms.get('classes', {})

# A real vptr write must store a known RTTI vtable VA into offset 0 of the object.
# [eax+0x40]=0xffffffff at 0x58bdf5 is a sentinel field initialization, not a vptr.
vtable_vas = {c.get('vtable_va', '').lower() for c in classes.values()
              if isinstance(c, dict) and c.get('vtable_va')}
init = fetch(0x58bdc0, 0x58be15)
imm_writes = [(f'{v:08x}', h, m, o) for v, h, m, o in init if h.startswith('c7')]
vptr_writes = [w for w in imm_writes
               if (re.search(r'\[eax\s*(?:\+\s*0)?\s*\]', w[3])
                   and any(vt in w[3].lower() for vt in vtable_vas))]

# 0x7c8e17 is a tiny thunk: push 1; push [esp+8]; call 0x7c9442; pop; pop; ret
# 0x7c9442 is the actual allocator (CRT malloc/new). RTTI cannot prove a vptr store
# at the allocation site; vptr stores would be code writes of a vtable VA into [obj].
thunk = fetch(0x7c8e17, 0x7c8e24)
call_targets = [o for v, h, m, o in thunk if m == 'call']

print('SYMBOLS_PRESENCE', presence)
print('classes_total', len(classes))
print('classes_with_vtable', diag.get('with_vtable'))
print('type_info_vftable_va', diag.get('type_info_vftable_va'))
print('0x58bdc0 immediate writes to [obj]:')
for w in imm_writes:
    print('  ', *w)
print('0x58bdc0 vptr writes (vtable VA to [obj+0]):', len(vptr_writes))
print('NOTE: 0x58bdf5 c74040ffffffff writes [eax+0x40]=-1 sentinel, NOT a vptr.')
print('0x7c8e17 thunk disasm:')
for v, h, m, o in thunk:
    print(f'  {v:08x} {h} {m} {o}')
print('call targets:', call_targets)
print('VPTR_WRITE_COUNT', len(vptr_writes))

json.dump({'symbols_presence': presence,
           'classes_total': len(classes),
           'classes_with_vtable': diag.get('with_vtable'),
           'type_info_vftable_va': diag.get('type_info_vftable_va'),
           'init_immediate_writes': imm_writes,
           'vptr_write_count': len(vptr_writes),
           'thunk': [f'{v:08x} {h} {m} {o}' for v, h, m, o in thunk],
           'thunk_call_targets': call_targets},
          open(os.path.join(os.path.dirname(__file__), 'rtti_result.json'), 'w'), indent=1)
