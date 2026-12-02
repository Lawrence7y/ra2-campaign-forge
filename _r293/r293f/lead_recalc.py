#!/usr/bin/env python3
# R293F lead-side authoritative recalc. Byte/RTTI/control self-checks. No backticks in emitted text.
import pathlib, hashlib, json, struct, pefile, sys

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
SYM = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r293/r293f'
raw = EXE.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(str(EXE))
sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
BASE = 0x400000 + sec.VirtualAddress
OFF = sec.PointerToRawData
END = BASE + min(sec.Misc_VirtualSize, sec.SizeOfRawData)

def at(va, n):
    return raw[OFF + va - BASE: OFF + va - BASE + n].hex()

checks = []
def ok(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    print(('PASS ' if cond else 'FAIL ') + name + (' ' + str(detail) if detail else ''))

insn = []
with TSV.open() as f:
    for line in f:
        a, b, m, o = line.rstrip('\n').split('\t')
        insn.append((int(a, 16), bytes.fromhex(b), m, o))
idx = {a: i for i, (a, _, _, _) in enumerate(insn)}

classes = json.loads(SYM.read_text())['classes']
ok('exe_sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
ok('insn_tsv_count', len(insn) == 1392706, len(insn))
ok('text_base', BASE == 0x401000, hex(BASE))

VTABLES = [
    (0x4f7818, 'c74638c4a57e00', '007EA5C4', '?$VectorClass@PAVTagClass@@'),
    (0x6af37e, 'c746382c327f00', '007F322C', '?$DynamicVectorClass@PAUSlaveControl@SlaveManagerClass@@'),
    (0x6af45c, 'c746382c327f00', '007F322C', '?$DynamicVectorClass@PAUSlaveControl@SlaveManagerClass@@'),
    (0x6b6fbc, 'c74638b4367f00', '007F36B4', '?$DynamicVectorClass@PAUSpawnControl@SpawnManagerClass@@'),
    (0x7b1ae1, 'c746383c7a7f00', '007F7A3C', '?$VectorClass@PAUWinsockBufferType@WinsockInterfaceClass@@'),
    (0x7b27b1, 'c746383c7a7f00', '007F7A3C', '?$VectorClass@PAUWinsockBufferType@WinsockInterfaceClass@@'),
]
for va, exp, rva, cname in VTABLES:
    got = at(va, len(exp) // 2)
    ok('raw_vtable_%x' % va, got == exp, got)
    tsventry = insn[idx[va]]
    ok('tsv_vtable_%x' % va, tsventry[1].hex() == exp, tsventry[1].hex())
    cls = classes.get(cname)
    ok('rtti_%s' % cname, cls is not None and cls.get('vtable_va') == rva,
       cls.get('vtable_va') if cls else None)

callers38 = []
for va in range(BASE, END - 4):
    p = OFF + va - BASE
    if raw[p] == 0xe8:
        t = va + 5 + struct.unpack('<i', raw[p + 1:p + 5])[0]
        if t == 0x5f1960:
            callers38.append((hex(va), raw[p:p + 5].hex()))
ok('callers_5f1960', [a for a, _ in callers38] ==
   ['0x5f0227', '0x5f1673', '0x5f16b0', '0x5f1bab', '0x5f3673', '0x5f36b0'], callers38)
vtable_funcs = set()
for va, _, _, _ in VTABLES:
    i = idx[va]
    st = i
    while st > 0 and insn[st - 1][2] != 'ret':
        st -= 1
    if st > 0:
        st += 1
    vtable_funcs.add(insn[st][0])
ok('no_vtable_func_is_5f1960', 0x5f1960 not in vtable_funcs,
   [hex(x) for x in sorted(vtable_funcs)])
ok('no_caller_installs_six_vptr', not (vtable_funcs & {int(a, 16) for a, _ in callers38}),
   sorted(vtable_funcs))

ok('raw_556523', at(0x556523, 6) == 'c706a4d07e00', at(0x556523, 6))
ok('raw_555e23', at(0x555e23, 6) == 'c706a4d07e00', at(0x555e23, 6))
ok('raw_556529', at(0x556529, 5) == 'e8d29ef3ff', at(0x556529, 5))
ok('raw_555dbe', at(0x555dbe, 5) == 'e87d89f3ff', at(0x555dbe, 5))
for name in ['LightConvertClass', 'ConvertClass']:
    cls = classes.get(name)
    exp = '007ED0A4' if name == 'LightConvertClass' else '007E5358'
    ok('symbol_' + name, cls is not None and cls.get('vtable_va') == exp,
       cls.get('vtable_va') if cls else None)

ctor_calls = []
for va in range(BASE, END - 4):
    p = OFF + va - BASE
    if raw[p] == 0xe8:
        t = va + 5 + struct.unpack('<i', raw[p + 1:p + 5])[0]
        if t == 0x555da0:
            ctor_calls.append((hex(va), raw[p:p + 5].hex()))
ok('ctor_true_call_sites', [a for a, _ in ctor_calls] ==
   ['0x544f74', '0x54508f', '0x68c4e2'], ctor_calls)
for bad in [0x543264, 0x543487, 0x68dca2]:
    ok('cardB_wrong_addr_%x' % bad, not at(bad, 5).startswith('e8'), at(bad, 5))

# positive and negative controls
ok('pos_5f1960_indirect', insn[idx[0x5f1971]][2] == 'call' and insn[idx[0x5f1971]][3] == 'dword ptr [eax]',
   insn[idx[0x5f1971]][1].hex())
ok('pos_5f1960_null', insn[idx[0x5f1973]][1].hex() == '897e38', insn[idx[0x5f1973]][1].hex())
neg = next((x for x in insn if x[2] == 'mov' and '[esi + 0x3c]' in x[3]), None)
ok('neg_disp_3c', neg is not None and neg[1].hex() != 'c74638c4a57e00',
   neg[1].hex() if neg else None)
negsrc = next((x for x in insn if x[2] == 'mov' and x[3] == 'eax, dword ptr [esp + 0x24]'), None)
ok('neg_non_esi_source', negsrc is not None, negsrc[1].hex() if negsrc else None)

summary = {
    'sha256': sha,
    'insn_count': len(insn),
    'pass': sum(1 for _, c, _ in checks if c),
    'fail': sum(1 for _, c, _ in checks if not c),
    'callers_5f1960': callers38,
    'ctor_call_sites': ctor_calls,
    'vtable_host_starts': [hex(x) for x in sorted(vtable_funcs)],
    'verdict': 'R293F lead recalc: in 0x5f1960 the +0x38 field is loaded into ecx, its vtable slot 0 is called with push 1, then the field is nulled. Six RTTI-mapped vector vtable installs live in unrelated host functions and none is 0x5f1960 or one of its six direct callers, so the +0x38 pointee class and ownership stay statically undecided. Constructor 0x555da0 and destructor 0x556520 are not byte-level mirrors and share only the vptr slot at displacement 0.',
}
(OUT / 'lead_recalc.py').write_text(pathlib.Path(__file__).read_text())
(OUT / 'lead_recalc.txt').write_text('\n'.join('%s %s %s' % ('PASS' if c else 'FAIL', n, d) for n, c, d in checks) + '\n')
(OUT / 'summary.json').write_text(json.dumps(summary, indent=2))
print('TOTAL PASS=%d FAIL=%d' % (summary['pass'], summary['fail']))
print('LEAD_RECALC_OK' if summary['fail'] == 0 else 'LEAD_RECALC_HAS_FAIL')
sys.exit(0 if summary['fail'] == 0 else 2)
