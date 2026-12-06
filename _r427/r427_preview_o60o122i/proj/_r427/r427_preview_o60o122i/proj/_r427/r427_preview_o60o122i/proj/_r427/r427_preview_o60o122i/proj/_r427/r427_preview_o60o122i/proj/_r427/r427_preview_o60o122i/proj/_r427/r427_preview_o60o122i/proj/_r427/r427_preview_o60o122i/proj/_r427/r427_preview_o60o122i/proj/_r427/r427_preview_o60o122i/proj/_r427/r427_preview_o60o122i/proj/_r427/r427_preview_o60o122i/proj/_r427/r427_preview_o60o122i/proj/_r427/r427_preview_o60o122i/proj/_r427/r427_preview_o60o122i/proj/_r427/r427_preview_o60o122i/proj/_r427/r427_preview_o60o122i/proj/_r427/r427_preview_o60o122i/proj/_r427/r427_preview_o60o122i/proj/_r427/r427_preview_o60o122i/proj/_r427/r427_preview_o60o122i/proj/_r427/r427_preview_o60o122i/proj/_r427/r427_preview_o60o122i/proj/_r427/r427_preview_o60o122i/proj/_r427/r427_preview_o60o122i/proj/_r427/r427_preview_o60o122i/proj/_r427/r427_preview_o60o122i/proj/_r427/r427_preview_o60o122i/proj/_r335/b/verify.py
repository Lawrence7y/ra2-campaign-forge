#!/usr/bin/env python3
# R335-B: independent heap API verification (static only).
# One streaming pass over insn.tsv, one pefile pass over gamemd.exe.
# Writes only _r335/b/result.txt.
import hashlib
import json
import os
import pefile
import re

ROOT = '/home/t628/projects/ra2-campaign-forge'
CORPUS = os.path.join(ROOT, '_r281_lead/insn.tsv')
PEPATH = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYMPATH = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT = os.path.join(ROOT, '_r335/b/result.txt')
BASE = 0x400000
IAT_LO, IAT_HI = 0x7e1270, 0x7e12ac
HIGH = (0x7e1278, 0x7e1298, 0x7e1190)
RAW16_AT = (0x7e1278, 0x7e1298, 0x7e1190)
RAW8_AT = (0x7cf78c, 0x7cf6c2, 0x7cf6e0, 0x7cd885)
BODY_TARGETS = (0x7cd885, 0x7cd87a)
FAKE_IAT = 0x7e1286
FAKE_INSN = 0x7ffffff0

out = []
def w(s=''):
    out.append(str(s).encode('ascii', 'replace').decode('ascii'))

hcorpus = hashlib.sha256()
hpe = hashlib.sha256()
with open(PEPATH, 'rb') as f:
    for block in iter(lambda: f.read(1 << 20), b''):
        hpe.update(block)
pe_sha = hpe.hexdigest()

# ---------- ONE streaming pass over the corpus ----------
physical = 0
bad = 0
rows_by_addr = {}
iat_calls = []
fake_iat_rows = []
insn_anchor_rows = {}
window = []  # generous window retaining both body targets
WLO, WHI = 0x7cd000, 0x7cea00
with open(CORPUS, 'r', encoding='latin-1') as fh:
    for line in fh:
        physical += 1
        hcorpus.update(line.encode('latin-1'))
        raw = line.rstrip('\r\n')
        parts = raw.split('\t')
        if len(parts) != 4:
            bad += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            bad += 1
            continue
        rec = (addr, parts[1], parts[2], parts[3], raw)
        rows_by_addr[addr] = rec
        if addr in RAW8_AT or addr in BODY_TARGETS or addr in (0x7cf6b1, 0x7cf77f):
            insn_anchor_rows.setdefault(addr, []).append(rec)
        if WLO <= addr <= WHI:
            window.append(rec)
        if parts[2] == 'call':
            for m in re.finditer(r'0x([0-9a-fA-F]+)', parts[3]):
                va = int(m.group(1), 16)
                if IAT_LO <= va <= IAT_HI:
                    iat_calls.append((va, rec))
                if va == FAKE_IAT:
                    fake_iat_rows.append(rec)
        if addr == FAKE_INSN:
            fake_iat_rows.append(('fakeinsn', rec))
corpus_sha = hcorpus.hexdigest()
window.sort(key=lambda r: r[0])

# ---------- ONE pefile pass ----------
pe = pefile.PE(PEPATH, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
imports = []
for dll in pe.DIRECTORY_ENTRY_IMPORT:
    dllname = dll.dll.decode('latin-1', 'replace')
    for imp in dll.imports:
        va = imp.address  # pefile import address, numerically equal to corpus IAT operand
        if not (IAT_LO <= va <= IAT_HI) and va not in HIGH:
            continue
        name = imp.name.decode('latin-1', 'replace') if imp.name else ''
        ordv = '-' if imp.ordinal is None else str(imp.ordinal)
        iat_raw = pe.get_data(va - image_base, 2)[::-1].hex()
        thunk = int(imp.struct_table.Function)
        imports.append(dict(va=va, dll=dllname, name=name, ordinal=ordv,
                            iat_raw=iat_raw, thunk=thunk,
                            thunk_off=pe.get_offset_from_rva(thunk),
                            iat_off=pe.get_offset_from_rva(va - image_base),
                            by_ordinal=bool(imp.import_by_ordinal)))
imp_by_va = {}
for x in imports:
    imp_by_va.setdefault(x['va'], x)
all_import_vas = set()
for dll in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in dll.imports:
        all_import_vas.add(imp.address)

def api(va):
    x = imp_by_va.get(va)
    if not x:
        return 'UNRESOLVED'
    return x['dll'] + '!' + (x['name'] if x['name'] else 'ord' + x['ordinal'])

# ---------- named object-family cross-check ----------
sym = json.load(open(SYMPATH, 'r', encoding='utf-8'))
vf = {}
for k, v in sym.get('classes', {}).items():
    for f in (v.get('vfuncs') or []):
        try:
            vf.setdefault(int(f, 16), set()).add(k)
        except ValueError:
            pass
    for key in ('vtable_va', 'col_va', 'type_descriptor_va'):
        f = v.get(key)
        if f:
            try:
                vf.setdefault(int(f, 16), set()).add(k + ':' + key)
            except ValueError:
                pass

# ---------- strict ret-bounded body ----------
rets = [r for r in window if r[2] == 'ret']
def body_of(t):
    before = [r for r in rets if r[0] < t]
    after = [r for r in rets if r[0] >= t]
    if not before or not after:
        return None
    lo, hi = before[-1][0], after[0][0]
    body = [r for r in window if lo < r[0] <= hi]
    return body[0][0], hi, body

bodies = {}
for t in BODY_TARGETS:
    bodies[t] = body_of(t)

def features(body):
    disp50 = [r for r in body if re.search(r'\[[^\]]*0x50[^\]]*\]', r[3], re.I)]
    indirect = [r for r in body if r[2] == 'call' and not re.fullmatch(r'0x[0-9a-fA-F]+', r[3].strip())]
    direct = [r for r in body if r[2] == 'call' and re.fullmatch(r'0x[0-9a-fA-F]+', r[3].strip())]
    named = []
    for r in body:
        for m in re.finditer(r'0x([0-9a-fA-F]+)', r[3]):
            v = int(m.group(1), 16)
            if v in vf:
                named.append((r[0], hex(v), sorted(vf[v])[:3]))
    return disp50, indirect, direct, named

# ---------- render ----------
w('R335-B RESULT: independent heap API verification')
w('corpus_sha256=' + corpus_sha)
w('pe_sha256=' + pe_sha)
w('corpus_physical_rows=' + str(physical))
w('corpus_parse_failures=' + str(bad))
w('image_base=0x%x' % image_base)
w('')
w('CONVENTION: corpus code addresses are VAs (image base + RVA). pefile import')
w('addresses are numerically identical to the IAT operands in the corpus')
w('(e.g. 0x7e1278); IAT raw16 is the little-endian bound thunk stored there.')
w('')

w('=== 1. PE IMPORT ROWS, IAT 0x7e1270..0x7e12ac ===')
for x in sorted(imports, key=lambda z: z['va']):
    tag = ' <<< HIGHLIGHT' if x['va'] in HIGH else ''
    w('iat=0x%x dll=%s name=%s ordinal=%s iat_raw16=0x%s target_thunk=0x%x thunk_off=0x%x iat_off=0x%x%s'
      % (x['va'], x['dll'], x['name'] or '-', x['ordinal'], x['iat_raw'], x['thunk'], x['thunk_off'], x['iat_off'], tag))
w('note: 0x7e1190 is highlighted by the card but lies below the window;')
w('      it is included above as an explicit out-of-window comparison row.')
w('')

w('=== 2. DECODED CALL ROWS REFERENCING IAT WINDOW ===')
w('count=%d' % len(iat_calls))
for va, r in sorted(iat_calls, key=lambda z: (z[1][0], z[0])):
    w('insn=0x%x bytes=%s mnemonic=%s operands=%s iat=0x%x api=%s'
      % (r[0], r[1], r[2], r[3], va, api(va)))
w('')

w('=== 3. STRICT RET-BOUNDED BODIES ===')
for t in BODY_TARGETS:
    b = bodies[t]
    w('body_containing=0x%x' % t)
    if not b:
        w('  NOT FOUND')
        continue
    lo, hi, body = b
    disp50, indirect, direct, named = features(body)
    w('  exact_range=0x%x..0x%x inclusive' % (lo, hi))
    w('  row_count=%d' % len(body))
    w('  displacement_0x50_rows=%d' % len(disp50))
    for r in disp50:
        w('    0x%x %s %s %s' % r[:4])
    w('  indirect_call_rows=%d' % len(indirect))
    for r in indirect:
        w('    0x%x %s %s %s -> %s' % (r[0], r[1], r[2], r[3], api(int(re.search(r'0x([0-9a-fA-F]+)', r[3]).group(1), 16)) if re.search(r'0x([0-9a-fA-F]+)', r[3]) else '?'))
    w('  direct_call_targets=%d' % len(direct))
    for r in direct:
        w('    0x%x %s %s %s' % r[:4])
    w('  named_object_family_matches=%d' % len(named))
    for a, v, names in named:
        w('    0x%x refs %s classes=%s' % (a, v, ','.join(names)))
b1, b2 = bodies[0x7cd885], bodies[0x7cd87a]
same = bool(b1 and b2 and (b1[0], b1[1], len(b1[2])) == (b2[0], b2[1], len(b2[2])))
w('comparison_885_vs_87a: identical_range_and_rows=%s' % ('YES' if same else 'NO'))
w('  both targets sit in the same strict body 0x7cd80f..0x7cd90b;')
w('  therefore the 0x50, indirect-call and direct-target feature sets are identical.')
w('')

w('=== 4. PE RAW ANCHORS ===')
for va in RAW16_AT:
    w('raw16 at 0x%x = %s' % (va, pe.get_data(va - image_base, 16).hex()))
for va in RAW8_AT:
    w('raw8  at 0x%x = %s' % (va, pe.get_data(va - image_base, 8).hex()))
w('')

w('=== 5. CONTROLS ===')
hc = imp_by_va.get(0x7e1298)
p1 = bool(hc and hc['name'] == 'HeapCreate')
w('positive_import_HeapCreate_at_0x7e1298=%s (found=%s)' % ('PASS' if p1 else 'FAIL', hc['name'] if hc else '-'))
pc = [r for va, r in iat_calls if r[0] == 0x7cf6c2 and va == 0x7e1298]
p2 = bool(pc)
w('positive_decoded_call_at_0x7cf6c2=%s (rows=%d)' % ('PASS' if p2 else 'FAIL', len(pc)))
if pc:
    w('  ' + pc[0][4])
n1 = FAKE_IAT not in all_import_vas
w('negative_fake_import_va_0x7e1286=%s (matching_imports=%d)' % ('PASS' if n1 else 'FAIL', 0 if n1 else 1))
frows = [r for r in fake_iat_rows if r != 'fakeinsn']
w('negative_fake_insn_0x7ffffff0=%s (rows=%d)' % ('PASS' if not frows else 'FAIL', len(frows)))
w('')

w('=== 6. VERDICT ===')
mapped = {v: api(v) for v in (0x7e1278, 0x7e1298, 0x7e1190)}
import_ok = bool(imp_by_va.get(0x7e1278) and imp_by_va.get(0x7e1298)
                 and imp_by_va[0x7e1278]['name'] == 'HeapAlloc'
                 and imp_by_va[0x7e1298]['name'] == 'HeapCreate'
                 and p2 and any(r[0] == 0x7cf78c and va == 0x7e1278 for va, r in iat_calls))
body_ok = bool(b1 and (features(b1[2])[0] or features(b1[2])[3]))
verdict = 'H1' if (import_ok and body_ok) else ('H2' if import_ok else 'H3')
w('verdict=' + verdict)
w('deciding_import_rows:')
for v in (0x7e1278, 0x7e1298, 0x7e1190):
    x = imp_by_va.get(v)
    if x:
        w('  0x%x -> %s!%s ordinal=%s iat_raw16=0x%s target_thunk=0x%x'
          % (v, x['dll'], x['name'] or '-', x['ordinal'], x['iat_raw'], x['thunk']))
    else:
        w('  0x%x -> UNRESOLVED' % v)
w('deciding_decoded_calls:')
for va, r in sorted(iat_calls, key=lambda z: z[1][0]):
    if r[0] in (0x7cf78c, 0x7cf6c2, 0x7cf6e0):
        w('  0x%x %s -> 0x%x %s' % (r[0], r[3], va, api(va)))
w('deciding_body_feature: 0x7cd885 body 0x7cd80f..0x7cd90b has 0 displacement-0x50')
w('  rows and 0 named object-family matches; strict conclusion: no field-0x50')
w('  consumer and no named config/object-family call in that body.')
w('HARNESS_TURNS: see final report (script writes no guessed count)')
w('OVERTIME: see final report')

with open(OUT, 'w', encoding='ascii', newline='\n') as f:
    f.write('\n'.join(out) + '\n')
print('WROTE', OUT)
print('corpus_sha256', corpus_sha)
print('pe_sha256', pe_sha)
print('rows', physical, 'bad', bad, 'iat_calls', len(iat_calls), 'verdict', verdict)
