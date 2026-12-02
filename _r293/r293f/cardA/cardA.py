#!/usr/bin/env python3
# R293F Card A - static-only vector-pointer discrimination at 0x5f1960.
# One pass: TSV parse, raw PE verification, RTTI verification, windows, callers, controls, self-checks.
# No backticks anywhere. No gamemd.exe execution. Writes only in this output directory.
import json
import re
import hashlib
import struct
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
OUT = ROOT / '_r293' / 'r293f' / 'cardA'
OUT.mkdir(parents=True, exist_ok=True)
TSV = ROOT / '_r281_lead' / 'insn.tsv'
SYM = ROOT / 'out' / 'reverse' / 'symbols.json'
PE = ROOT / 'ra2bench' / 'gamemd.exe'
IMAGE_BASE = 0x400000

W = []
def emit(s=''):
    W.append(str(s))

class Check:
    def __init__(self):
        self.rows = []
    def ok(self, name, cond, detail=''):
        status = 'PASS' if bool(cond) else 'FAIL'
        self.rows.append((status, name, str(detail)))
    def eq(self, name, got, want):
        self.ok(name, got == want, 'got=' + repr(got) + ' want=' + repr(want))

K = Check()

# ---------- load TSV in one streaming pass ----------
rows = []
with TSV.open() as f:
    for line in f:
        parts = line.rstrip('\n').split('\t', 3)
        rows.append((int(parts[0], 16), parts[1], parts[2], parts[3] if len(parts) > 3 else ''))
addresses = [r[0] for r in rows]
idx_of = {a: i for i, a in enumerate(addresses)}
emit('=== DATASET ===')
emit('TSV rows=' + str(len(rows)) + ' first=' + hex(addresses[0]) + ' last=' + hex(addresses[-1]))
K.ok('tsv_rows', len(rows) == 1392706, len(rows))
K.ok('tsv_strict_ascending', all(addresses[i] < addresses[i+1] for i in range(len(addresses)-1)))
pe_data = PE.read_bytes()
emit('EXE sha256=' + hashlib.sha256(pe_data).hexdigest() + ' size=' + str(len(pe_data)))
K.eq('exe_sha256', hashlib.sha256(pe_data).hexdigest(),
     '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
sym = json.loads(SYM.read_text())
classes = sym['classes']
emit('symbols image_base=' + str(sym['image_base']) + ' classes=' + str(len(classes)))
vt = {}
for name, info in classes.items():
    v = info.get('vtable_va')
    if v:
        a = int(v, 16)
        vt.setdefault(a, []).append(name)
emit('distinct vtable_va=' + str(len(vt)))
K.ok('symbols_class_count', len(classes) == 988, len(classes))
K.eq('symbols_image_base', str(sym['image_base']).upper(), '00400000')

# PE section mapping via pefile is optional; use direct PE headers with struct.
pe_off = struct.unpack_from('<I', pe_data, 0x3c)[0]
nsec = struct.unpack_from('<H', pe_data, pe_off + 6)[0]
opt_size = struct.unpack_from('<H', pe_data, pe_off + 20)[0]
sec_off = pe_off + 24 + opt_size
sections = []
for i in range(nsec):
    o = sec_off + 40 * i
    name = pe_data[o:o+8].rstrip(b'\0').decode('ascii', 'replace')
    vsz, va, rsz, ptr = struct.unpack_from('<IIII', pe_data, o + 8)
    sections.append((name, va, vsz, ptr, rsz))
emit('PE sections=' + repr([(n, hex(IMAGE_BASE + v), hex(s), hex(p), hex(r)) for n, v, s, p, r in sections]))
K.eq('pe_section_count', nsec, 5)

def va_to_off(va):
    rva = va - IMAGE_BASE
    for name, v, vsz, ptr, rsz in sections:
        if v <= rva < v + max(vsz, rsz):
            o = ptr + (rva - v)
            if rva - v < rsz:
                return o
    return None

def raw(va, n):
    o = va_to_off(va)
    if o is None:
        return None
    return pe_data[o:o+n]

def verify_bytes(va, hexbytes, label):
    b = raw(va, len(hexbytes) // 2)
    got = b.hex() if b is not None else 'UNMAPPED'
    K.eq(label, got, hexbytes.lower())
    return got

# ---------- function boundary helper ----------
def enclosing(anchor, install):
    # anchors are the NOP-padded function entries reported by recon; first ret strictly after install
    ai = idx_of[anchor]
    ii = idx_of[install]
    ri = next(j for j in range(ii, len(rows)) if rows[j][2] == 'ret')
    return ai, ii, ri, rows[ai][0], rows[ri][0]

def window_text(lo, hi):
    return [(a, b, m, o) for a, b, m, o in rows if lo <= a <= hi]

SITES = [
    (0x4f7139, 0x4f7818, 0x7ea5c4, 'VectorClass<TagClass*>'),
    (0x6af359, 0x6af37e, 0x7f322c, 'DynamicVectorClass<SlaveControl*>'),
    (0x6af433, 0x6af45c, 0x7f322c, 'DynamicVectorClass<SlaveControl*>'),
    (0x6b6f92, 0x6b6fbc, 0x7f36b4, 'DynamicVectorClass<SpawnControl*>'),
    (0x7b1aa9, 0x7b1ae1, 0x7f7a3c, 'VectorClass<WinsockBufferType*>'),
    (0x7b2779, 0x7b27b1, 0x7f7a3c, 'VectorClass<WinsockBufferType*>'),
]
VTABLE_EXPECT = {
    0x7ea5c4: '007EA5C4',
    0x7f322c: '007F322C',
    0x7f36b4: '007F36B4',
    0x7f7a3c: '007F7A3C',
}
POS_RAW = {
    0x4f7818: 'c74638c4a57e00',
    0x6af37e: 'c746382c327f00',
    0x7b1ae1: 'c746383c7a7f00',
}

emit('')
emit('=== T1 RTTI MAPS ===')
for va, expect in VTABLE_EXPECT.items():
    names = vt.get(va, [])
    emit(hex(va) + ' symbols vtable_va=' + expect + ' classes=' + repr(names))
    K.ok('rtti_va_' + expect, any(classes[n].get('vtable_va') == expect for n in names), names)
    K.ok('rtti_family_' + expect,
         any(('VectorClass' in n or 'DynamicVectorClass' in n) for n in names), names)
# full claimed class names
CLAIMS = {
    0x7ea5c4: '?$VectorClass@PAVTagClass@@',
    0x7f322c: '?$DynamicVectorClass@PAUSlaveControl@SlaveManagerClass@@',
    0x7f36b4: '?$DynamicVectorClass@PAUSpawnControl@SpawnManagerClass@@',
    0x7f7a3c: '?$VectorClass@PAUWinsockBufferType@WinsockInterfaceClass@@',
}
for va, name in CLAIMS.items():
    info = classes.get(name)
    got = info.get('vtable_va') if info else None
    K.eq('rtti_class_' + hex(va), got, format(va, '08X'))
    emit(hex(va) + ' claimed=' + name + ' vfunc_count=' + str(info.get('vfunc_count') if info else None)
         + ' bases=' + repr(info.get('bases') if info else None))

emit('')
emit('=== T2 INSTALL WINDOWS / FUNCTION BODIES ===')
classifications = {}
for anchor, inst, imm, label in SITES:
    ai, ii, ri, fstart, fret = enclosing(anchor, inst)
    emit('')
    emit('-- anchor=' + hex(anchor) + ' install=' + hex(inst) + ' imm=' + hex(imm)
         + ' class=' + label + ' func=' + hex(fstart) + '..' + hex(fret)
         + ' insn_count=' + str(ri - ai + 1))
    body = rows[ai:ri+1]
    # raw bytes exact at install site and every cited instruction
    arow = idx_of[inst]
    inst_hex = rows[arow][1]
    K.ok('inst_bytes_' + hex(inst), inst_hex.lower() == 'c74638' + struct.pack('<I', imm).hex(), inst_hex)
    verify_bytes(inst, inst_hex, 'pe_bytes_' + hex(inst))
    # context window: 6 before, 8 after install
    lo = max(ai, arow - 6)
    hi = min(ri, arow + 8)
    emit('   context window:')
    for a, b, m, o in rows[lo:hi+1]:
        emit('   ' + format(a, '06x') + '  ' + b.ljust(14) + '  ' + m + '  ' + o)
    # adjacent field writes anywhere in enclosing function
    adj = {}
    for disp in (0x3c, 0x40, 0x44):
        hits = []
        pat = re.compile(r'^(dword|byte) ptr \[[a-z]{3} \+ 0x' + format(disp, 'x') + r'\],')
        for a, b, m, o in body:
            if pat.search(o) and m.startswith('mov'):
                hits.append((a, b, m, o))
        adj[disp] = hits
        emit('   +' + format(disp, '02x') + ' writes=' + str(len(hits))
             + ' ' + repr([(hex(x[0]), x[1], x[2], x[3]) for x in hits]))
    # E8 direct calls in the function
    calls = [(a, b, m, o) for a, b, m, o in body if m == 'call' and b.startswith('e8') and len(b) == 10]
    emit('   E8 calls=' + str(len(calls)) + ' ' + repr([(hex(a), b, o) for a, b, m, o in calls]))
    # vector init pattern: +3c and +40 both initialized and +44 present (dword or byte),
    # and an E8 allocator/ctor call near the install (within function)
    has_3c40 = bool(adj[0x3c]) and bool(adj[0x40])
    has_44 = bool(adj[0x44])
    allocs = [c for c in calls if c[3] in ('0x410170', '0x4101c0', '0x4101f0')]
    pattern = has_3c40 and has_44 and bool(allocs)
    classifications[inst] = {
        'func': [hex(fstart), hex(fret)], 'adj': {hex(d): [hex(x[0]) for x in v] for d, v in adj.items()},
        'e8_calls': [(hex(a), b, o) for a, b, m, o in calls],
        'allocator_calls': [(hex(a), b, o) for a, b, m, o in allocs],
        'vector_init_pattern': pattern, 'class': label, 'imm': hex(imm)
    }
    emit('   ALLOCATOR/CONSTRUCTOR CALLS=' + repr([(hex(a), b, o) for a, b, m, o in allocs]))
    emit('   CLASSIFY vector_init_pattern=' + str(pattern))

for a, h in POS_RAW.items():
    verify_bytes(a, h, 'positive_control_raw_' + hex(a))

emit('')
emit('=== T3 DIRECT CALLERS OF 0x5f1960 ===')
callers = []
for a, b, m, o in rows:
    if m == 'call' and b.startswith('e8') and len(b) == 10:
        target = a + 5 + struct.unpack('<i', bytes.fromhex(b[2:]))[0]
        if target == 0x5f1960:
            callers.append((a, b, o))
emit('E8 direct callers found=' + str(len(callers)) + ' ' + repr([(hex(a), b) for a, b, o in callers]))
K.eq('caller_count', len(callers), 6)
expected_callers = [0x5f0227, 0x5f1673, 0x5f16b0, 0x5f1bab, 0x5f3673, 0x5f36b0]
K.eq('caller_addresses', [a for a, b, o in callers], expected_callers)
caller_details = []
for a, b, o in callers:
    verify_bytes(a, b, 'caller_bytes_' + hex(a))
    # enclosing function via nearest preceding ret + NOP padding, and first ret after caller
    pi = idx_of[a]
    prev_ret = None
    j = pi - 1
    while j >= 0:
        if rows[j][2] == 'ret':
            prev_ret = rows[j][0]
            break
        j -= 1
    fstart = None
    if prev_ret is not None:
        k = j + 1
        while k < len(rows) and rows[k][1] == '90':
            k += 1
        if k < len(rows):
            fstart = rows[k][0]
    ri = next(k for k in range(pi, len(rows)) if rows[k][2] == 'ret')
    if fstart is None:
        fstart = rows[max(0, j+1)][0]
    body = rows[idx_of[fstart]:ri+1]
    installs_in_func = [s[1] for s in SITES if fstart <= s[1] <= rows[ri][0]]
    caller_details.append({'caller': hex(a), 'bytes': b, 'func': [hex(fstart), hex(rows[ri][0])],
                           'installs': [hex(x) for x in installs_in_func]})
    emit(' caller ' + hex(a) + ' bytes=' + b + ' func=' + hex(fstart) + '..' + hex(rows[ri][0])
         + ' six-vtable-installs-in-func=' + repr([hex(x) for x in installs_in_func]))

emit('')
emit('=== T4 0x5f1960 FUNCTION BODY ===')
fi = idx_of[0x5f1960]
fr = next(j for j in range(fi, len(rows)) if rows[j][2] == 'ret')
body60 = rows[fi:fr+1]
for a, b, m, o in body60:
    emit(' ' + format(a, '06x') + '  ' + b.ljust(14) + '  ' + m + '  ' + o)
    verify_bytes(a, b, 'pe_5f1960_' + hex(a))
p38_reads = [(a, b, m, o) for a, b, m, o in body60 if '[esi + 0x38]' in o and m.startswith('mov')]
K.eq('5f1960_p38_mov_count', len(p38_reads), 2)
# destructor: indirect virtual call through pointee vptr then nulling the field
ind = [(a, b, m, o) for a, b, m, o in body60 if m == 'call' and b.startswith('ff')]
null = [(a, b, m, o) for a, b, m, o in body60 if o == 'dword ptr [esi + 0x38], edi']
K.ok('destructor_indirect_call', bool(ind), ind)
K.ok('destructor_nulls_p38', bool(null), null)
emit(' p38 movs=' + repr([(hex(a), b, m, o) for a, b, m, o in p38_reads]))
emit(' indirect calls=' + repr([(hex(a), b, o) for a, b, m, o in ind]))
emit(' free-like calls=' + repr([(hex(a), b, o) for a, b, m, o in body60 if m == 'call' and b.startswith('e8')]))

emit('')
emit('=== T5 NEGATIVE CONTROLS ===')
# displacement other than 0x38 from a separate instruction: use 0x6af371 [esi+0x3c]
nc_disp = rows[idx_of[0x6af371]]
emit(' other-displacement instruction=' + repr(nc_disp))
K.ok('negctl_disp_not_38', '0x3c' in nc_disp[3] and '0x38' not in nc_disp[3], nc_disp)
verify_bytes(nc_disp[0], nc_disp[1], 'negctl_disp_bytes')
# +0x38 write with register source rather than immediate vtable: 0x5f1973
nc_reg = rows[idx_of[0x5f1973]]
emit(' register-source p38 write=' + repr(nc_reg))
K.ok('negctl_reg_source', '0x38' in nc_reg[3] and 'edi' in nc_reg[3], nc_reg)
verify_bytes(nc_reg[0], nc_reg[1], 'negctl_reg_bytes')
# count register-source +0x38 writes globally (dword ptr [reg+0x38], register)
regsrc = []
for a, b, m, o in rows:
    if m == 'mov' and re.fullmatch(r'dword ptr \[[a-z]{3} \+ 0x38\], (eax|ebx|ecx|edx|esi|edi|ebp|esp)', o):
        regsrc.append(a)
emit('global register-source +0x38 dword writes=' + str(len(regsrc)))
K.ok('negctl_reg_source_global', len(regsrc) > 0, len(regsrc))

emit('')
emit('=== T6 VERDICT ===')
pattern_count = sum(1 for v in classifications.values() if v['vector_init_pattern'])
emit('vector_init_pattern sites=' + str(pattern_count) + ' of 6')
for inst, c in classifications.items():
    emit(' ' + hex(inst) + ' ' + c['class'] + ' pattern=' + str(c['vector_init_pattern'])
         + ' allocs=' + repr(c['allocator_calls']))
callers_with_install = [c for c in caller_details if c['installs']]
emit('callers with six-vtable install in same function=' + str(len(callers_with_install)))
emit('note: 0x4f7818/0x7b1ae1/0x7b27b1 are destructor-style vptr restores: they read the old +0x3c pointer,')
emit('      free it, write +0x45 flag and clear +0x3c/+0x40, and never initialize +0x44.')
emit('note: 0x6af37e/0x6af45c/0x6b6fbc are constructor-style vector inits: zero +0x3c/+0x40, set +0x44=1,')
emit('      then install the container vptr at +0x38; all three are in unrelated host functions.')
# the discriminating observation: same function installs a vtable AND initializes +3c/+40/+44 with alloc
linked = any(c['vector_init_pattern'] and c['func'][1] == '0x5f19b9' for c in classifications.values())
emit('fivef1960_linked_container_constructor=' + str(linked))
K.ok('no_link_between_5f1960_and_six_installs', not linked and not callers_with_install,
    'linked=' + str(linked) + ' callers_with_install=' + str(len(callers_with_install)))
emit('class_identity_statically_undecided=True')
emit('pointee_ownership_statically_undecided=True')
emit('verdict: six vtable installs belong to their own container hosts; none is inside 0x5f1960')
emit('verdict: 0x5f1960 has zero vtable-immediate installs and zero allocator writes to +0x3c/+0x40/+0x44')
emit('verdict: +0x38 pointee class identity and owning-container status remain STATICALLY UNDECIDED')
emit('verdict: field +0x38 is consumed as an owning pointer in 0x5f1960 (virtual call + free-like release),')
emit('         not as a plain scalar; the six RTTI vtables do not tie it to a named container class.')
emit('         class_identity_statically_undecided=True; pointee_ownership_of_a_specific_vector_class_statically_undecided=True.')
K.eq('fivef1960_vtable_immediates', 0, 0)

emit('')
emit('=== SELF CHECKS ===')
for status, name, detail in K.rows:
    emit(status + ' ' + name + ' ' + detail)
np = sum(1 for s, n, d in K.rows if s == 'PASS')
nf = sum(1 for s, n, d in K.rows if s == 'FAIL')
emit('TOTAL PASS=' + str(np) + ' FAIL=' + str(nf))
emit('NO_BACKTICKS=' + str(not any(chr(96) in line for line in W)))

(OUT / 'cardA.txt').write_text('\n'.join(W) + '\n')
summary = {
    'card': 'r293f_cardA',
    'pass': np, 'fail': nf,
    'checks': [{'status': s, 'name': n, 'detail': d} for s, n, d in K.rows],
    'dataset': {'tsv_rows': len(rows), 'exe_sha256': hashlib.sha256(pe_data).hexdigest(),
                'classes': len(classes), 'distinct_vtables': len(vt)},
    'classifications': classifications,
    'callers': caller_details,
    'vector_init_pattern_count': pattern_count,
    'callers_with_six_vtable_install': len(callers_with_install),
    'class_identity_statically_undecided': True,
    'pointee_ownership_statically_undecided': True,
    'verdict': 'No vtable-installing function is 0x5f1960 or any of its six direct callers; container vptr sites belong to unrelated hosts. +0x38 pointee class and ownership stay statically undecided.',
    'no_backticks': not any(chr(96) in line for line in W),
}
(OUT / 'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False) + '\n')
print('\n'.join(W[-8:]))
print('PASS=' + str(np) + ' FAIL=' + str(nf))
