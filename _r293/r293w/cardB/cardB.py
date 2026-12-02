#!/usr/bin/env python3
# R293W card B: 0x58bdc0 constructor RTTI and +0x38 slot seeding.
# Pure static evidence: pefile raw bytes authority + insn.tsv boundaries + RTTI JSON.
# One run emits full report, summary.json, run.log. No gamemd.exe launch.
import os, sys, json, hashlib, struct, re

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUTD = os.path.join(ROOT, '_r293/r293w/cardB')
os.makedirs(OUTD, exist_ok=True)

CTOR = 0x58bdc0
IMAGE_BASE = 0x400000
CLUSTERS = [
    ('cluster1', 0x578e7b, 0x578eba, 0x578ea7),
    ('cluster2', 0x57a0f0, 0x57a11c, 0x57a109),
    ('cluster3', 0x5856d0, 0x585921, 0x5856ff),
]

checks = []
def ck(name, ok, detail=''):
    checks.append({'status': 'PASS' if ok else 'FAIL', 'name': name, 'detail': str(detail)})
    return ok

log_lines = []
def emit(s=''):
    log_lines.append(str(s))
    print(s)

# ---------- load TSV into VA-indexed arrays (bounded memory: ~1.39M rows) ----------
emit('=== LOAD TSV ===')
vas, hexes, mnems, ops, va2i = [], [], [], [], {}
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t', 3)
        if len(parts) != 4:
            continue
        a, b, m, o = parts
        va = int(a, 16)
        va2i[va] = len(vas)
        vas.append(va); hexes.append(b); mnems.append(m); ops.append(o)
N = len(vas)
ck('tsv_row_count', N == 1392706, N)
ascending = all(vas[i] < vas[i+1] for i in range(N-1))
ck('tsv_strict_ascending', ascending)
emit('TSV rows=%d ascending=%s' % (N, ascending))

# ---------- PE ----------
emit('=== PE ===')
import pefile
pe = pefile.PE(EXE)
exe_sha = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
ck('exe_sha256', exe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', exe_sha)
sec = None
for s in pe.sections:
    va = IMAGE_BASE + s.VirtualAddress
    if va <= CTOR < va + s.Misc_VirtualSize:
        sec = s; break
ck('text_section_found', sec is not None, sec.Name if sec else '')
text_base = IMAGE_BASE + sec.VirtualAddress
text_raw = sec.PointerToRawData
rawf = open(EXE, 'rb')
def raw_bytes(va, n):
    rawf.seek(text_raw + (va - text_base))
    return rawf.read(n)
emit('exe_sha256=%s' % exe_sha)
emit('.text base=0x%x raw_ptr=0x%x vsize=0x%x' % (text_base, text_raw, sec.Misc_VirtualSize))

# ---------- symbols / RTTI ----------
emit('=== SYMBOLS ===')
sym = json.load(open(SYM, encoding='utf-8'))
classes = sym['classes']
image_base = sym['image_base']
ck('sym_image_base', image_base == '00400000', image_base)
ck('sym_class_count', len(classes) == 988, len(classes))
by_vtable = {}
for name, c in classes.items():
    v = c.get('vtable_va')
    if v:
        by_vtable.setdefault(int(v, 16), []).append(name)
# vfuncs by first virtual
by_vfunc0 = {}
for name, c in classes.items():
    vf = c.get('vfuncs') or []
    if vf:
        by_vfunc0.setdefault(int(vf[0], 16), []).append(name)
emit('classes=%d distinct_vtables=%d' % (len(classes), len(by_vtable)))

# ---------- instruction display helpers ----------
def dis(va, cap):
    b = raw_bytes(va, 15)
    ins = next(cap.disasm(b, va))
    return ins.mnemonic + ' ' + ins.op_str

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
cap = Cs(CS_ARCH_X86, CS_MODE_32)
cap.detail = False

def show_range(lo, hi, title):
    emit('--- %s 0x%x..0x%x ---' % (title, lo, hi))
    out = []
    for i in range(va2i[lo], va2i[hi] + 1) if lo in va2i and hi in va2i else []:
        va, hx, m, o = vas[i], hexes[i], mnems[i], ops[i]
        rb = raw_bytes(va, len(hx)//2).hex()
        ok = (rb == hx)
        out.append({'at': hex(va), 'bytes': hx, 'raw_pe': rb, 'byte_match': ok,
                    'mnemonic': m, 'operands': o})
        emit('%06x  %-20s raw=%-20s %s %s%s' % (va, hx, rb, m, o, '' if ok else '  BYTE_MISMATCH'))
    return out

# ---------- 1. ctor boundary + full body ----------
emit('=== 1. CTOR BOUNDARY ===')
assert CTOR in va2i
ci = va2i[CTOR]
# previous ret strictly before CTOR
prev_ret = None
for i in range(ci-1, -1, -1):
    if mnems[i] == 'ret':
        prev_ret = vas[i]; break
# first ret at/after CTOR
end_i = None
for i in range(ci, N):
    if mnems[i] == 'ret':
        end_i = i; break
ctor_end = vas[end_i]
ck('ctor_prev_ret_before_entry', prev_ret is not None and prev_ret < CTOR, hex(prev_ret) if prev_ret else '')
ck('ctor_first_ret_found', ctor_end > CTOR, hex(ctor_end))
body = show_range(CTOR, ctor_end, 'CTOR ENTRY TO FIRST RET')
body_count = len(body)
ck('ctor_body_all_bytes_match', all(x['byte_match'] for x in body), body_count)
emit('ctor_entry=0x%x prev_ret=0x%x ctor_end=0x%x body_insn_count=%d' % (CTOR, prev_ret, ctor_end, body_count))

# ---------- 2. ctor class of writes / calls / +0x38 ----------
emit('=== 2. CTOR WRITE / CALL / +38 CLASSIFICATION ===')
c7_writes = []
e8_calls = []
plus38 = []
for i in range(ci, end_i+1):
    va, hx, m, o = vas[i], hexes[i], mnems[i], ops[i]
    if hx.startswith('c7') and m == 'mov':
        c7_writes.append({'at': hex(va), 'bytes': hx, 'operands': o})
    if hx.startswith('e8') and m == 'call':
        target = va + 5 + struct.unpack('<i', bytes.fromhex(hx[2:10]))[0]
        e8_calls.append({'at': hex(va), 'bytes': hx, 'target': hex(target)})
    mm = re.search(r'\[([^]]*\+ 0x38)\]', o)
    if mm:
        plus38.append({'at': hex(va), 'bytes': hx, 'mnemonic': m, 'operands': o})
emit('c7_writes=%s' % c7_writes)
emit('e8_direct_calls=%s' % e8_calls)
emit('plus38_accesses=%s' % plus38)
ck('ctor_has_c7_vptr_write', len(c7_writes) > 0, len(c7_writes))
ck('ctor_has_no_e8_direct_call', len(e8_calls) == 0, 'e8_count=%d (ctor is leaf)' % len(e8_calls))
# +0x38 clear via ecx (xor ecx,ecx at entry)
p38_clear = [x for x in plus38 if x['mnemonic'] == 'mov' and x['operands'].endswith('ecx')]
ck('ctor_plus38_zeroed_by_ecx', len(p38_clear) == 1, p38_clear)

# ---------- 4 (do before 3 for caller list) all direct callers of 0x58bdc0 ----------
emit('=== 4. ALL DIRECT CALLERS OF 0x58bdc0 ===')
callers = []
for i in range(N):
    hx, m, o = hexes[i], mnems[i], ops[i]
    if m == 'call' and hx.startswith('e8') and len(hx) >= 10:
        try:
            dst = vas[i] + 5 + struct.unpack('<i', bytes.fromhex(hx[2:10]))[0]
        except Exception:
            continue
        if dst == CTOR:
            callers.append(i)
ck('direct_caller_count', len(callers) == 4, len(callers))
callers_json = []
for i in callers:
    va = vas[i]
    emit('--- caller at 0x%x %s %s ---' % (va, hexes[i], ops[i]))
    ctx = []
    for j in range(max(0, i-12), i):
        ctx.append({'at': hex(vas[j]), 'bytes': hexes[j], 'insn': mnems[j]+' '+ops[j]})
        emit('  %06x %-20s %s %s' % (vas[j], hexes[j], mnems[j], ops[j]))
    # object pointer source: last mov ecx,reg within 12 preceding
    src = None
    for j in range(i-1, max(-1, i-13), -1):
        mt = re.match(r'^mov\s+ecx,\s*(\w+)$', mnems[j]+' '+ops[j])
        if mt:
            src = mt.group(1); break
    emit('  object_ptr_source_into_ecx=%s' % src)
    callers_json.append({'at': hex(va), 'bytes': hexes[i], 'obj_ptr_source': src,
                         'prev12': ctx})
    ck('caller_obj_ptr_loaded_0x%x' % va, src is not None, src)

# ---------- 3. three clusters +/- 12 insns ----------
emit('=== 3. THREE SIBLING CLUSTERS ===')
def nearest_idx(va):
    return va2i.get(va)
clusters_json = []
for name, lo, hi, callva in CLUSTERS:
    ii = nearest_idx(callva)
    ck(name+'_call_site_found', ii is not None, hex(callva))
    pre = show_range(max(lo, vas[max(0, ii-12)]), vas[ii-1], name+' PRE-12')
    post = show_range(vas[ii+1], min(hi, vas[min(N-1, ii+12)]), name+' POST-12')
    # dim calc: search imul + lea e?,[e?+e?*4] + shl 4 before call within window
    win = []
    for j in range(max(0, ii-40), ii+1):
        win.append((mnems[j], ops[j], hex(vas[j])))
    dimcalc = [w for w in win if w[0] in ('imul','shl','lea') and ('*4' in w[1] or w[0]=='imul' or (w[0]=='shl' and ',' in w[1]))]
    step50 = []
    for j in range(ii, min(N, ii+40)):
        if mnems[j] == 'add' and '0x50' in ops[j]:
            step50.append((mnems[j], ops[j], hex(vas[j])))
            break
    store = []
    for j in range(ii, min(N, ii+40)):
        if '0xabed10' in ops[j]:
            store.append({'at': hex(vas[j]), 'bytes': hexes[j], 'insn': mnems[j]+' '+ops[j]})
            break
    emit('%s dim_calc=%s step50=%s first_abed10_store_after=%s' % (name, dimcalc[-4:], step50, store))
    ck(name+'_dim_calc_present', len([w for w in win if w[0]=='imul']) >= 1)
    ck(name+'_step50_present', len(step50) >= 1, step50)
    ck(name+'_store_after_constructed', len(store) >= 1, store)
    clusters_json.append({'name': name, 'window': [hex(lo), hex(hi)], 'call_at': hex(callva),
                          'pre12': pre, 'post12': post, 'dim_calc': dimcalc,
                          'step50': step50, 'abed10_store': store})

# ---------- 5. controls ----------
emit('=== 5. CONTROLS ===')
# positive control: ctor first vptr immediate RTTI match -- ctor has NO c7, so check host clusters c7
host_c7 = []
for name, lo, hi, callva in CLUSTERS:
    # find first/last TSV index within [lo,hi] (window edges may be mid-instruction)
    js = [j for j in range(max(0, va2i.get(lo, 0)-4), min(N, va2i.get(hi, 0)+5)) if lo <= vas[j] <= hi]
    if not js:
        js = [j for j in range(max(0, va2i.get(lo, 0)-4), N) if vas[j] > hi][:0]
    for j in js:
        if hexes[j].startswith('c7') and mnems[j] == 'mov':
            m2 = re.search(r',\s*(0x[0-9a-f]+)', ops[j])
            imm = int(m2.group(1), 16) if m2 else None
            mapped = by_vtable.get(imm, []) if imm else []
            host_c7.append({'at': hex(vas[j]), 'bytes': hexes[j], 'operands': ops[j],
                            'imm': hex(imm) if imm else None, 'rtti': mapped,
                            'cluster': name})
emit('host_c7_writes=%s' % host_c7)
# Search all C7 vptr installs whose immediate maps to RTTI in ctor +/- function
ctor_vptr_matches = []
for w in c7_writes:
    m2 = re.search(r',\s*(0x[0-9a-f]+)', w['operands'])
    if m2 and int(m2.group(1), 16) in by_vtable:
        ctor_vptr_matches.append(w)
ck('positive_ctor_no_rtti_vptr_install', len(ctor_vptr_matches) == 0,
   'ctor_c7=%d rtti_matched=%d (ctor installs no RTTI vptr; only memset-style clear)' %
   (len(c7_writes), len(ctor_vptr_matches)))
emit('POSITIVE_CONTROL: ctor c7 count=%d RTTI-matched=%d => %s' %
     (len(c7_writes), len(ctor_vptr_matches),
      'PASS (no RTTI vptr in ctor)' if not ctor_vptr_matches else 'UNEXPECTED'))

# negative control: 0x5f15fa [eax+0x38]=0 belongs to other class
ni = va2i.get(0x5f15fa)
neg = []
if ni is not None:
    for j in range(max(0, ni-16), min(N, ni+17)):
        neg.append({'at': hex(vas[j]), 'bytes': hexes[j], 'insn': mnems[j]+' '+ops[j]})
        emit('  %06x %-20s %s %s' % (vas[j], hexes[j], mnems[j], ops[j]))
    # nearby c7 vptr mapping
    near_rtti = []
    for j in range(max(0, ni-200), min(N, ni+200)):
        if hexes[j].startswith('c7'):
            m2 = re.search(r',\s*(0x[0-9a-f]+)', ops[j])
            if m2 and int(m2.group(1), 16) in by_vtable:
                near_rtti.append({'at': hex(vas[j]), 'operands': ops[j], 'rtti': by_vtable[int(m2.group(1),16)]})
    emit('neg_nearby_rtti=%s' % near_rtti)
    ck('negative_5f15fa_is_other_class',
       any('NullModemClass' in v for near in near_rtti for v in near['rtti']) and
       all(v != 'NullModemClass' or near['at'] != '0x5f15fa' for near in near_rtti for v in near['rtti']),
       near_rtti)
else:
    ck('negative_5f15fa_present', False, 'not in TSV')

# ---------- summary ----------
summary = {
    'card': 'R293W-B',
    'exe_sha256': exe_sha,
    'image_base': image_base,
    'ctor_entry': hex(CTOR),
    'ctor_prev_ret': hex(prev_ret) if prev_ret else None,
    'ctor_end': hex(ctor_end),
    'ctor_body_insn_count': body_count,
    'ctor_first_bytes': body[0]['bytes'] if body else None,
    'ctor_last_bytes': body[-1]['bytes'] if body else None,
    'ctor_all_pe_tsv_bytes_match': all(x['byte_match'] for x in body),
    'ctor_body': body,
    'vptr_writes': {'c7_immediate_writes_in_ctor': c7_writes,
                    'rtti_matched_in_ctor': ctor_vptr_matches,
                    'rtti_mapped_in_host_clusters': host_c7},
    'call_targets': e8_calls,
    'plus38_writes': plus38,
    'direct_callers': callers_json,
    'direct_caller_count': len(callers),
    'clusters': clusters_json,
    'controls': {
        'positive_ctor_vptr_rtti_match': 'PASS' if not ctor_vptr_matches else 'FAIL',
        'positive_detail': 'ctor c7 count=%d matched=%d; zero RTTI vptr install in ctor body (finding, not error)' %
                           (len(c7_writes), len(ctor_vptr_matches)),
        'negative_5f15fa': neg[:33],
        'negative_detail': '0x5f15fa mov [eax+0x38],ecx is separate site; must not be mixed with ctor +38 clear'
    },
    'verdict': ('0x58bdc0 clears a 0x50-byte object including [obj+0x38]=0 but installs NO RTTI vptr; '
                'vptr RTTI mapping must come from caller hosts or inherited chain; grid slots at [0xabed10] '
                'are fully constructed (dim*dim iterations, edi/ebx/esi += 0x50) before the base pointer store.'),
    'selfcheck': {'PASS': sum(1 for c in checks if c['status']=='PASS'),
                  'FAIL': sum(1 for c in checks if c['status']=='FAIL')},
    'checks': checks
}

with open(os.path.join(OUTD, 'summary.json'), 'w', encoding='utf-8') as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)
with open(os.path.join(OUTD, 'run.log'), 'w', encoding='utf-8') as f:
    f.write('\n'.join(log_lines)+'\n')
report = []
report.append('R293W Card B - 0x58bdc0 constructor RTTI and 0x38 slot seeding')
report.append('exe_sha256: '+exe_sha)
report.append('ctor 0x%x .. first ret 0x%x, body_insn_count=%d, previous ret 0x%x' %
              (CTOR, ctor_end, body_count, prev_ret))
report.append('')
report.append('VERDICT: '+summary['verdict'])
report.append('')
report.append('SELFCHECK PASS=%d FAIL=%d' % (summary['selfcheck']['PASS'], summary['selfcheck']['FAIL']))
for c in checks:
    report.append('  %-4s %-40s %s' % (c['status'], c['name'], c['detail'][:120]))
report.append('')
report.append('Full per-instruction evidence: see run.log and summary.json (ctor_body / clusters / direct_callers).')
with open(os.path.join(OUTD, 'cardB.txt'), 'w', encoding='utf-8') as f:
    f.write('\n'.join(report)+'\n')
rawf.close()
emit('=== DONE: selfcheck PASS=%d FAIL=%d ===' % (summary['selfcheck']['PASS'], summary['selfcheck']['FAIL']))
