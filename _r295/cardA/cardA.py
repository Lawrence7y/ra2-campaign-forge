#!/usr/bin/env python3
"""R295 Card A - static-only forensics. Emits all evidence in one pass.

Writes only under /home/t628/projects/ra2-campaign-forge/_r295/cardA.
Never starts gamemd.exe; never disassembles whole .text with detail=True.
Uses the pre-existing insn.tsv corpus and a byte-window reader over the PE.
"""
import os, sys, re, json, struct, hashlib, bisect

ROOT = '/home/t628/projects/ra2-campaign-forge'
OUT = os.path.join(ROOT, '_r295', 'cardA')
os.makedirs(OUT, exist_ok=True)
sys.path.insert(0, os.path.join(ROOT, '_r293'))
import lib293  # read-only helper

C = lib293.Corpus()
S = lib293.Strings()
SYM = json.load(open(os.path.join(ROOT, 'out', 'reverse', 'symbols.json')))

L = []
def E(s=''):
    L.append(str(s))

def hx(a):
    return '0x%x' % a

def rb(a, n):
    o = S.off(a)
    return S.data[o:o + n] if o is not None else None

def rh(a, n):
    b = rb(a, n)
    return b.hex() if b is not None else None

def ins_at(a):
    return C.at(a)

def window(s, e):
    return [i for i in C.ins if s <= i[0] <= e]

def emit_window(s, e):
    E('--- window %s..%s' % (hx(s), hx(e)))
    for a, bs, mn, op in window(s, e):
        raw = rh(a, len(bs) // 2)
        E('TSV %s bytes=%s mnemonic=%s operands=%s RAW=%s MATCH=%s' %
          (hx(a), bs, mn, op, raw, raw == bs.lower()))
    E('RAW16@%s=%s' % (hx(s), rh(s, 16)))
    E('RAW16@%s=%s' % (hx(e), rh(e, 16)))

CHECKS = []
def check(name, ok):
    CHECKS.append((name, bool(ok)))
    E('CHECK %s %s' % ('PASS' if ok else 'FAIL', name))

# ---------------- metadata ----------------
E('=== METADATA (sha256 / lines) ===')
meta = {}
for rel in ['_r281_lead/insn.tsv', 'out/reverse/symbols.json', 'ra2bench/gamemd.exe']:
    p = os.path.join(ROOT, rel)
    b = open(p, 'rb').read()
    meta[rel] = dict(bytes=len(b), newlines=b.count(b'\n'), sha256=hashlib.sha256(b).hexdigest())
    E('%s bytes=%d lines=%d sha256=%s' %
      (rel, len(b), b.count(b'\n'), hashlib.sha256(b).hexdigest()))
E('corpus_insns=%d image_base=%s sections=%s' %
  (C.N, hx(S.img), [(x['name'], hx(x['va']), x['vs'], x['rs']) for x in S.secs]))

# ---------------- Question 1 ----------------
E('')
E('=== QUESTION 1: vptr install ordering in 0x556520 / 0x490400 ===')
emit_window(0x556520, 0x556541)
emit_window(0x490400, 0x49040f)

# full CFG bodies
b556 = lib293.fbody(C, 0x556520)
b490 = lib293.fbody(C, 0x490400)
bclean = lib293.fbody(C, 0x490490)

# all bare [esi] writes in derived ctor and in shell
d_esi = [(hx(i[0]), i[1], i[2], i[3]) for i in b556
         if re.search(r'\[esi\]\s*,', i[3])]
s_esi = [(hx(i[0]), i[1], i[2], i[3]) for i in b490
         if re.search(r'\[esi\]\s*,', i[3])]
c_esi = [i for i in bclean if re.search(r'\[esi\]\s*,', i[3])]
E('derived_0x556520 bare_[esi]_writes=%s' % d_esi)
E('shell_0x490400 bare_[esi]_writes=%s (body_n=%d, host=%s)' %
  (s_esi, len(b490), tuple(hx(x) for x in C.host(0x490400))))
E('cleanup_0x490490 bare_[esi]_write_count=%d (body_n=%d) first_offset_writes=%s' %
  (len(c_esi), len(bclean),
   [(hx(i[0]), i[1], i[2], i[3]) for i in bclean[:12]]))

# positive controls
E('--- positive controls (Q1) ---')
for va, exp in [(0x556523, 'c706a4d07e00'), (0x556529, 'e8d29ef3ff'),
                (0x490404, 'c70658537e00'), (0x49040a, 'e881000000')]:
    got = rh(va, len(exp) // 2)
    E('POS %s expect=%s raw=%s MATCH=%s' % (hx(va), exp, got, got == exp))
    check('pos_control_%s' % hx(va), got == exp)

# E8 decode for the two direct calls
E('--- E8 decode (Q1) ---')
for ca, expect in [(0x556529, 0x490400), (0x49040a, 0x490490)]:
    raw = rb(ca, 5)
    rel = struct.unpack('<i', raw[1:])[0]
    dest = ca + 5 + rel
    E('CALL %s raw=%s rel=%d dest=%s expect=%s MATCH=%s' %
      (hx(ca), raw.hex(), rel, hx(dest), hx(expect), dest == expect))
    check('e8_dest_%s' % hx(ca), dest == expect)

# vtable symbol map
E('--- vtable symbol map (Q1/Q2) ---')
vmap = {}
for cname, v in SYM['classes'].items():
    vv = v.get('vtable_va')
    if vv:
        vmap[vv.lower()] = cname
for va in ['007ED0A4', '007E5358', '007EEFDC', '007EC1D4']:
    E('vtable %s -> %s' % (va, vmap.get(va.lower(), 'UNKNOWN')))
E('LightConvertClass/vfuncs/0=%s ConvertClass/vtable_va=%s' %
  (SYM['classes']['LightConvertClass']['vfuncs'][0],
   SYM['classes']['ConvertClass']['vtable_va']))

# ordering conclusion + final vptr: last bare [esi] write along executed path
order = []
for a, bs, mn, op in window(0x556520, 0x556523):
    if re.search(r'\[esi\]\s*,\s*0x7e', op):
        order.append((a, op))
for a, bs, mn, op in window(0x490400, 0x490404):
    if re.search(r'\[esi\]\s*,\s*0x7e', op):
        order.append((a, op))
E('vptr_install_order=%s' % [(hx(a), op) for a, op in order])
final_vptr = None
for a, op in order:
    m = re.search(r',\s*(0x[0-9a-f]+)$', op)
    if m:
        final_vptr = int(m.group(1), 16)
E('FINAL_VPTR_AT_[esi]_AFTER_0x556529=%s (%s)' %
  (hx(final_vptr) if final_vptr else 'unknown',
   vmap.get(('%08X' % final_vptr).lower(), vmap.get(('%08X' % final_vptr).lower(), vmap.get('%08X' % final_vptr, 'UNKNOWN'))) if final_vptr else 'unknown'))
E('EXPLANATION: [esi] is one dword slot. The derived ctor stores 0x7ed0a4 first; '
  'the called base shell 0x490400 overwrites the SAME dword with 0x7e5358. '
  'Cleanup 0x490490 only clears [esi+8..0x54] and never writes bare [esi]. '
  'The derived ctor does not re-install 0x7ed0a4 after the call, so the last '
  'value in the single vptr slot is the base vptr 0x7e5358.')
check('final_vptr_is_base_0x7e5358', final_vptr == 0x7e5358)
check('no_vptr_reinstall_after_call',
      not any(re.search(r'\[esi\]\s*,\s*0x7ed0a4', i[3])
              for i in b556 if i[0] > 0x556529))

# ---------------- Question 2 ----------------
E('')
E('=== QUESTION 2: producer of [esi+0x38], callers of 0x5f1960 ===')
emit_window(0x5f1960, 0x5f19b0)
E('target_semantics: 0x5f1966 loads ecx=[esi+0x38]; 0x5f196d loads eax=[ecx] '
  '(vtable); 0x5f1971 call dword ptr [eax] = virtual slot 0 with arg 1; '
  '0x5f1973 zeroes [esi+0x38].')

# whole-TSV direct DWORD writers to [reg+0x38] (memory is the destination)
regs = 'eax|ebx|ecx|edx|esi|edi|ebp|esp'
dwrite = re.compile(r'^dword ptr \[' + '(' + regs + r')\s*\+\s*0x38\],\s*(.+)$', re.I)
writers = []
for i in C.ins:
    a, bs, mn, op = i
    m = dwrite.match(op)
    if m:
        writers.append((a, bs, mn, op, m.group(1), m.group(2)))
E('whole_TSV_direct_dword_writers_to_[reg+0x38]=%d' % len(writers))
for a, bs, mn, op, base, src in writers:
    E('W %s bytes=%s %s %s base=%s src=%s host=%s raw=%s match=%s' %
      (hx(a), bs, mn, op, base, src,
       tuple(hx(x) for x in C.host(a)), rh(a, len(bs) // 2), rh(a, len(bs) // 2) == bs))
zero38 = [w for w in writers if w[5].strip() in ('0', 'ecx', 'edi', 'ebx', 'eax', 'edx', 'ebp')
          and w[0] in (0x5f15fa, 0x5f1973)]
E('notable_zeroing_writers=%s' %
  [(hx(w[0]), w[3], tuple(hx(x) for x in C.host(w[0]))) for w in zero38])

# constructor family 0x5f15c0 (NullModemClass): installs vptr and zeroes [+0x38]
E('--- producer family 0x5f15c0 (vptr 0x7eefdc, zeroes [+0x38]) ---')
for a, bs, mn, op in window(0x5f15c0, 0x5f1642):
    if ('0x38]' in op) or ('0x7eefdc' in op) or ('xor ecx' in op):
        E('I %s bytes=%s %s %s RAW=%s MATCH=%s' %
          (hx(a), bs, mn, op, rh(a, len(bs) // 2), rh(a, len(bs) // 2) == bs))
E('callers_of_0x5f15c0=%s' %
  [(hx(ca), ins_at(ca)[1], ins_at(ca)[3]) for ca in C.callers(0x5f15c0)])
# global object bootstrap 0x4e8060
E('--- global object bootstrap 0x4e8060..0x4e8095 ---')
for a, bs, mn, op in window(0x4e8060, 0x4e8095):
    E('I %s bytes=%s %s %s' % (hx(a), bs, mn, op))

# direct callers of 0x5f1960 with E8 verification
E('--- direct callers of 0x5f1960 (E8 byte verification) ---')
callers = sorted(C.callers(0x5f1960))
E('caller_count=%d' % len(callers))
caller_rows = []
for ca in callers:
    a, bs, mn, op = ins_at(ca)
    raw = rb(ca, 5)
    rel = struct.unpack('<i', raw[1:])[0] if raw and raw[0] == 0xe8 else None
    dest = ca + 5 + rel if rel is not None else None
    hs = C.host(ca)
    body = lib293.fbody(C, hs[0])
    # [esi+0x38] initialized inside the enclosing function BEFORE this call?
    init38 = [(hx(i[0]), i[1], i[2], i[3]) for i in body
              if i[0] < ca and re.search(r'\[esi\s*\+\s*0x38\]\s*,', i[3])
              and i[2].startswith('mov')]
    vptrs = [(hx(i[0]), i[1], i[2], i[3]) for i in body
             if '0x7e' in i[3] and i[2].startswith('mov') and re.search(r'\[esi\]\s*,', i[3])]
    E('CALLER %s bytes=%s raw=%s rel=%s dest=%s dest_ok=%s enclosing_entry=%s '
      'enclosing_end=%s init38_before_call=%s nearby_vptrs=%s' %
      (hx(ca), bs, raw.hex() if raw else None, rel, hx(dest) if dest is not None else None,
       dest == 0x5f1960, hx(hs[0]), hx(hs[1]), init38, vptrs))
    check('e8_caller_%s' % hx(ca), dest == 0x5f1960 and bs.lower() == raw.hex())
    caller_rows.append(dict(caller=hx(ca), bytes=bs, dest=hx(dest) if dest else None,
                            entry=hx(hs[0]), end=hx(hs[1]),
                            init38_before=bool(init38), vptrs=vptrs))

# vtable immediates installed inside the destructors that call 0x5f1960
E('--- vptr immediates near callers ---')
for hs in sorted(set((C.host(ca) for ca in callers))):
    body = lib293.fbody(C, hs[0])
    vs = [(hx(i[0]), i[3]) for i in body
          if re.search(r'\[esi\]\s*,\s*0x7e', i[3])]
    E('host %s..%s vptr_writes=%s' % (hx(hs[0]), hx(hs[1]), vs))

# class identity decision
E('--- class identity decision ---')
sym_hits = []
for cname, v in SYM['classes'].items():
    if '005f1960' in json.dumps(v):
        sym_hits.append(cname)
E('symbols.json classes whose vfuncs include 005f1960: %s' % sym_hits)
E('pointee class identity: STATICALLY UNDECIDED. No vtable immediate is installed '
  'at the pointee; symbols.json has no class vfunc mapped to 0x5f1960. The '
  'owning object at 0xa8ea70 is built by 0x5f15c0 which installs NullModemClass '
  'vptr 0x7eefdc and zeroes [+0x38]; the destructors 0x5f1650/0x5f3650 switch '
  'the owner vptr from NullModemClass 0x7eefdc to ConnManClass 0x7ec1d4. '
  'This identifies the OWNER, not the pointee stored in [esi+0x38].')

# ---------------- negative controls ----------------
E('')
E('=== NEGATIVE CONTROLS ===')
# displacement other than 0x38
for va, exp in [(0x5f19af, '897e3c')]:
    a, bs, mn, op = ins_at(va)
    got = rh(va, len(exp) // 2)
    E('NEG_DISPLACEMENT %s bytes=%s %s %s RAW=%s MATCH=%s (expected +0x3c, not +0x38)' %
      (hx(va), bs, mn, op, got, got == exp))
    check('neg_displacement_0x3c', got == exp and '0x3c]' in op)
# a function that does not install either Q1 vptr: 0x5f0222
f = lib293.fbody(C, 0x5f0222)
has_q1 = any('0x7ed0a4' in i[3] or '0x7e5358' in i[3] for i in f)
E('NEG_FUNCTION 0x5f0222 body_n=%d installs_0x7ed0a4_or_0x7e5358=%s' %
  (len(f), has_q1))
check('neg_function_no_q1_vptr', not has_q1)
# a displacement-other writer sanity: cleanup writes [esi+8] but not bare [esi]
check('cleanup_never_writes_bare_esi', len(c_esi) == 0)

# ---------------- summary ----------------
E('')
E('=== SUMMARY ===')
E('Q1 final vptr at [esi] after 0x556529 returns: %s (%s)' %
  (hx(final_vptr) if final_vptr else 'unknown',
   vmap.get(('%08X' % final_vptr).lower(), vmap.get(('%08X' % final_vptr).lower(), vmap.get('%08X' % final_vptr, 'UNKNOWN'))) if final_vptr else 'unknown'))
E('Q1 order: %s' % ' -> '.join('%s:%s' % (hx(a), op)
                               for a, op in order))
E('Q2 direct caller count: %d' % len(callers))
E('Q2 any enclosing function initializes [esi+0x38] before call: %s' %
  any(r['init38_before'] for r in caller_rows))
E('Q2 pointee class identity: statically undecided')
E('checks: %d/%d PASS' % (sum(1 for _, ok in CHECKS if ok), len(CHECKS)))

txt = '\n'.join(L) + '\n'
open(os.path.join(OUT, 'cardA.txt'), 'w', encoding='utf-8').write(txt)

summary = dict(
    card='R295_cardA', family='hy4',
    q1=dict(
        final_vptr=hx(final_vptr) if final_vptr else None,
        final_vptr_class=vmap.get(('%08X' % final_vptr).lower(), vmap.get(('%08X' % final_vptr).lower(), vmap.get('%08X' % final_vptr, 'UNKNOWN'))) if final_vptr else None,
        install_order=[dict(address=hx(a), instruction=op)
                       for a, op in order],
        derived_window=[dict(address=hx(a), bytes=bs, mnemonic=mn, operands=op,
                             raw=rh(a, len(bs)//2)) for a, bs, mn, op in window(0x556520, 0x556541)],
        shell_window=[dict(address=hx(a), bytes=bs, mnemonic=mn, operands=op,
                           raw=rh(a, len(bs)//2)) for a, bs, mn, op in window(0x490400, 0x49040f)],
        shell_bare_esi_writes=s_esi,
        cleanup_bare_esi_write_count=len(c_esi),
    ),
    q2=dict(
        target='0x5f1960',
        direct_dword_writer_count=len(writers),
        direct_writers=[dict(address=hx(w[0]), bytes=w[1], operands=w[3],
                             host=[hx(x) for x in C.host(w[0])]) for w in writers],
        producer_ctor='0x5f15c0',
        producer_write='0x5f15fa mov dword ptr [eax+0x38], ecx (ecx=0 from xor at 0x5f15ca)',
        producer_called_at='0x4e8073 with ecx=0xa8ea70',
        caller_count=len(callers),
        callers=caller_rows,
        any_init38_before_call=any(r['init38_before'] for r in caller_rows),
        owner_vptrs=['0x7eefdc=NullModemClass', '0x7ec1d4=ConnManClass'],
        pointee_class_identity='STATICALLY_UNDECIDED',
    ),
    controls=dict(
        positive={'0x556523': 'c706a4d07e00', '0x556529': 'e8d29ef3ff',
                  '0x490404': 'c70658537e00'},
        negative={'displacement': '0x5f19af 897e3c -> [esi+0x3c], not +0x38',
                  'function': '0x5f0222 installs neither 0x7ed0a4 nor 0x7e5358'},
    ),
    corpus=meta,
    self_checks=[dict(name=n, status='PASS' if ok else 'FAIL') for n, ok in CHECKS],
    self_check_summary='%d/%d PASS' % (sum(1 for _, ok in CHECKS if ok), len(CHECKS)),
)
json.dump(summary, open(os.path.join(OUT, 'summary.json'), 'w', encoding='utf-8'),
          indent=2, ensure_ascii=False)
print('WROTE cardA.txt (%d lines), summary.json (%d checks, %s)' %
      (txt.count('\n'), len(CHECKS), summary['self_check_summary']))
