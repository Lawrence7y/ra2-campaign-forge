#!/usr/bin/env python3
# R292-B final verifier. Sources only: _r281_lead/insn.tsv, _r287b/lib.py.
# Runs all positive claims and both negative controls; prints PASS/FAIL per assertion.
import re, sys, hashlib
sys.path.insert(0, '_r287b')
import lib
P = '_r281_lead/insn.tsv'
R = []
for ln in open(P, encoding='utf-8', errors='replace'):
    p = ln.rstrip('\n').split('\t', 3)
    if len(p) == 4:
        try: R.append((int(p[0], 16), p[1], p[2], p[3]))
        except ValueError: pass
T = {r[0]: r for r in R}

def ins(a): return T.get(a, (a, '--', 'MISSING', ''))
def tri(a):
    r = ins(a)
    return '%08x  %-18s  %s %s' % (r[0], r[1], r[2], r[3])
def has(a, mnem, op):
    r = T.get(a)
    return bool(r) and r[2] == mnem and r[3] == op

results = []
def ck(name, cond, detail=''):
    results.append((name, bool(cond), detail))

# --- bases ---
ck('ledger_rows', len(R) == 1392706, str(len(R)))
ck('gamemd_sha', hashlib.sha256(open('ra2bench/gamemd.exe', 'rb').read()).hexdigest()
   == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# --- anti-control 1: every push 0x85 paired with an allocator call ---
pairs = []
for i, r in enumerate(R):
    if r[2] == 'push' and r[3] == '0x85':
        for j in range(i + 1, i + 8):
            if R[j][2] == 'call' and R[j][3] == '0x7c8e17':
                pairs.append((r[0], R[j][0])); break
            if R[j][2] == 'ret': break
ck('push85_total', sum(1 for r in R if r[2] == 'push' and r[3] == '0x85') == 30)
ck('push85_alloc_pairs', len(pairs) == 29, str(len(pairs)))
ck('push85_pair_5b70ac', (0x5b70ac, 0x5b70bb) in pairs)
# all 29 pairs share the same subobject ctor 0x53ecb0 => same object type
same_type = 0
for a, b in pairs:
    for r in R:
        if b <= r[0] < b + 0x40 and r[2] == 'call' and r[3] == '0x53ecb0':
            same_type += 1; break
ck('all29_share_ctor28', same_type == 29, '%d/29' % same_type)
# the one unpaired push 0x85 is not an allocator call (stack push in unrelated fn)
ck('unpaired_push85_is_not_alloc',
   has(0x5bacc0, 'push', '0x85') and not any(a == 0x5bacc0 for a, b in pairs))

# --- anti-control 2: field writes come from object base register, not cross-class reuse ---
# positive: descriptor base esi is set from allocator return, then fields written on esi
ck('esi_from_alloc', has(0x5b70c0, 'mov', 'esi, eax'))
ck('ctor_on_esi_28', has(0x5b70d0, 'lea', 'ecx, [esi + 0x28]') and has(0x5b70d3, 'call', '0x53ecb0'))
for a, op in [(0x5b70ea, 'dword ptr [esi + 0x4b], eax'),
              (0x5b70f3, 'dword ptr [esi + 0x53], ecx'),
              (0x5b70f6, 'dword ptr [esi + 0x73], ebx')]:
    ck('field_write_%08x' % a, has(a, 'mov', op), tri(a))
ck('vector_store_esi', has(0x5b714c, 'mov', 'dword ptr [ecx + eax*4], esi'))
# negative: byte-offset +0x4b at 0x536427 / 0x58be12 is a DIFFERENT class (byte writes on eax/ecx),
# excluded because descriptor +0x4b is dword and base is the allocator-derived esi/ebx.
ck('crossclass_0x4b_excluded',
   has(0x536427, 'mov', 'al, byte ptr [eax + 0x4b]') and
   has(0x5b70ea, 'mov', 'dword ptr [esi + 0x4b], eax'))
# negative: 0x4f/0x53 as byte stack slots [esp+0x4b]/[esp+0x53] are stack, not object
ck('stack_offset_excluded', has(0x430dfa, 'mov', 'dword ptr [esp + 0x4b], ecx'))

# --- destructor / vector identity ---
ck('dtor_is_vector_not_descriptor',
   has(0x5c6120, 'push', 'esi') and has(0x5c6126, 'mov', 'eax, dword ptr [esi + 0x10]')
   and has(0x5c6134, 'call', '0x7c8b3d') and has(0x5c6148, 'call', 'dword ptr [edx + 0xc]')
   and has(0x5c614d, 'ret', ''))

# --- semantic anchors ---
ck('cmp_4b_neg3', has(0x687f2d, 'cmp', 'dword ptr [ecx + 0x4b], -3'))
ck('min_53_selection', has(0x687f81, 'cmp', 'dword ptr [ebx + 0x53], edx') and
   has(0x687f8c, 'mov', 'edx, dword ptr [edx + 0x53]'))
ck('73_init_minus1', has(0x5b70f6, 'mov', 'dword ptr [esi + 0x73], ebx') and
   has(0x5b70c5, 'or', 'ebx, 0xffffffff'))
ck('73_reset_minus1', has(0x697d2d, 'mov', 'dword ptr [edx + 0x73], 0xffffffff'))
# subobject ctor writes ten 0xff bytes, NO vtable write => POD 10-byte key
ck('ctor28_is_10byte_fill', sum(
    1 for a in range(0x53ecb0, 0x53ecd2)
    if ins(a)[2] == 'mov' and re.match(r'byte ptr \[eax(?:\s*\+\s*(?:0x)?[0-9a-f]+)?\], cl', ins(a)[3], re.I)
) == 10)
ck('ctor28_no_vtable', not any('dword ptr [eax]' in ins(a)[3] for a in range(0x53ecb0, 0x53ecd2)))
ck('subobject_compare', has(0x53ee7a, 'cmp', 'ecx, 2') and has(0x53eef4, 'ret', '4'))
# paired setter semantics: arg -2 => companion set to -2, primary 0/-1
ck('setter_4b_uses_minus2', has(0x696f94, 'cmp', 'eax, -2') and
   has(0x696f99, 'mov', 'dword ptr [ecx + 0x4b], 0') and
   has(0x696fa9, 'mov', 'dword ptr [ecx + 0x4f], 0xffffffff'))
ck('setter_53_pair', has(0x696fc9, 'mov', 'dword ptr [ecx + 0x53], 0xffffffff') and
   has(0x696fd0, 'mov', 'dword ptr [ecx + 0x57], eax'))

# --- globals ---
for g in ('a8b394', 'a8b3ac'):
    n = sum(1 for r in R if re.search(r'\[0x%s\]' % g, r[3]) and
            re.search(r'dword ptr \[0x%s\],' % g, r[3]))
    ck('global_%s_dword_writes' % g, n > 0, str(n))
# a8b380 is a char buffer written through setters 0x735120 / 0x735090 with ecx = 0xa8b380
n380 = sum(1 for i, r in enumerate(R)
           if r[2] in ('mov', 'lea') and re.search(r'\b(ecx|edi),\s*0xa8b380$', r[3], re.I)
           for q in R[i+1:i+6]
           if q[2] == 'call' and q[3] in ('0x735120', '0x735090'))
ck('global_a8b380_setter_writes', n380 >= 30, str(n380))
# adjacent string literals
ck('str_82c59c', lib.rd(0x82c59c, 10).split(b'\x00')[0] == b'Name: %s\n')
ck('str_82c5a8', lib.rd(0x82c5a8, 29).split(b'\x00')[0] == b'ModemGuest.ReadDialog(enter)\n')
ck('str_83dc8c', lib.rd(0x83dc8c, 16).split(b'\x00')[0] == b'<human player>')

failed = [x for x in results if not x[1]]
for name, ok, detail in results:
    print('%-32s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))
print('\nSUMMARY %d/%d PASS' % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
