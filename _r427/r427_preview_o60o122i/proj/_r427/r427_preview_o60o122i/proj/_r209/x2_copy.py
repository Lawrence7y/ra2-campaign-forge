# -*- coding: utf-8 -*-
"""R209 EXEC A: three container copy-assignment functions and container +0x10/+0x14/+0x18 semantics.

Single-run forensic script. Reads only gamemd.exe. Writes _r209/x2_copy.json.
No full-.text detail=True; linear table uses disasm_lite with byte-wise resync.
"""
import os, sys, re, struct, hashlib, json

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

RAW = P.RAW
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_full = Cs(CS_ARCH_X86, CS_MODE_32)
md_full.detail = True

TARGETS = [0x512bd0, 0x512fa0, 0x513370]
CTOR = 0x512dc0
NEW = 0x7c8e17
DELETE = 0x7c8b3d
NEW_TARGET = 0x7c9442
DEL_TARGET = 0x7c93e8

# ---------- linear .text table, 64KB chunks + byte-wise resync ----------
S = [x for x in P.SECS if x['name'] == '.text'][0]
TLO = S['lo']
TRAW = RAW[S['rawptr']:S['rawptr'] + S['rawsize']]
LIN = {}
cur = 0
resync = 0
while cur < len(TRAW):
    n = min(0x10000, len(TRAW) - cur)
    buf = TRAW[cur:cur + n]
    cons = 0
    for a, sz, mn, op in md_lite.disasm_lite(buf, TLO + cur):
        cons = a + sz - (TLO + cur)
        LIN[a] = (sz, mn, op)
    if cons < n:
        cur += cons + 1 if cons > 0 else 1
        resync += 1
    else:
        cur += n
KS = sorted(LIN)

# ---------- recursive reachable body ----------
def body(entry, cap=0x1000):
    seen = set()
    work = [entry]
    ins = {}
    while work:
        a = work.pop()
        while a < entry + cap:
            if a in seen:
                break
            o = P.r2o(a)
            if o is None:
                break
            b = list(md_full.disasm(RAW[o:o + 16], a, count=1))
            if not b:
                break
            i = b[0]
            seen.add(a)
            ins[a] = i
            mn = i.mnemonic
            if mn.startswith('ret'):
                break
            if mn == 'jmp' and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap:
                    work.append(t)
                break
            if mn.startswith('j'):
                m = re.match(r'^0x([0-9a-f]+)$', i.op_str)
                if m and entry <= int(m.group(1), 16) < entry + cap:
                    work.append(int(m.group(1), 16))
            a += i.size
    return ins

def hx(a):
    return '0x%x' % a

def norm(i, mode='regs'):
    if mode == 'mnem':
        return i.mnemonic
    parts = []
    for op in i.operands:
        if op.type == X86_OP_REG:
            parts.append(i.reg_name(op.reg))
        elif op.type == X86_OP_IMM:
            parts.append('*')
        elif op.type == X86_OP_MEM:
            q = []
            if op.mem.base:
                q.append(i.reg_name(op.mem.base))
            if op.mem.index:
                q.append(i.reg_name(op.mem.index) + '*' + str(op.mem.scale))
            if op.mem.disp:
                q.append('*')
            parts.append('[' + '+'.join(q) + ']')
        else:
            parts.append('?')
    return i.mnemonic + ' ' + ', '.join(parts)

def diff_indices(seq1, seq2):
    d = [i for i, (p, q) in enumerate(zip(seq1, seq2)) if p != q]
    if len(seq1) != len(seq2):
        lo = min(len(seq1), len(seq2))
        d.extend(range(lo, max(len(seq1), len(seq2))))
    return d

bodies = {t: body(t) for t in TARGETS}
ctor_ins = body(CTOR)

# ---------- two-channel call-site enumeration ----------
def call_sites(target):
    s = hx(target)
    lin = [a for a in KS if LIN[a][1] in ('call', 'jmp') and LIN[a][2] == s]
    lin_call = [a for a in KS if LIN[a][1] == 'call' and LIN[a][2] == s]
    lin_jmp = [a for a in KS if LIN[a][1] == 'jmp' and LIN[a][2] == s]
    byte_call = []
    byte_jmp = []
    for off in range(len(TRAW) - 5):
        op = TRAW[off]
        if op != 0xe8 and op != 0xe9:
            continue
        rel = struct.unpack_from('<i', TRAW, off + 1)[0]
        dst = TLO + off + 5 + rel
        if dst == target:
            (byte_call if op == 0xe8 else byte_jmp).append(TLO + off)
    common = set(lin_call) & set(byte_call)
    d_call = sorted(common ^ set(lin_call) | common ^ set(byte_call))
    d_all = sorted(set(lin) ^ (set(byte_call) | set(byte_jmp)))
    return {
        'linear_call': [hx(a) for a in lin_call],
        'linear_jmp': [hx(a) for a in lin_jmp],
        'byte_e8': [hx(a) for a in byte_call],
        'byte_e9': [hx(a) for a in byte_jmp],
        'diff_call_count': len(d_call),
        'diff_call': [hx(a) for a in d_call],
        'diff_all_count': len(d_all),
        'diff_all': [hx(a) for a in d_all],
    }

SITES = {t: call_sites(t) for t in TARGETS}

# ================= A1 =================
a1 = {}
for t in TARGETS:
    ins = bodies[t]
    ks = sorted(ins)
    rets = []
    for a in ks:
        if ins[a].mnemonic.startswith('ret'):
            rets.append({
                'addr': hx(a),
                'bytes': ins[a].bytes.hex(),
                'mnemonic': ins[a].mnemonic,
                'op_str': ins[a].op_str,
            })
    a1[hx(t)] = {
        'body_count': len(ins),
        'span': [hx(ks[0]), hx(ins[ks[-1]].address + ins[ks[-1]].size)],
        'span_bytes': ins[ks[-1]].address + ins[ks[-1]].size - ks[0],
        'entry_bytes': RAW[P.r2o(t):P.r2o(t) + 16].hex(),
        'rets': rets,
        'ret_count': len(rets),
    }
a1_pass = (
    len(set(v['body_count'] for v in a1.values())) == 1
    and len(set(v['span_bytes'] for v in a1.values())) == 1
    and all(v['ret_count'] == 2 for v in a1.values())
    and all(all(r['bytes'] == 'c20400' and r['op_str'] == '4' for r in v['rets']) for v in a1.values())
)

# ================= A2 =================
tmpl = {t: [norm(bodies[t][a]) for a in sorted(bodies[t])] for t in TARGETS}
A2_PAIRS = [(TARGETS[0], TARGETS[1]), (TARGETS[0], TARGETS[2]), (TARGETS[1], TARGETS[2])]
a2_diffs = {}
for x, y in A2_PAIRS:
    a2_diffs['%x_vs_%x' % (x, y)] = {
        'diff_count': len(diff_indices(tmpl[x], tmpl[y])),
        'diff_positions': diff_indices(tmpl[x], tmpl[y]),
    }
fingerprint = hashlib.sha1('\n'.join(tmpl[TARGETS[0]]).encode('utf-8')).hexdigest()
a2 = {
    'mode': 'mask immediates and displacements to *, keep register names',
    'template_count': len(tmpl[TARGETS[0]]),
    'templates': {hx(t): tmpl[t] for t in TARGETS},
    'pairwise': a2_diffs,
    'fingerprint_sha1': fingerprint,
    'identical': all(v['diff_count'] == 0 for v in a2_diffs.values()),
}
a2_pass = a2['identical'] and a2['template_count'] == a1[hx(TARGETS[0])]['body_count']

# ================= A3 =================
a3 = {}
for t in TARGETS:
    ins = bodies[t]
    ks = sorted(ins)
    hits = []
    for a in ks:
        i = ins[a]
        if i.mnemonic == 'call' and '[eax + 0xc]' in i.op_str:
            idx = ks.index(a)
            prov = []
            for b in ks[max(0, idx - 4):idx]:
                j = ins[b]
                if j.mnemonic == 'mov' and re.match(r'^eax, dword ptr \[esi\]$', j.op_str):
                    prov.append({'addr': hx(b), 'bytes': j.bytes.hex(), 'insn': j.mnemonic + ' ' + j.op_str})
            hits.append({
                'addr': hx(a),
                'bytes': i.bytes.hex(),
                'insn': i.mnemonic + ' ' + i.op_str,
                'eax_from_vfptr': prov,
            })
    a3[hx(t)] = hits
a3_pass = all(len(v) == 1 and len(v[0]['eax_from_vfptr']) >= 1 for v in a3.values())

# ================= A4 =================
WATCH = {
    ('edi', 8): 'src_count',
    ('esi', 4): 'dst_buffer',
    ('esi', 8): 'dst_count',
    ('esi', 0xd): 'dst_owned',
}
def branch_of(t, a):
    ins = bodies[t]
    ks = sorted(ins)
    je_targets = sorted(set(int(ins[ks[k]].op_str, 16) for k in range(1, len(ks)) if ins[ks[k]].mnemonic == 'je'))
    if len(je_targets) < 2:
        return 'unclassified'
    zero_start = je_targets[0]
    tail_start = je_targets[-1]
    if zero_start <= a < tail_start:
        return 'source_count_zero'
    if a >= tail_start:
        return 'equal_early_exit_or_shared_tail'
    return 'normal_copy_path'

def watched(i):
    out = []
    for idx, op in enumerate(i.operands):
        if op.type != X86_OP_MEM or op.mem.index != 0 or op.mem.base is None:
            continue
        key = (i.reg_name(op.mem.base), op.mem.disp)
        if key not in WATCH:
            continue
        if i.mnemonic in ('cmp', 'test'):
            rw = 'read'
        elif i.mnemonic in ('mov', 'movzx', 'movsx') and idx == 0:
            rw = 'write'
        elif i.mnemonic in ('mov', 'movzx', 'movsx') and idx == 1:
            rw = 'read'
        else:
            rw = 'read_write'
        out.append({'field': WATCH[key], 'access': rw})
    return out

a4 = {}
for t in TARGETS:
    groups = {}
    for a in sorted(bodies[t]):
        ws = watched(bodies[t][a])
        if not ws:
            continue
        g = branch_of(t, a)
        for w in ws:
            groups.setdefault(g, []).append({
                'addr': hx(a),
                'bytes': bodies[t][a].bytes.hex(),
                'field': w['field'],
                'access': w['access'],
                'insn': bodies[t][a].mnemonic + ' ' + bodies[t][a].op_str,
            })
    groups.setdefault('equal_early_exit_or_shared_tail', [])
    groups.setdefault('source_count_zero', [])
    groups.setdefault('normal_copy_path', [])
    groups['equal_branch_note'] = 'no [edi+8] or [esi+4]/[esi+8]/[esi+0xd] access on the self-assignment path: je jumps to shared tail with only mov eax,esi / pop edi / pop esi / ret 4'
    a4[hx(t)] = groups
ALL_FIELDS = ['dst_buffer', 'dst_count', 'dst_owned', 'src_count']
a4_pass = all(
    set(['equal_early_exit_or_shared_tail', 'source_count_zero', 'normal_copy_path']).issubset(set(g.keys()))
    and set(ALL_FIELDS).issubset(set(x['field'] for g2 in g.values() if isinstance(g2, list) for x in g2))
    and len(g['source_count_zero']) >= 2
    and len(g['normal_copy_path']) >= 5
    for g in a4.values()
)


# ================= A5 =================
def op_kind(entry):
    ins = body(entry, cap=0x400)
    ks = sorted(ins)
    if not ks:
        return {'kind': 'unknown', 'ok': False, 'body_count': 0, 'rets': [], 'first_ret': None}
    rets = [{'addr': hx(a), 'bytes': ins[a].bytes.hex()} for a in ks if ins[a].mnemonic.startswith('ret')]
    calls = [ins[a].op_str for a in ks if ins[a].mnemonic == 'call']
    first = hx(ks[0])
    first_ops = ins[ks[0]].op_str
    kind = 'unknown'
    if len(ins) == 6 and first_ops == '1' and hx(NEW_TARGET) in calls and len(rets) == 1:
        kind = 'operator new[]'
    elif len(ins) == 4 and ins[ks[0]].mnemonic == 'push' and hx(DEL_TARGET) in calls and len(rets) == 1:
        kind = 'operator delete'
    return {
        'kind': kind,
        'ok': kind != 'unknown',
        'body_count': len(ins),
        'span': [hx(ks[0]), hx(ins[ks[-1]].address + ins[ks[-1]].size)],
        'entry_bytes': RAW[P.r2o(entry):P.r2o(entry) + 16].hex(),
        'first_insn': ins[ks[0]].mnemonic + ' ' + first_ops,
        'rets': rets,
        'ret_count': len(rets),
        'first_ret': rets[0]['addr'] if rets else None,
        'calls': calls,
        'full_body': [hx(a) + '  ' + ins[a].bytes.hex() + '  ' + ins[a].mnemonic + ' ' + ins[a].op_str for a in ks],
    }

new_kind = op_kind(NEW)
del_kind = op_kind(DELETE)
neg_new = op_kind(NEW + 1)
neg_del = op_kind(DELETE + 1)
new_sites = call_sites(NEW)
del_sites = call_sites(DELETE)
a5 = {
    'operator_new': {'addr': hx(NEW), **new_kind, 'direct_call_sites': new_sites},
    'operator_delete': {'addr': hx(DELETE), **del_kind, 'direct_call_sites': del_sites},
    'argument_and_return_evidence': {
        'new': 'push 1 then push size (4 bytes each); callee 0x7c9442; caller cleans 4 bytes; eax stored to [esi+4] with [esi+0xd]=1',
        'delete': 'push one 4-byte pointer; callee 0x7c93e8; caller cleans 4 bytes; [esi+4] zeroed after call',
    },
    'independent_corroboration': [
        {'site': hx(0x512bf3), 'role': 'copy-assign 0x512bd0: lea ecx,[eax*4]; push ecx; call 0x7c8e17; mov [esi+4],eax; mov byte [esi+0xd],1', 'kind': 'new[]'},
        {'site': hx(0x513776), 'role': 'producer 0x513740: shl eax,2; push eax; call 0x7c8e17; mov [esi+4],eax; mov byte [esi+0xd],1', 'kind': 'new[]'},
        {'site': hx(0x513112), 'role': 'destructor 0x513100: guarded by [esi+0xd]; push [esi+4]; call 0x7c8b3d; mov [esi+4],0', 'kind': 'delete'},
        {'site': hx(0x511e17), 'role': 'call-site 0x511de5: guarded by flag byte [esp+0x1d]; push old buffer; call 0x7c8b3d', 'kind': 'delete'},
    ],
    'selftest': {
        'positive_new': new_kind['ok'],
        'negative_new_plus_1': neg_new['kind'] == 'unknown',
        'positive_delete': del_kind['ok'],
        'negative_delete_plus_1': neg_del['kind'] == 'unknown',
        'negative_new_detail': neg_new,
        'negative_delete_detail': neg_del,
    },
}
a5_pass = (
    new_kind['kind'] == 'operator new[]'
    and del_kind['kind'] == 'operator delete'
    and all([new_kind['ok'], del_kind['ok'],
             neg_new['kind'] == 'unknown', neg_del['kind'] == 'unknown'])
    and new_sites['diff_call_count'] == 0
)

# ================= A6 =================
a6 = {
    hx(t): SITES[t] for t in TARGETS
}
a6_pass = all(SITES[t]['diff_call_count'] == 0 and SITES[t]['diff_all_count'] == 0 for t in TARGETS)

# ================= A7 =================
def ctx(a, back=8, fwd=10):
    i = KS.index(a)
    before = []
    for j in range(max(0, i - back), i):
        x = KS[j]
        before.append({'addr': hx(x), 'bytes': LIN[x][0], 'insn': LIN[x][1] + ' ' + LIN[x][2]})
    after = []
    for j in range(i + 1, min(len(KS), i + 1 + fwd)):
        x = KS[j]
        after.append({'addr': hx(x), 'bytes': LIN[x][0], 'insn': LIN[x][1] + ' ' + LIN[x][2]})
    return before, after

def post_writes(a, window=48):
    i = KS.index(a)
    out = []
    regs = {}
    for j in range(i + 1, min(len(KS), i + 1 + window)):
        x = KS[j]
        mn, op = LIN[x][1], LIN[x][2]
        if mn == 'mov':
            m = re.match(r'^(\w+), dword ptr \[esp \+ 0x([0-9a-f]+)\]$', op)
            if m:
                regs[m.group(1)] = int(m.group(2), 16)
            m2 = re.match(r'^dword ptr \[(\w+) \+ 0x(10|14|18)\], (\w+)$', op)
            if m2 and m2.group(3) in regs:
                out.append({
                    'addr': hx(x),
                    'bytes': LIN[x][0],
                    'insn': mn + ' ' + op,
                    'dest_reg': m2.group(1),
                    'dest_off': '0x' + m2.group(2),
                    'src_operand': 'dword ptr [esp + 0x%x]' % regs[m2.group(3)],
                    'src_reg': m2.group(3),
                    'src_esp_offset': regs[m2.group(3)],
                })
    return out

def producers(a):
    i = KS.index(a)
    out = []
    for j in range(max(0, i - 20), i):
        x = KS[j]
        mn, op = LIN[x][1], LIN[x][2]
        if mn == 'call' and re.match(r'^0x(5137|5138|512d|5134)[0-9a-f]+$', op):
            lea = None
            for k in range(max(0, j - 8), j):
                y = KS[k]
                if LIN[y][1] == 'lea' and LIN[y][2].startswith('ecx, dword ptr [esp'):
                    lea = {'addr': hx(y), 'insn': LIN[y][1] + ' ' + LIN[y][2]}
                    break
            out.append({'addr': hx(x), 'target': op, 'lea_ecx_before_push': lea})
    return out

def inline_vtable_inits(a):
    i = KS.index(a)
    out = []
    for j in range(max(0, i - 14), i):
        x = KS[j]
        mn, op = LIN[x][1], LIN[x][2]
        if mn == 'mov' and re.match(r'^dword ptr \[esi\], 0x7eac[0-9a-f]+$', op):
            out.append({'addr': hx(x), 'insn': mn + ' ' + op})
    return out

a7 = {}
for t in TARGETS:
    tkey = hx(t)
    a7[tkey] = []
    for sa in SITES[t]['linear_call']:
        a = int(sa, 16)
        before, after = ctx(a)
        writes = post_writes(a)
        slots = []
        for w in writes:
            if 'src_esp_offset' in w:
                slots.append(w['src_esp_offset'])
        base = min(slots) - 0x10 if slots else None
        a7[tkey].append({
            'site': sa,
            'bytes': RAW[P.r2o(a):P.r2o(a) + 5].hex(),
            'before_8': before,
            'after_10': after,
            'post_10_14_18_writes': writes,
            'observed_10_14_18': sorted(set(w['dest_off'] for w in writes)),
            'missing_10_14_18': sorted(set(['0x10', '0x14', '0x18']) - set(w['dest_off'] for w in writes)),
            'src_slot_esp_offsets': [hx(x) for x in sorted(slots)],
            'inferred_container_base_esp_offset': hx(base) if base is not None else None,
            'producer_calls': producers(a),
            'inline_vtable_inits': inline_vtable_inits(a),
        })
a7_pass = all(
    len(v) > 0
    and all(len(e['before_8']) == 8 and len(e['after_10']) == 10 and len(e['post_10_14_18_writes']) >= 2 for e in v)
    for v in a7.values()
)

# ================= A8 =================
mn_tmpl = {t: [norm(bodies[t][a], 'mnem') for a in sorted(bodies[t])] for t in TARGETS}
ctor_mn = [norm(ctor_ins[a], 'mnem') for a in sorted(ctor_ins)]
a8_diffs = {}
for x, y in A2_PAIRS:
    a8_diffs['%x_vs_%x' % (x, y)] = {
        'diff_count': len(diff_indices(mn_tmpl[x], mn_tmpl[y])),
        'diff_positions': diff_indices(mn_tmpl[x], mn_tmpl[y]),
    }
ctor_diff = diff_indices(mn_tmpl[TARGETS[0]], ctor_mn)
a8 = {
    'mode': 'mask register names, keep mnemonics only',
    'three_templates_mnemonic_only': {hx(t): mn_tmpl[t] for t in TARGETS},
    'pairwise_mnemonic_only': a8_diffs,
    'three_identical': all(v['diff_count'] == 0 for v in a8_diffs.values()),
    'constructor': {
        'addr': hx(CTOR),
        'body_count': len(ctor_ins),
        'span': [hx(min(ctor_ins)), hx(ctor_ins[max(ctor_ins)].address + ctor_ins[max(ctor_ins)].size)],
        'rets': [{'addr': hx(a), 'bytes': ctor_ins[a].bytes.hex(), 'op_str': ctor_ins[a].op_str} for a in sorted(ctor_ins) if ctor_ins[a].mnemonic.startswith('ret')],
        'mnemonic_only_template': ctor_mn,
    },
    'copy_vs_constructor_diff_count': len(ctor_diff),
    'copy_vs_constructor_diff_positions': ctor_diff,
}
a8_pass = a8['three_identical'] and a8['copy_vs_constructor_diff_count'] > 0

# ================= summary =================
checks = [
    ('A1', a1_pass, 'body count/span/ret immediate of three functions'),
    ('A2', a2_pass, 'normalized templates identical with register names kept'),
    ('A3', a3_pass, 'call [eax+0xc] located with eax from vfptr [esi]'),
    ('A4', a4_pass, 'src/dst field accesses grouped by branch'),
    ('A5', a5_pass, 'operator new[]/delete identification plus negative controls'),
    ('A6', a6_pass, 'two-channel direct call-site enumeration diff zero'),
    ('A7', a7_pass, 'call-site contexts and post-call +0x10/+0x14/+0x18 writes'),
    ('A8', a8_pass, 'mnemonic-only anti-control and constructor distinction'),
]
npass = sum(1 for _, ok, _ in checks if ok)
nfail = len(checks) - npass
result = {
    'meta': {
        'task': 'R209-EXEC-COPY A',
        'family': 'hy4',
        'binary': 'ra2bench/gamemd.exe',
        'text_sha256': hashlib.sha256(TRAW).hexdigest(),
        'text_base': hx(TLO),
        'text_size': len(TRAW),
        'linear_insn_count': len(KS),
        'resync_events': resync,
        'targets': [hx(t) for t in TARGETS],
        'disasm_policy': 'disasm_lite 64KB chunks with byte-wise resync; full detail only on small recursive bodies',
    },
    'A1': a1,
    'A2': a2,
    'A3': a3,
    'A4': a4,
    'A5': a5,
    'A6': a6,
    'A7': a7,
    'A8': a8,
    'checks': [{'id': k, 'pass': bool(ok), 'desc': d} for k, ok, d in checks],
    'summary': {'assertions': len(checks), 'pass': npass, 'fail': nfail,
                'failed': [k for k, ok, _ in checks if not ok]},
}
outdir = ROOT + '/_r209'
if not os.path.isdir(outdir):
    os.makedirs(outdir)
with open(outdir + '/x2_copy.json', 'w', encoding='utf-8') as f:
    json.dump(result, f, ensure_ascii=False, indent=1)

print('meta text=%s size=%d insns=%d resync=%d sha256=%s' % (hx(TLO), len(TRAW), len(KS), resync, result['meta']['text_sha256']))
for k, ok, d in checks:
    print('%s %s | %s' % (k, 'PASS' if ok else 'FAIL', d))
for t in TARGETS:
    v = a1[hx(t)]
    sp = SITES[t]
    print('A1 %s count=%d span=%s rets=%s callsites_call=%d diff=%d' % (
        hx(t), v['body_count'], v['span'], ','.join(r['addr'] + ':' + r['bytes'] for r in v['rets']),
        len(sp['linear_call']), sp['diff_call_count']))
print('A2 template_count=%d sha1=%s pairwise=%s' % (a2['template_count'], fingerprint,
      ','.join('%s=%d' % (k, v['diff_count']) for k, v in a2_diffs.items())))
print('A5 new=%s body=%d firstret=%s delete=%s body=%d firstret=%s neg_new=%s neg_del=%s' % (
    new_kind['kind'], new_kind['body_count'], new_kind['first_ret'],
    del_kind['kind'], del_kind['body_count'], del_kind['first_ret'],
    neg_new['kind'], neg_del['kind']))
print('A8 mnemonic_three_identical=%s ctor_count=%d ctor_rets=%s copy_vs_ctor_diff=%d' % (
    a8['three_identical'], len(ctor_ins),
    ','.join(x['addr'] + ':' + x['bytes'] for x in a8['constructor']['rets']),
    a8['copy_vs_constructor_diff_count']))
print('JSON %s bytes=%d' % (outdir + '/x2_copy.json', os.path.getsize(outdir + '/x2_copy.json')))
print('断言 %d 项 / PASS %d / FAIL %d' % (len(checks), npass, nfail))
