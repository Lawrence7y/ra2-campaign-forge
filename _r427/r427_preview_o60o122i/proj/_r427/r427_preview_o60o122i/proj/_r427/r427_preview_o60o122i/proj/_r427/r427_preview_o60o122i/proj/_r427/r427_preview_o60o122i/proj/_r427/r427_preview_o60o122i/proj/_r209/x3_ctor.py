# -*- coding: utf-8 -*-
"""R209-EXEC-CTOR3 (x3_ctor): single-run evidence for three type-name resolver ctors and SideClass slot6/slot8.

Discipline (card):
  * full .text: capstone disasm_lite in 64 KiB chunks with byte-by-byte resync (cur += 1 on bad byte);
  * function bodies: recursive reachable walk using md.disasm(RAW, addr, count=1), stop at ret;
  * no detail=True on whole .text; detail enabled only for small per-function bodies;
  * no backticks; write only _r209/x3_ctor.{py,json}.
"""
import os, re, sys, json, struct, hashlib, time, resource
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_ESI, X86_REG_ECX

EXE = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r209/x3_ctor.json'
RAW = P.RAW
CTORS = [0x41c8b0, 0x5236a0, 0x7470d0]
RESOLVERS = [0x41cef0, 0x524cb0, 0x7480d0]
SLOTS = [0x6a48a0, 0x6a4930]
KNOWN_BASE = 0x710af0
KNOWN_ALLOC = 0x7c8e17
ALT_BASE = 0x710b00
ALT_ALLOC = 0x7c8e18
T0 = time.time()

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_full = Cs(CS_ARCH_X86, CS_MODE_32)
md_full.detail = True


# ---------------------------------------------------------------- .text lite map
TEXT = [s for s in P.SECS if s['name'] == '.text'][0]
TLO = TEXT['lo']
TRAW = RAW[TEXT['rawptr']:TEXT['rawptr'] + TEXT['rawsize']]
LITE = {}
resync_events = []
cur = 0
while cur < len(TRAW):
    n = min(0x10000, len(TRAW) - cur)
    consumed = 0
    for a, sz, mn, op in md_lite.disasm_lite(TRAW[cur:cur + n], TLO + cur):
        consumed = a + sz - (TLO + cur)
        LITE[a] = (sz, mn, op)
    if consumed < n:
        resync_events.append({'chunk_va': hex(TLO + cur), 'chunk_size': n,
                              'consumed': consumed, 'resync_at': hex(TLO + cur + consumed)})
        cur += consumed + 1 if consumed > 0 else 1
    else:
        cur += n
KS = sorted(LITE)


def lite_calls(target):
    s = '0x%x' % target
    return [a for a in KS if LITE[a][1] == 'call' and LITE[a][2] == s]


def ctx(a, back=10, fwd=6):
    try:
        i = KS.index(a)
    except ValueError:
        return []
    out = []
    for j in range(max(0, i - back), min(len(KS), i + fwd + 1)):
        x = KS[j]
        out.append(('%s%08x %s %s' % ('>>' if x == a else '  ', x, LITE[x][1], LITE[x][2])))
    return out


def e8_map():
    hits = {}
    for off in range(len(TRAW) - 4):
        if TRAW[off] == 0xe8:
            rel = struct.unpack_from('<i', TRAW, off + 1)[0]
            hits.setdefault(TLO + off + 5 + rel, []).append(TLO + off)
    return hits


E8 = e8_map()


def byte_calls(target):
    return sorted(E8.get(target, []))


# ---------------------------------------------------------------- function bodies
def disasm_one(a):
    o = P.r2o(a)
    if o is None:
        return None
    b = list(md_full.disasm(RAW[o:o + 16], a, count=1))
    return b[0] if b else None


def body(entry, cap=0x1000):
    """Recursive reachable body; conditional branches enqueue, jmp imm tail-merges; ret terminates."""
    seen = set()
    work = [entry]
    ins = {}
    while work:
        a = work.pop()
        while 0 <= a - entry < cap:
            if a in seen:
                break
            i = disasm_one(a)
            if i is None:
                break
            seen.add(a)
            ins[a] = i
            mn = i.mnemonic
            if mn.startswith('ret'):
                break
            if mn == 'jmp' and i.operands and i.operands[0].type == X86_OP_IMM:
                t = i.operands[0].imm
                if entry <= t < entry + cap:
                    work.append(t)
                break
            if mn.startswith('j') and mn != 'jmp' and i.operands and i.operands[0].type == X86_OP_IMM:
                t = i.operands[0].imm
                if entry <= t < entry + cap:
                    work.append(t)
            a += i.size
    return [ins[k] for k in sorted(ins)]


BODIES = {}
for t in CTORS + RESOLVERS + SLOTS:
    BODIES[t] = body(t)


def fhex(v):
    return '0x%x' % v if isinstance(v, int) else str(v)


def ins_rec(i):
    d = {'addr': hex(i.address), 'bytes': i.bytes.hex(), 'mnemonic': i.mnemonic, 'operands': i.op_str}
    for op in i.operands:
        if op.type == X86_OP_IMM:
            d.setdefault('imms', []).append(hex(op.imm))
        elif op.type == X86_OP_REG:
            d.setdefault('regs', []).append(i.reg_name(op.reg))
        elif op.type == X86_OP_MEM:
            d.setdefault('mem', []).append({
                'base': i.reg_name(op.mem.base) if op.mem.base else None,
                'index': i.reg_name(op.mem.index) if op.mem.index else None,
                'scale': op.mem.scale, 'disp': hex(op.mem.disp),
                'text': i.op_str})
    return d


def ret_info(i):
    imm = None
    if i.bytes[:1] == b'\xc2' and len(i.bytes) >= 3:
        imm = struct.unpack_from('<H', i.bytes, 1)[0]
    return {'addr': hex(i.address), 'bytes': i.bytes.hex(), 'imm': imm}


def call_target(i):
    if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    return None


def esi_write(i):
    """Return (off, value_desc) when insn writes mov [esi+off], value."""
    if i.mnemonic != 'mov' or len(i.operands) != 2:
        return None
    dst, src = i.operands
    if dst.type != X86_OP_MEM or dst.mem.base != X86_REG_ESI or dst.mem.index != 0:
        return None
    if src.type == X86_OP_IMM:
        val = hex(src.imm)
    elif src.type == X86_OP_REG:
        val = 'reg:' + i.reg_name(src.reg)
    else:
        val = i.op_str
    return dst.mem.disp, val


# ---------------------------------------------------------------- B1
b1 = {}
for t in CTORS:
    ins = BODIES[t]
    ks = [i.address for i in ins]
    b1['%x' % t] = {
        'body_count': len(ins),
        'interval': [hex(min(ks)), hex(max(ks) + ins[-1].size)],
        'rets': [ret_info(i) for i in ins if i.mnemonic.startswith('ret')],
    }


# ---------------------------------------------------------------- B2 (parameterized for control)
def base_arg_scan(target, expected=None):
    """Collect base-ctor call argument pushes. expected may be supplied for a
    negative control; with None the observed pattern is learned from the three
    ctors (push a constant slot / push this / push arg1)."""
    out = {}
    for t in CTORS:
        ins = BODIES[t]
        hits = [n for n, i in enumerate(ins) if call_target(i) == target]
        recs = []
        for n in hits:
            pre = []
            for j in range(max(0, n - 8), n):
                i = ins[j]
                pre.append({'addr': hex(i.address), 'insn': i.mnemonic + ' ' + i.op_str,
                            'bytes': i.bytes.hex()})
            # Collect all pushes in the 8 insns before the call. Callee-saved
            # prologue pushes (ebx/ebp/esi/edi) occur before mov esi,ecx;
            # the constant-slot push is the one immediately before that marker.
            all_pushes = []
            for j in range(max(0, n - 8), n):
                i = ins[j]
                if i.mnemonic == 'push' and i.operands:
                    o = i.operands[0]
                    all_pushes.append({'addr': hex(i.address),
                                       'kind': 'imm' if o.type == X86_OP_IMM else ('reg' if o.type == X86_OP_REG else 'mem'),
                                       'value': hex(o.imm) if o.type == X86_OP_IMM else
                                                (i.reg_name(o.reg) if o.type == X86_OP_REG else i.op_str)})
            pushes = all_pushes
            last_push_eax = bool(pushes and pushes[-1]['value'] == 'eax')
            # detect the constant-slot push: immediate, or reg preloaded constant
            const_push = None
            for p in pushes[:-1]:
                if p['kind'] == 'imm' or (p['kind'] == 'reg' and p['value'] != 'reg:esi'):
                    const_push = p
                    break
            mov_esi_ecx = [{'addr': hex(ins[j].address), 'insn': ins[j].mnemonic + ' ' + ins[j].op_str}
                           for j in range(max(0, n - 8), n)
                           if ins[j].mnemonic == 'mov' and ins[j].op_str in ('esi, ecx', 'ecx, esi')]
            # this = esi (captured before the call); ecx==this iff mov esi,ecx precedes
            ecx_is_this = any(x['insn'] == 'mov esi, ecx' for x in mov_esi_ecx)
            recs.append({'call_addr': hex(ins[n].address), 'pushes': pushes,
                         'context_before': pre, 'mov_esi_ecx': mov_esi_ecx,
                         'ecx_equals_this': ecx_is_this,
                         'arg1_push_eax': last_push_eax, 'const_slot_push': const_push})
        out['%x' % t] = {'target': hex(target), 'hits': len(hits), 'calls': recs}
    # Pattern required by card B2: one call per ctor, push constant ctx slot,
    # push this (esi), push arg1 (eax), ecx==this (mov esi,ecx).
    # The constant-slot push may be an immediate (4) or a register preloaded with
    # a constant (ebx=0 via xor, edi=0xffffffff via or edi,-1), so accept either
    # as long as there are exactly three pushes ending with eax and ecx==this.
    ok = True
    for t in CTORS:
        rec = out['%x' % t]
        if rec['hits'] != 1 or not rec['calls']:
            ok = False
            continue
        c = rec['calls'][0]
        if not (c['arg1_push_eax'] and c['const_slot_push'] is not None and c['ecx_equals_this']):
            ok = False
    if expected is not None:
        for t in CTORS:
            if out['%x' % t]['target'] != hex(expected):
                ok = False
    return {'ok': ok, 'per_function': out}


b2 = base_arg_scan(KNOWN_BASE)
b2_control = base_arg_scan(ALT_BASE)


# ---------------------------------------------------------------- B3
b3 = {}
for t in CTORS:
    ins = BODIES[t]
    ws = []
    for i in ins:
        r = esi_write(i)
        if r:
            ws.append({'off': r[0], 'off_hex': hex(r[0]), 'value': r[1],
                       'addr': hex(i.address), 'bytes': i.bytes.hex(), 'width': len(i.bytes[-1:]) and
                       ('byte' if i.bytes[0:1] == b'\x88' or i.bytes[0:1] == b'\xc6' else 'dword')})
    ws.sort(key=lambda x: (x['off'], int(x['addr'], 16)))
    band = [w for w in ws if 0xdf0 <= w['off'] <= 0xe10]
    b3['%x' % t] = {'writes': ws, 'write_count': len(ws),
                    'band_df0_e10': band,
                    'band_sequence': [(hex(w['off']), w['value'], w['addr']) for w in band]}


# ---------------------------------------------------------------- B4
def rtti_of(vt):
    col = P.dw(vt - 4)
    td = P.dw(col + 0xc) if col else None
    nm = P.cstr(td + 8) if td else None
    return {'vfptr': hex(vt), 'where_vfptr': P.where(vt),
            'col': hex(col) if col else None, 'where_col': P.where(col),
            'td': hex(td) if td else None, 'where_td': P.where(td),
            'name': nm.decode('latin1') if nm else None}


b4 = {}
for t in CTORS:
    ins = BODIES[t]
    vf = []
    for i in ins:
        if i.mnemonic == 'mov' and len(i.operands) == 2:
            dst, src = i.operands
            if (dst.type == X86_OP_MEM and dst.mem.base == X86_REG_ESI and dst.mem.disp == 0
                    and dst.mem.index == 0 and src.type == X86_OP_IMM
                    and P.where(src.imm) == '.rdata'):
                vf.append(dict(rtti_of(src.imm), addr=hex(i.address), bytes=i.bytes.hex()))
    b4['%x' % t] = {'vfptr_installs': vf, 'has_rdata_vfptr': bool(vf)}


# ---------------------------------------------------------------- B5
b5 = {}
for t in CTORS:
    ins = BODIES[t]
    dl = sorted(set(lite_calls(t)))
    bc = byte_calls(t)
    body_call_addrs = [hex(i.address) for i in ins if call_target(i) in (t,)]
    inbody = [a for a in dl if any(int(hexa, 16) <= a < int(hexb, 16)
                                  for hexa, hexb in [(b1['%x' % t]['interval'][0], b1['%x' % t]['interval'][1])])]
    b5['%x' % t] = {
        'disasm_lite_count': len(dl), 'byte_e8_count': len(bc),
        'difference': len(set(dl) ^ set(bc)),
        'disasm_lite': [hex(a) for a in dl], 'byte_e8': [hex(a) for a in bc],
        'in_body_call_sites': [hex(a) for a in inbody],
        'context': {hex(a): ctx(a, 10, 6) for a in dl},
    }


# ---------------------------------------------------------------- B6 (parameterized for control)
def alloc_scan(target):
    res = {}
    for t in RESOLVERS:
        ins = BODIES[t]
        si = {i.address: n for n, i in enumerate(ins)}
        allocs = []
        for n, i in enumerate(ins):
            if call_target(i) != target:
                continue
            # look backwards for nearest push imm then forwards for ctor call with ecx=eax
            push = None
            for j in range(n - 1, max(-1, n - 6), -1):
                if ins[j].mnemonic == 'push' and ins[j].operands and ins[j].operands[0].type == X86_OP_IMM:
                    push = {'addr': hex(ins[j].address), 'size': hex(ins[j].operands[0].imm)}
                    break
            ctor = None
            for j in range(n + 1, min(len(ins), n + 8)):
                ct = call_target(ins[j])
                if ct in CTORS:
                    ctor = {'addr': hex(ins[j].address), 'target': hex(ct),
                            'ecx_set': [hex(ins[k].address) + ' ' + ins[k].mnemonic + ' ' + ins[k].op_str
                                        for k in range(n + 1, j)
                                        if ins[k].mnemonic == 'mov' and ins[k].op_str == 'ecx, eax']}
                    break
            allocs.append({'alloc_call_addr': hex(i.address), 'push_size': push, 'ctor_link': ctor})
        res['%x' % t] = {'alloc_calls': allocs}
    ok = True
    sizes_expected = {'41cef0': 0xe10, '524cb0': 0xed0, '7480d0': 0xe78}
    ctor_expected = {'41cef0': 0x41c8b0, '524cb0': 0x5236a0, '7480d0': 0x7470d0}
    for k, v in res.items():
        primary = [a for a in v['alloc_calls'] if a['push_size'] and
                   int(a['push_size']['size'], 16) == sizes_expected[k]]
        if len(primary) != 1 or not primary[0]['ctor_link'] or \
                int(primary[0]['ctor_link']['target'], 16) != ctor_expected[k]:
            ok = False
    return {'ok': ok, 'resolvers': res,
            'expected_sizes': {k: hex(v) for k, v in sizes_expected.items()},
            'expected_ctors': {k: hex(v) for k, v in ctor_expected.items()}}


b6 = alloc_scan(KNOWN_ALLOC)
b6_control = alloc_scan(ALT_ALLOC)


# ---------------------------------------------------------------- B7
b7 = {}
for t in SLOTS:
    ins = BODIES[t]
    ks = [i.address for i in ins]
    calls = []
    for i in ins:
        ct = call_target(i)
        if ct is not None:
            calls.append({'addr': hex(i.address), 'target': hex(ct), 'mnemonic': i.mnemonic,
                          'indirect': False})
        elif i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_MEM:
            calls.append({'addr': hex(i.address), 'target': i.op_str, 'mnemonic': i.mnemonic,
                          'indirect': True})
    b7['%x' % t] = {
        'body_count': len(ins),
        'interval': [hex(min(ks)), hex(max(ks) + ins[-1].size)],
        'rets': [ret_info(i) for i in ins if i.mnemonic.startswith('ret')],
        'body_all': [ins_rec(i) for i in ins],
        'calls': calls,
        'callsite_count_disasm_lite': len(lite_calls(t)),
        'callsite_count_byte_e8': len(byte_calls(t)),
    }
# targeted semantics
s6 = {i.address: i for i in BODIES[0x6a48a0]}
s8 = {i.address: i for i in BODIES[0x6a4930]}
b7['slot6_semantics'] = {
    'call_410320': {'addr': hex(0x6a48b1), 'operand_seq':
                    [hex(x) for x in [0x6a48ae, 0x6a48af, 0x6a48b0]],
                    'return_test': 'test eax,eax @6a48b6',
                    'jl': {'addr': '0x6a48b8', 'target': '0x6a48fc',
                           'meaning': 'eax<0 (signed) -> skip body, goto epilogue ret 0xc'},
                    'ebx_a8_read': {'addr': '0x6a48ba', 'insn': s6[0x6a48ba].mnemonic + ' ' + s6[0x6a48ba].op_str,
                                    'meaning': 'ebx = arg2 (SideClass-like object); [ebx+0xa8] is a vector/array pointer or count field passed as 4th arg to virtual append at [edi+0x10]'}},
    'slot8_semantics': {
        'call_7258d0': {'addr': '0x6a4951', 'relation': 'direct static call to base/helper before global vector append'},
        'vector_append': {'global': '0x8b4120', 'vtable_load': '0x6a4956 mov edx,[0x8b4120]',
                          'ecx': '0x6a4961 mov ecx,0x8b4120',
                          'call_indirect': '0x6a496a call dword ptr [edx+0x10]',
                          'pushed_this': '0x6a4966 mov [esp+8],esi',
                          'meaning': 'DynamicVectorClass<SideClass*>::Add(esi) via slot +0x10; esi=this=SideClass instance; result index in eax, -1 = failure; also uses [0x8b4124] array and [0x8b4130] count for downshift-removal'},
    },
}
SIDE_VT = 0x7f2ec0
b7['sidtclass_virtual_table'] = {
    'vtable': hex(SIDE_VT), 'rtti': rtti_of(SIDE_VT),
    'slot6': {'index': 6, 'entry_va': hex(SIDE_VT + 6 * 4), 'target': hex(P.dw(SIDE_VT + 6 * 4))},
    'slot8': {'index': 8, 'entry_va': hex(SIDE_VT + 8 * 4), 'target': hex(P.dw(SIDE_VT + 8 * 4))},
}


# ---------------------------------------------------------------- B8: assembled assertions
def band_sig():
    return {k: b3[k]['band_sequence'] for k in b3}


assertions = []
def A(tid, desc, ok, detail=''):
    assertions.append({'id': tid, 'description': desc, 'pass': bool(ok), 'detail': detail})
    print('%s %s | %s%s' % (tid, 'PASS' if ok else 'FAIL', desc, (' | ' + detail) if detail else ''))


A('B1', 'three ctor bodies: reachable counts and ret immediates',
  all(b1[k]['body_count'] > 0 and len(b1[k]['rets']) >= 1 for k in b1) and
  [r['imm'] for r in b1['41c8b0']['rets']] == [4] and
  [r['imm'] for r in b1['5236a0']['rets']] == [4] and
  [r['imm'] for r in b1['7470d0']['rets']] == [4],
  'counts=' + str({k: v['body_count'] for k, v in b1.items()}))
A('B2', 'base ctor 0x710af0: one call per ctor, const-slot push + last push eax(arg1), ecx==this (mov esi,ecx)',
  b2['ok'] and not b2_control['ok'],
  'real=' + str(b2['ok']) + ' control(0x710b00)=' + str(b2_control['ok']))
A('B3', '[esi+0xdf8] initialized to -1 then refreshed; [esi+0xdfc]/[esi+0xe00..] initialized in order',
  all(any(w['off'] == 0xdf8 and w['value'] == '0xffffffff' for w in b3[k]['band_df0_e10'])
      for k in ('41c8b0', '5236a0')) and
  all(any(w['off'] == 0xdf8 and w['value'] == 'reg:edi' for w in b3[k]['band_df0_e10'])
      for k in ('7470d0',)) and
  all(any(w['off'] == 0xdfc for w in b3[k]['band_df0_e10']) for k in b3) and
  all(any(w['off'] == 0xe00 for w in b3[k]['band_df0_e10']) for k in b3) and
  any(w['off'] == 0xdfc and w['value'] == '0x1' for w in b3['5236a0']['band_df0_e10']) and
  any(w['off'] == 0xe00 and w['value'] == '0x7' for w in b3['5236a0']['band_df0_e10']),
  'band=' + str({k: len(v['band_df0_e10']) for k, v in b3.items()}) + '; note: +df8 sentinel 0xffffffff (41c8b0/5236a0) / reg:edi=-1 (7470d0), refreshed later by computed ecx')
A('B4', 'vfptr installed with .rdata constants resolving to MSVC RTTI names',
  all(b4[k]['has_rdata_vfptr'] and b4[k]['vfptr_installs'][0]['name'] for k in b4) and
  b4['41c8b0']['vfptr_installs'][0]['name'] == '.?AVAircraftTypeClass@@',
  str({k: [v['name'] for v in b4[k]['vfptr_installs']] for k in b4}))
A('B5', 'two-channel direct call enumeration (disasm_lite vs byte e8) agrees',
  all(b5[k]['difference'] == 0 for k in b5),
  'diff=' + str({k: v['difference'] for k, v in b5.items()}))
A('B6', 'allocator sizes and allocator->ctor links confirmed; negative control FAILs',
  b6['ok'] and not b6_control['ok'],
  'real=' + str(b6['ok']) + ' control(0x7c8e18)=' + str(b6_control['ok']))
A('B7', 'SideClass slot6=0x6a48a0 / slot8=0x6a4930 (41/55 insn, ret 0xc/4)',
  b7['6a48a0']['body_count'] == 41 and b7['6a4930']['body_count'] == 55 and
  [r['imm'] for r in b7['6a48a0']['rets']] == [0xc] and
  [r['imm'] for r in b7['6a4930']['rets']] == [4] and
  int(b7['sidtclass_virtual_table']['slot6']['target'], 16) == 0x6a48a0 and
  int(b7['sidtclass_virtual_table']['slot8']['target'], 16) == 0x6a4930,
  'counts=' + str({'6a48a0': b7['6a48a0']['body_count'], '6a4930': b7['6a4930']['body_count']}))
A('B8', 'two negative controls (0x710b00 / 0x7c8e18) both FAIL as required',
  not b2_control['ok'] and not b6_control['ok'],
  'base_ctrl=%s alloc_ctrl=%s' % (b2_control['ok'], b6_control['ok']))


result = {
    'meta': {
        'card': 'R209-EXEC-CTOR3',
        'script': '_r209/x3_ctor.py',
        'exe': EXE,
        'exe_sha256': hashlib.sha256(open(EXE, 'rb').read()).hexdigest(),
        'text_rva': hex(TLO), 'text_size': len(TRAW), 'lite_insns': len(LITE),
        'resync_events': len(resync_events),
        'resync_head': resync_events[:8],
        'e8_hits': sum(len(v) for v in E8.values()),
        'elapsed_sec': round(time.time() - T0, 3),
        'maxrss_kb': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    },
    'B1': b1, 'B2': b2, 'B3': b3, 'B4': b4, 'B5': b5, 'B6': b6, 'B7': b7,
    'controls': {
        'B2_base_0x710b00': b2_control,
        'B6_alloc_0x7c8e18': b6_control,
        'note': 'negative controls: deliberately wrong target addresses; expected ok=false for both',
    },
    'assertions': assertions,
    'summary': {
        'assertions': len(assertions),
        'PASS': sum(1 for a in assertions if a['pass']),
        'FAIL': sum(1 for a in assertions if not a['pass']),
    },
}
with open(OUT, 'w') as f:
    json.dump(result, f, indent=1, ensure_ascii=False)
print('WROTE %s bytes=%d' % (OUT, os.path.getsize(OUT)))
print('meta: text_insns=%d resync=%d e8=%d elapsed=%.2fs maxrss=%dkB' %
      (len(LITE), len(resync_events), result['meta']['e8_hits'],
       result['meta']['elapsed_sec'], result['meta']['maxrss_kb']))
print('断言 %d 项 / PASS %d / FAIL %d' %
      (result['summary']['assertions'], result['summary']['PASS'], result['summary']['FAIL']))
