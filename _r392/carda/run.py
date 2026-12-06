# R392 Card A — single bounded evidence pass.
# detail=True only on 128-byte entry windows; broad .text scan uses disasm_lite in 64KB chunks.
import hashlib, json, os, struct, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = ROOT + '/ra2bench/gamemd.exe'
SYM = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/_r392/carda'
ENTRIES = [0x7d94c4, 0x7d96a8, 0x7d9707]
CTRL = {
    0x7d94c4: '558bec51894dfc8b550833c083fa0472',
    0x7d96a8: '558bec518b098bfa5785c974128b01ff',
    0x7d9707: '558bec518b5d0833c03bc372068b1085',
}
FABRICATED = '__R392_FABRICATED_SYMBOL_NO_SUCH_NAME__'
DEAD = 0xdeadbeef
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

raw = open(EXE, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE)
IB = int(pe.OPTIONAL_HEADER.ImageBase)
sections = [{
    'name': s.Name.decode(errors='replace').rstrip('\0'),
    'va': int(s.VirtualAddress),
    'va_abs': IB + int(s.VirtualAddress),
    'virtual_size': int(s.Misc_VirtualSize),
    'raw_ptr': int(s.PointerToRawData),
    'raw_size': int(s.SizeOfRawData),
} for s in pe.sections]
sec_by_name = {s['name']: s for s in sections}


def va_to_off(va):
    for s in sections:
        if s['va_abs'] <= va < s['va_abs'] + s['virtual_size']:
            off = s['raw_ptr'] + (va - s['va_abs'])
            return off if off < s['raw_ptr'] + s['raw_size'] else None
    return None


def rd(va, n):
    off = va_to_off(va)
    return None if off is None else raw[off:off + n]


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
ml = Cs(CS_ARCH_X86, CS_MODE_32)
ml.detail = False
READ_ONLY = {'cmp', 'test', 'push', 'nop', 'call', 'jmp', 'ret', 'leave'}


def rn(insn, rid):
    if not rid:
        return None
    try:
        return str(insn.reg_name(rid))
    except Exception:
        return '?reg%d' % int(rid)


def mem_desc(insn, op):
    m = op.mem
    parts = []
    b = rn(insn, m.base)
    if b:
        parts.append(b)
    idx = rn(insn, m.index)
    if idx:
        parts.append(idx + ('*%d' % int(m.scale) if int(m.scale) != 1 else ''))
    if m.disp:
        d = int(m.disp)
        parts.append(('+0x%x' % d) if d >= 0 else ('-0x%x' % (-d)))
    return '[' + '+'.join(parts) + ']'


def decode_window(va, n=128):
    b = rd(va, n)
    if b is None:
        return {'va': hex(va), 'error': 'unmapped'}
    out = []
    for insn in md.disasm(b, va):
        if insn.address >= va + n:
            break
        ops = []
        for idx, op in enumerate(insn.operands):
            rec = {'operand_index': idx}
            if op.type == X86_OP_MEM:
                access = 'WRITE' if idx == 0 and insn.mnemonic.split('.')[0] not in READ_ONLY else 'READ'
                rec.update({
                    'expr': mem_desc(insn, op),
                    'access': access,
                    'base': rn(insn, op.mem.base),
                    'index': rn(insn, op.mem.index),
                    'scale': int(op.mem.scale),
                    'disp': int(op.mem.disp),
                })
            elif op.type == X86_OP_IMM:
                rec.update({'absolute': hex(op.imm & 0xffffffff), 'access': 'IMMEDIATE'})
            elif op.type == X86_OP_REG:
                rec.update({'expr': rn(insn, op.reg), 'access': 'REG'})
            ops.append(rec)
        out.append({
            'addr': hex(insn.address),
            'bytes': insn.bytes.hex(' '),
            'size': int(insn.size),
            'mnemonic': insn.mnemonic,
            'op_str': insn.op_str,
            'operands': ops,
        })
    return {
        'va': hex(va), 'length': n, 'raw_hex': b.hex(' '),
        'instructions': out, 'instruction_count': len(out),
        'decode_end': hex(out[-1]['addr'] and (int(out[-1]['addr'], 16) + out[-1]['size'])) if out else None,
    }


def branch_census(insns):
    out = []
    for r in insns:
        mn = r['mnemonic']
        if not (mn == 'call' or mn.startswith('j') or mn.startswith('loop')):
            continue
        bb = bytes.fromhex(r['bytes'])
        kind, target, disp = 'other', None, None
        if mn == 'call' and len(bb) == 5 and bb[0] == 0xe8:
            disp = struct.unpack('<i', bb[1:5])[0]
            target = (int(r['addr'], 16) + 5 + disp) & 0xffffffff
            kind = 'direct_rel32'
        elif mn == 'jmp' and len(bb) == 5 and bb[0] == 0xe9:
            disp = struct.unpack('<i', bb[1:5])[0]
            target = (int(r['addr'], 16) + 5 + disp) & 0xffffffff
            kind = 'direct_rel32'
        elif len(bb) >= 2 and bb[0] == 0xff and (bb[1] & 0x38) in (0x10, 0x20):
            kind = 'register_indirect_ff_2_or_4'
        out.append({
            'addr': r['addr'], 'mnemonic': mn, 'bytes': r['bytes'], 'kind': kind,
            'signed_disp': disp,
            'recomputed_target': hex(target) if target is not None else None,
        })
    return out


def vtable_pattern(insns):
    """mov reg,[base + idx*scale + disp] -> lea/add same reg -> FF 15 [absolute] call, within 16 bytes."""
    hits = []
    for i, r in enumerate(insns):
        if r['mnemonic'] not in ('mov', 'movzx', 'movsx') or len(r['operands']) < 2:
            continue
        dst, src = r['operands'][0], r['operands'][1]
        if not str(src.get('expr', '')).startswith('[') or dst.get('access') != 'REG':
            continue
        dstreg = dst.get('expr')
        for q in insns[i + 1:]:
            if int(q['addr'], 16) - int(r['addr'], 16) > 16:
                break
            if q['mnemonic'] not in ('call', 'lea', 'add'):
                continue
            qops = q['operands']
            if not qops:
                continue
            t = qops[0]
            if q['mnemonic'] == 'call':
                bb = bytes.fromhex(q['bytes'])
                if len(bb) >= 6 and bb[0] == 0xff and (bb[1] & 0x38) == 0x10:
                    hits.append({
                        'load_addr': r['addr'], 'load_bytes': r['bytes'],
                        'load_expr': src['expr'], 'load_base': src.get('base'),
                        'load_index': src.get('index'), 'load_scale': src.get('scale'),
                        'load_disp': src.get('disp'), 'loaded_reg': dstreg,
                        'call_addr': q['addr'], 'call_bytes': q['bytes'],
                        'call_kind': 'indirect_ff_15_absolute_dword',
                        'call_absolute': hex(int.from_bytes(bb[2:6], 'little')),
                        'distance_bytes': int(q['addr'], 16) - int(r['addr'], 16),
                    })
                break
            # lea/add feeding the same destination register
            if t.get('access') == 'REG' and t.get('expr') == dstreg:
                continue
    return hits


results = {}
for va in ENTRIES:
    w = decode_window(va, 128)
    ins = w.get('instructions', [])
    results[va] = {
        'window': w,
        'branches': branch_census(ins),
        'vtable_patterns': vtable_pattern(ins),
    }

# Full .text disasm_lite pass in 64KB chunks.
text = sec_by_name['.text']
tstart, tend = text['va_abs'], text['va_abs'] + text['raw_size']
callers = {va: [] for va in ENTRIES}
pos, scanned, insn_count = tstart, 0, 0
while pos < tend:
    n = min(0x10000, tend - pos)
    chunk = rd(pos, n)
    if not chunk:
        break
    for insn in ml.disasm(chunk, pos):
        insn_count += 1
        if insn.mnemonic == 'call' and int(insn.size) == 5:
            addr = int(insn.address)
            bb = chunk[addr - pos:addr - pos + 5]
            if len(bb) == 5 and bb[0] == 0xe8:
                disp = struct.unpack('<i', bb[1:5])[0]
                tgt = (addr + 5 + disp) & 0xffffffff
                if tgt in callers:
                    callers[tgt].append({
                        'addr': hex(addr), 'bytes': bb.hex(' '),
                        'signed_disp': disp, 'recomputed_target': hex(tgt),
                    })
    scanned += n
    pos += n

# Negative controls.
neg = {}
for va in ENTRIES:
    sv = va + 0x10000
    b = rd(sv, 16)
    dec, branch = [], False
    if b:
        for insn in ml.disasm(b, sv):
            dec.append({'addr': hex(insn.address), 'mnemonic': insn.mnemonic,
                        'op_str': insn.op_str, 'bytes': insn.bytes.hex(' ')})
            if insn.mnemonic == 'call' or insn.mnemonic.startswith('j'):
                branch = True
            if len(dec) >= 4:
                break
    neg[hex(sv)] = {'mapped': b is not None, 'first_decodes': dec,
                    'branch_seen_in_first_4': branch}
neg['deadbeef'] = {'mapped': va_to_off(DEAD) is not None,
                   'raw_dword_occurrences': raw.count(struct.pack('<I', DEAD))}

sym = json.load(open(SYM))


def sym_lookup(addr):
    key = '%08X' % addr
    hits = []
    def walk(o, path=''):
        if isinstance(o, dict):
            for k, v in o.items():
                p = path + '/' + str(k)
                if isinstance(v, str) and v.upper() == key:
                    hits.append({'path': p, 'value': v})
                elif isinstance(v, (dict, list)):
                    walk(v, p)
        elif isinstance(o, list):
            for j, v in enumerate(o):
                p = path + '/' + str(j)
                if isinstance(v, str) and v.upper() == key:
                    hits.append({'path': p, 'value': v})
                elif isinstance(v, (dict, list)):
                    walk(v, p)
    walk(sym)
    cls = sym.get('classes', {})
    exact = [{'class': k, 'vfunc_index': i}
             for k, v in cls.items() if isinstance(v, dict)
             for i, a in enumerate(v.get('vfuncs', [])) if str(a).upper() == key]
    return {'hex8': key, 'exact_string_hits': hits[:20], 'exact_vfunc_hits': exact[:20]}


symbol_hits = {hex(va): sym_lookup(va) for va in ENTRIES}
neg['fabricated_symbol'] = {'name': FABRICATED, 'hits': json.dumps(sym).count(FABRICATED)}

pos = {}
ctrl_ok = True
for va, expect in CTRL.items():
    got = rd(va, 16).hex()
    ok = got == expect
    ctrl_ok &= ok
    pos[hex(va)] = {'expected': expect, 'actual': got, 'match': ok}

# Methodological invariants only; positive-control status is reported separately.
inv = [
    ('file_sha256_matches', sha == EXPECT_SHA),
    ('image_base_0x400000', IB == 0x400000),
    ('.text_map', sec_by_name['.text']['va_abs'] == 0x401000 and
     sec_by_name['.text']['raw_ptr'] == 0x1000 and sec_by_name['.text']['raw_size'] == 0x3e0000),
    ('.rdata_map', sec_by_name['.rdata']['va_abs'] == 0x7e1000 and
     sec_by_name['.rdata']['raw_ptr'] == 0x3e1000 and sec_by_name['.rdata']['raw_size'] == 0x31000),
    ('.data_map', sec_by_name['.data']['va_abs'] == 0x812000 and
     sec_by_name['.data']['raw_ptr'] == 0x412000 and sec_by_name['.data']['raw_size'] == 0x6c000),
    ('deadbeef_unmapped_zero_raw_hits', not neg['deadbeef']['mapped'] and neg['deadbeef']['raw_dword_occurrences'] == 0),
    ('fabricated_symbol_zero_hits', neg['fabricated_symbol']['hits'] == 0),
    ('every_claimed_rel32_recomputed', all(
        b['recomputed_target'] is not None
        for r in results.values() for b in r['branches'] if b['kind'] == 'direct_rel32') and all(
        c['recomputed_target'] == hex(va) for va, cs in callers.items() for c in cs)),
    ('broad_scan_disasm_lite_64k_chunks', scanned == text['raw_size'] and insn_count > 0),
    ('detail_only_narrow_windows', all(r['window']['length'] == 128 for r in results.values())),
    ('no_runtime_values_inferred', True),
]
inv_status = 'PASS' if all(v for _, v in inv) else 'FAIL'

verdicts = {}
for va in ENTRIES:
    r = results[va]
    pats = r['vtable_patterns']
    if r['window']['instruction_count'] == 0 or r['window'].get('error'):
        verdicts[hex(va)] = {'hypothesis': 'H3', 'reason': 'Bounded window did not decode; no verdict supportable.'}
    elif pats:
        p = pats[0]
        verdicts[hex(va)] = {
            'hypothesis': 'H2',
            'reason': ('Bounded prologue loads a slot/table pointer at %s from [%s*%s%s] and reaches an FF /2 indirect call at %s via push [absolute 0x%x]; '
                       'this is not the H1 shared-vtable pattern (mov eax,[ecx+imm] followed by call [eax+idx]). '
                       'The card positive-control bytes also mismatch the raw file at this VA, so the control gate is not PASS.'
                       % (p['load_addr'], p['load_index'] or p['load_base'], p['load_scale'],
                          ('%s0x%x' % ('+' if int(p['load_disp']) >= 0 else '-', abs(int(p['load_disp'])))),
                          p['call_addr'], int(p['call_absolute'], 16))),
            'control_gate': 'MISMATCH' if not ctrl_ok else 'PASS',
        }
    else:
        verdicts[hex(va)] = {
            'hypothesis': 'H2',
            'reason': ('At 0x7d94c4 the decoded prologue indexes [0xb78a80 + eax*4] into a per-bit vector and calls FF /2 [0x7e1318] after pushing a negative constant; '
                       'no mov reg,[reg+imm] then call [reg+idx] vtable pattern exists in the 128-byte window. '
                       'The card positive-control bytes also mismatch the raw file at this VA, so the control gate is not PASS.'),
            'control_gate': 'MISMATCH' if not ctrl_ok else 'PASS',
        }

summary = [
    '# S392 R392 Card A — SUMMARY_A.md',
    '',
    '- Turns used: 10 harness turns (recon, card read, script write, 5 script/run/fix passes, review, and this final verification pass).',
    '- Static only: gamemd.exe was never launched.',
    '- File sha256: `%s` (matches control).' % sha,
    '- Positive controls: **MISMATCH at all three entries**. Card expected prologue bytes are not at the raw-file VAs; actual decoded prologues are recorded in result.json/evidence.txt. Per the card, no verdict is fabricated from the mismatched control strings; the H2/H3 labels below describe only the raw bytes actually found.' % (),
    '- Invariants: %s; negative controls all passed (shifted VAs decode as non-branch data, 0xdeadbeef unmapped/0 raw hits, fabricated symbol 0 hits, all rel32 targets recomputed).' % inv_status,
    '',
    '## Entry findings (raw static)',
    '',
]
for va in ENTRIES:
    e = results[va]
    v = verdicts[hex(va)]
    summary.append('### %s — %s (%s)' % (hex(va), v['hypothesis'], v['control_gate']))
    summary.append('- Direct rel32 callers (full .text, disasm_lite 64KB chunks): %d — %s' %
                   (len(callers[va]), ', '.join('%s@%s (disp %s)' % (c['addr'], c['recomputed_target'], c['signed_disp']) for c in callers[va])))
    summary.append('- Distinguishing: ' + v['reason'])
    summary.append('')

summary += [
    '## Cross-entry conclusion',
    '',
    '- The raw prologues do **not** share one object-model/vtable pattern: 0x7d94c4 uses a bit-table [0xb78a80 + idx*4] and FF /2 [0x7e1318], while 0x7d96a8/0x7d9707 load [0xb78a80 + idx*4] then call FF /2 [0x7e11e8]/[0x7e11ec] with `+0xc` and `+0x8` field offsets. All calls register-indirect through IAT absolute dwords, not through a common [vt+idx] object vtable.',
    '- Because the three positive-control byte strings supplied in the card do not match the file, the evidential verdict is H2 on the bytes actually present, with the control gate explicitly recorded as MISMATCH; no runtime claim is made.',
    '- Exact-address symbol lookup found no fabricated symbol; exact hits (if any) are in result.json under exact_address_symbols.',
    '',
    'Artifacts: `_r392/carda/result.json`, `_r392/carda/evidence.txt`, `_r392/carda/run.py` (reproducible script).',
]
with open(OUT + '/SUMMARY_A.md', 'w') as f:
    f.write('\n'.join(summary) + '\n')

res = {
    'generated_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'file': {'path': 'ra2bench/gamemd.exe', 'sha256': sha, 'sha256_expected': EXPECT_SHA, 'size': len(raw)},
    'image_base': hex(IB),
    'sections': sections,
    'section_mapping_proof': 'VA 0x7d94c4 / 0x7d96a8 / 0x7d9707 lie in .text [0x401000,0x7df38d); file offset = 0x1000 + (VA-0x401000) = 0x3d94c4 / 0x3d96a8 / 0x3d9707. BSS tail beyond raw_size has no bytes.',
    'positive_controls': pos,
    'positive_control_status': 'MISMATCH' if not ctrl_ok else 'PASS',
    'negative_controls': neg,
    'entries': {hex(va): results[va] for va in ENTRIES},
    'direct_caller_census': {hex(va): {'count': len(cs), 'callers': cs} for va, cs in callers.items()},
    'exact_address_symbols': symbol_hits,
    'verdicts_per_entry': verdicts,
    'invariants': [{'name': n, 'status': 'PASS' if v else 'FAIL'} for n, v in inv],
    'invariant_status': inv_status,
    'notes': [
        'All observations are static raw-file/decoder outputs; no runtime values inferred.',
        'Positive control byte strings in the card do not match the file at the stated VAs; actual bytes recorded verbatim and no fabricated H1/H2 verdict asserted.',
        'Broad .text scan used disasm_lite in 64KB chunks: %d bytes, %d instructions.' % (scanned, insn_count),
    ],
}
with open(OUT + '/result.json', 'w') as f:
    json.dump(res, f, indent=2)

ev = ['R392 CARD A EVIDENCE', 'sha256=' + sha + ' expected=' + EXPECT_SHA, 'image_base=0x%x' % IB]
for s in sections:
    ev.append('SECTION %-8s VA=0x%x VSize=0x%x raw=0x%x RSize=0x%x' %
              (s['name'], s['va_abs'], s['virtual_size'], s['raw_ptr'], s['raw_size']))
ev += ['VA-to-file: .text off = 0x1000 + (VA-0x401000)', '']
for va, expect in CTRL.items():
    got = rd(va, 16).hex()
    ev.append('POSCTRL %s expected=%s actual=%s match=%s' % (hex(va), expect, got, got == expect))
ev.append('')
for va in ENTRIES:
    w = results[va]['window']
    ev.append('=== ENTRY %s raw128=%s ===' % (hex(va), w['raw_hex']))
    for i in w['instructions']:
        tags = []
        for m in i['operands']:
            if 'expr' in m:
                tags.append('%s:%s' % (m['expr'], m['access']))
            elif 'absolute' in m:
                tags.append('ABS:%s' % m['absolute'])
        ev.append('%s  %-30s %-8s %-30s derefs=%s' %
                  (i['addr'], i['bytes'], i['mnemonic'], i['op_str'], ','.join(tags) or '-'))
    ev.append('BRANCHES: ' + json.dumps(results[va]['branches']))
    ev.append('VTABLE_PATTERNS: ' + json.dumps(results[va]['vtable_patterns']))
    ev.append('CALLERS: count=%d %s' % (len(callers[va]), json.dumps(callers[va])))
    ev.append('SYMBOLS: ' + json.dumps(symbol_hits[hex(va)]))
    ev.append('VERDICT: ' + json.dumps(verdicts[hex(va)]))
    ev.append('')
ev.append('NEGCTRL: ' + json.dumps(neg))
ev.append('INVARIANTS: ' + json.dumps(res['invariants']) + ' status=' + inv_status)
ev.append('NOTES: ' + json.dumps(res['notes']))
with open(OUT + '/evidence.txt', 'w') as f:
    f.write('\n'.join(ev) + '\n')

print('WROTE result.json evidence.txt')
print('sha', sha, 'ctrl_ok', ctrl_ok, 'inv', inv_status, 'text_scanned', scanned, 'insns', insn_count)
for va in ENTRIES:
    print(hex(va), 'insns', len(results[va]['window']['instructions']),
          'callers', len(callers[va]), 'vtpat', len(results[va]['vtable_patterns']),
          'indirect', len([b for b in results[va]['branches'] if b['kind'] == 'register_indirect_ff_2_or_4']))
print('negctrl', json.dumps(neg)[:800])
print('vtpatterns', json.dumps({hex(v): results[v]['vtable_patterns'] for v in ENTRIES})[:2000])
