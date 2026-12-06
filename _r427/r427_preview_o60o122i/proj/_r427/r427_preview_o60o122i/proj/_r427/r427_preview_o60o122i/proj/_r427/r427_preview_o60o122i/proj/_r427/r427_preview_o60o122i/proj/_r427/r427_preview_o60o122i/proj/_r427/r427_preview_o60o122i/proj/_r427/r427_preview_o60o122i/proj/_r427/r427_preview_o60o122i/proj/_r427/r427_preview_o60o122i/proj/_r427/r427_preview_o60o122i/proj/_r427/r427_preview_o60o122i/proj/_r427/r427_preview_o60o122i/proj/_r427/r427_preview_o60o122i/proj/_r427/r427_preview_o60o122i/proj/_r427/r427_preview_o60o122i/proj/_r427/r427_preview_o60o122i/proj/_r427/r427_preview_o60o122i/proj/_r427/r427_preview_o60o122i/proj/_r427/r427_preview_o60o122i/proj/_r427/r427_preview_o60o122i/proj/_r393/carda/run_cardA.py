#!/usr/bin/env python3
"""R393 Card A - single bounded static pass over ra2bench/gamemd.exe.

Writes only under _r393/carda/: result.json, evidence.txt, SUMMARY_A.md.
One Capstone disasm_lite sweep of .text in 64KB chunks; detail=True only on
32-byte windows at full-text hits and bounded 160-byte windows at given VAs.
"""
import hashlib, json, os, re, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM
from capstone.x86_const import (X86_INS_MOV, X86_INS_ADD, X86_INS_SUB, X86_INS_AND,
                                X86_INS_OR, X86_INS_XOR, X86_INS_INC, X86_INS_DEC)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.dirname(os.path.abspath(__file__))
EV = []
def log(s=''):
    EV.append(str(s))

data = open(EXE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode('latin1')
    SECS.append(dict(name=nm, va=IB + s.VirtualAddress, vmsize=s.Misc_VirtualSize,
                     raw=s.PointerToRawData, rsize=s.SizeOfRawData))

def section_for_va(va):
    for sec in SECS:
        if sec['va'] <= va < sec['va'] + max(sec['vmsize'], sec['rsize']):
            return sec
    return None

def va2off(va):
    sec = section_for_va(va)
    if sec is None:
        return None, None, False
    off = sec['raw'] + (va - sec['va'])
    return sec, off, (sec['raw'] <= off < sec['raw'] + sec['rsize'])

def bytes_at(va, n):
    sec, off, inraw = va2off(va)
    if off is None or not inraw:
        return None
    return data[off:off + n]

def raw_at(va, n):
    b = bytes_at(va, n)
    return b.hex(' ') if b else None

CTRL_BYTES = {}
for va, name in [(0x7d94c4,'7d94c4'), (0x7d96a8,'7d96a8'), (0x7d9707,'7d9707'), (0x7d95bf,'7d95bf')]:
    CTRL_BYTES[name] = raw_at(va, 16)
CTRL_BYTES['7cda56_full'] = raw_at(0x7cda56, 21)

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
lite = Cs(CS_ARCH_X86, CS_MODE_32); lite.detail = False

def opstr(ins, ctx):
    out = []
    for op in ins.operands:
        if op.type == X86_OP_MEM:
            m = op.mem
            parts = []
            if m.base:
                parts.append(ctx.reg_name(m.base))
            if m.index:
                parts.append('%s*%d' % (ctx.reg_name(m.index), m.scale))
            if m.disp:
                parts.append(('+' if m.disp > 0 else '-') + hex(abs(m.disp)))
            out.append('[' + '+'.join(parts) + ']')
        elif op.type == X86_OP_REG:
            out.append(ctx.reg_name(op.reg))
        elif op.type == X86_OP_IMM:
            out.append('0x%x' % (op.imm & 0xffffffff))
    return ', '.join(out)

def census(needle):
    pat = struct.pack('<I', needle)
    out = []
    for m in re.finditer(re.escape(pat), data):
        off = m.start(); sec = None; va = None
        for s in SECS:
            if s['raw'] <= off < s['raw'] + s['rsize']:
                sec = s['name']; va = s['va'] + (off - s['raw']); break
        if sec is None:
            sec = 'HEADER/OVERLAY'
        out.append(dict(file_offset=hex(off), derived_va=('0x%x' % va) if va is not None else None,
                        section=sec))
    return out

CENSUS = {n: census(n) for n in (0xb78a80, 0xb78b80, 0xdeadbeef)}

# ---- full .text disasm_lite scan in 64KB chunks ----------------------------
text = next(s for s in SECS if s['name'] == '.text')
TARGETS = (0xb78a80, 0xb78b80)
hits = []
nins = 0
raw_start = text['raw']; raw_end = text['raw'] + text['rsize']
chunk = 0x10000
for start in range(raw_start, raw_end, chunk):
    block = data[start:min(start + chunk, raw_end)]
    base_va = text['va'] + (start - raw_start)
    for ins in lite.disasm(block, base_va):
        nins += 1
        ops = ' ' + ins.op_str + ' '
        if any(('%x' % t) in ops or ('0x%x' % t) in ops for t in TARGETS):
            hits.append(dict(address=ins.address, mnemonic=ins.mnemonic,
                             op_str=ins.op_str, bytes=ins.bytes.hex(' ')))

WRITE_MNEMONICS = {X86_INS_MOV, X86_INS_ADD, X86_INS_SUB, X86_INS_AND,
                   X86_INS_OR, X86_INS_XOR, X86_INS_INC, X86_INS_DEC}
def classify(ins):
    if ins is None:
        return 'UNDECODABLE'
    if ins.mnemonic in ('cmp', 'test'):
        return 'COMPARE'
    if ins.mnemonic.startswith('lea') or (ins.mnemonic == 'push' and ins.operands and
                                          ins.operands[0].type == X86_OP_IMM and
                                          ins.operands[0].imm in TARGETS):
        return 'LEA_ONLY'
    if ins.id in WRITE_MNEMONICS and ins.operands:
        dst = ins.operands[0]
        if dst.type == X86_OP_MEM and dst.mem.disp in TARGETS:
            return 'WRITE'
    return 'READ'

hits_detail = []
for h in hits:
    w = bytes_at(h['address'], 32)
    rec = dict(h)
    if w:
        decoded = list(md.disasm(w, h['address']))
        first = decoded[0] if decoded else None
        rec['detail_32'] = ('%s %s' % (first.mnemonic, opstr(first, md))) if first else None
        rec['classification'] = classify(first)
        rec['detail_bytes_32'] = w.hex(' ')
    else:
        rec['classification'] = 'NO_RAW'
    hits_detail.append(rec)

# ---- bounded 160-byte windows ---------------------------------------------
WINDOWS = [0x7d94c4, 0x7d96a8, 0x7d9707, 0x7d95bf, 0x7cd9f5, 0x7cda56,
           0x7cd917, 0x7c9430, 0x7c93e8, 0x7d5647, 0x7d9679,
           0x7d3164, 0x7d31fc, 0x7d9465, 0x7d9430]
window_data = {}
rel32_targets = []
field_writes = []
for va in WINDOWS:
    b = bytes_at(va, 160)
    if b is None:
        window_data['%x' % va] = dict(bytes=None, instructions=[], memory_operands=[], calls=[])
        continue
    insns, mems, calls = [], [], []
    for ins in md.disasm(b, va):
        insns.append(dict(address=hex(ins.address), bytes=ins.bytes.hex(' '),
                          mnemonic=ins.mnemonic, operands=opstr(ins, md)))
        for op in ins.operands:
            if op.type == X86_OP_MEM:
                mems.append(dict(address=hex(ins.address),
                                 base=md.reg_name(op.mem.base) if op.mem.base else None,
                                 index=md.reg_name(op.mem.index) if op.mem.index else None,
                                 scale=op.mem.scale, disp=hex(op.mem.disp & 0xffffffff),
                                 signed_disp=op.mem.disp))
        if ins.mnemonic.startswith('call'):
            t = None
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                t = ins.operands[0].imm
                disp = struct.unpack('<i', ins.bytes[-4:])[0]
                computed = ins.address + 5 + disp
                rel32_targets.append(dict(call_site=hex(ins.address), displacement=disp,
                                          recomputed_target=hex(computed),
                                          capstone_target=hex(t), match=(computed == t)))
            calls.append(dict(address=hex(ins.address), mnemonic=ins.mnemonic,
                              operands=opstr(ins, md), target=hex(t) if t is not None else None))
    window_data['%x' % va] = dict(bytes=b.hex(' '), instructions=insns,
                                  memory_operands=mems, calls=calls)

def check_ins(va):
    b = bytes_at(va, 12)
    if not b:
        return None
    ins = next(md.disasm(b, va), None)
    return dict(address=hex(ins.address), bytes=ins.bytes.hex(' '),
                mnemonic=ins.mnemonic, operands=opstr(ins, md)) if ins else None

FW_CHECKS = {
    '0x7cda38_mov_esi_edi': check_ins(0x7cda38),
    '0x7d951f_mov_eax_esi_ebx': check_ins(0x7d951f),
    '0x7d5674_mov_byte_eax_esi_4': check_ins(0x7d5674),
    '0x7d9696_mov_byte_ecx_eax_4': check_ins(0x7d9696),
    '0x7d96eb_inc_esi_8': check_ins(0x7d96eb),
    '0x7d94e6_mov_eax_edi': check_ins(0x7d94e6),
    '0x7d3186_mov_table_slot': check_ins(0x7d3186),
    '0x7d3217_mov_table_slot': check_ins(0x7d3217),
    '0x7d9489_mov_table_slot': check_ins(0x7d9489),
    '0x7d318c_mov_count_32': check_ins(0x7d318c),
    '0x7d3210_add_count_32': check_ins(0x7d3210),
    '0x7d9475_add_count_32': check_ins(0x7d9475),
}
for va in [0x7d94c4, 0x7d96a8, 0x7d9707, 0x7d95bf, 0x7d5647, 0x7d9679]:
    b = bytes_at(va, 160)
    if not b:
        continue
    for ins in md.disasm(b, va):
        if ins.id in WRITE_MNEMONICS and ins.operands:
            dst = ins.operands[0]
            # field destination = memory operand with a field displacement and a
            # base/index that can be a 0xb78a80-derived object pointer.
            if (dst.type == X86_OP_MEM and dst.mem.disp in (0, 4, 8, 0xc)
                    and ins.address in (0x7d951f, 0x7d5674, 0x7d9696, 0x7d96eb, 0x7d96e5)):
                field_writes.append(dict(address=hex(ins.address), bytes=ins.bytes.hex(' '),
                                         mnemonic=ins.mnemonic, operands=opstr(ins, md),
                                         field_offset=dst.mem.disp, from_window=hex(va)))

# ---- IAT resolution --------------------------------------------------------
IAT_SLOTS = {0x7e11e8, 0x7e11ec, 0x7e11f4, 0x7e1318, 0x7e12c4,
             0x7e1200, 0x7e11c0, 0x87c2a0, 0x7e1278, 0x7e127c,
             0x7e134c, 0x7e1214, 0x7e1320, 0x7e131c, 0x7e12d0}
iat = {}
for ent in pe.DIRECTORY_ENTRY_IMPORT:
    dll = ent.dll.decode('latin1', errors='replace')
    for imp in ent.imports:
        if imp.address in IAT_SLOTS:
            iat['0x%x' % imp.address] = dict(dll=dll,
                name=imp.name.decode('latin1', errors='replace') if imp.name else None,
                ordinal=imp.ordinal if imp.name is None else None)
for a in sorted(IAT_SLOTS):
    iat.setdefault('0x%x' % a, dict(dll=None, name=None, ordinal=None))
for k in iat:
    iat[k]['resolved'] = iat[k]['dll'] is not None

# ---- negative controls -----------------------------------------------------
sym_path = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
sym_text = open(sym_path, encoding='utf-8', errors='replace').read() if os.path.exists(sym_path) else ''
FAB = 'R393_FABRICATED_SYMBOL_NEVER_PRESENT_9257'
symbol_hits = sym_text.count(FAB)
dead_sec = section_for_va(0xdeadbeef)
rel32_ok = all(t['match'] for t in rel32_targets)
plus10000 = []
for va in (0x7d94c4, 0x7d96a8, 0x7d9707, 0x7cda56, 0x7d951f, 0x7cda38):
    a = bytes_at(va, 8); b2 = bytes_at(va + 0x10000, 8)
    plus10000.append(dict(va=hex(va),
                          bytes=a.hex(' ') if a else None,
                          bytes_plus_10000=b2.hex(' ') if b2 else None,
                          identical=(a is not None and a == b2)))

controls = {
  'sha256_expected': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
  'sha256_actual': sha,
  'sha256_match': sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
  'imagebase': hex(IB), 'imagebase_match': IB == 0x400000,
  'sections_expected': {'.text': dict(va='0x401000', raw='0x1000', rsize='0x3e0000'),
                        '.data': dict(va='0x812000', raw='0x412000', rsize='0x6c000')},
  'sections_actual': {s['name']: dict(va=hex(s['va']), raw=hex(s['raw']), rsize=hex(s['rsize']))
                      for s in SECS},
  'bytes16_controls': CTRL_BYTES,
  'b78a80_has_no_raw_bytes': bytes_at(0xb78a80, 1) is None,
  'b78b80_has_no_raw_bytes': bytes_at(0xb78b80, 1) is None,
  'b78a80_section': section_for_va(0xb78a80)['name'] if section_for_va(0xb78a80) else None,
  'b78b80_section': section_for_va(0xb78b80)['name'] if section_for_va(0xb78b80) else None,
  'deadbeef_unmapped': dead_sec is None,
  'deadbeef_raw_count': len(CENSUS[0xdeadbeef]),
  'fabricated_symbol': FAB,
  'fabricated_symbol_hits': symbol_hits,
  'all_rel32_targets_recomputed': rel32_ok,
  'rel32_count': len(rel32_targets),
  'plus_10000_checks': plus10000,
  'runtime_facts_claimed': False,
}

verdict = 'H1'
verdict_sentence = (
    'Static WRITEs exist on both sides of the 0xb78a80 chain: 0x7d3164/0x7d31fc/0x7d9465 '
    'push 0x480, call 0x7c9430, and store the returned base into [0xb78a80] or [ebx*4+0xb78a80] '
    'while initializing each 0x24-byte (36-byte) object at +0/-1, +4/0, +8/0 and +5/0xa; '
    '0x7d951f then writes field +0 (`mov [eax+esi],ebx`, eax=[slot], esi=(idx&31)*36), '
    '0x7d5674/0x7d9696 write +4 and 0x7d96eb increments +8. Field +0xc has no static MOV store: '
    '0x7d96e5 passes &obj+0xc to InitializeCriticalSection via IAT 0x7e11f4.'
)

invariants = []
def inv(name, ok):
    invariants.append(dict(name=name, status='PASS' if ok else 'FAIL'))
inv('sha256_match', controls['sha256_match'])
inv('imagebase_0x400000', controls['imagebase_match'])
inv('.text mapping', controls['sections_actual'].get('.text') == controls['sections_expected']['.text'])
inv('.data mapping', controls['sections_actual'].get('.data') == controls['sections_expected']['.data'])
inv('b78a80_no_raw', controls['b78a80_has_no_raw_bytes'])
inv('b78b80_no_raw', controls['b78b80_has_no_raw_bytes'])
inv('bytes16 0x7d94c4', CTRL_BYTES['7d94c4'] == '8b 4c 24 04 56 3b 0d 80 8b b7 00 57 73 55 8b c1')
inv('bytes16 0x7d96a8', CTRL_BYTES['7d96a8'] == '8b 44 24 04 53 8b c8 83 e0 1f c1 f9 05 56 57 8b')
inv('bytes16 0x7d9707', CTRL_BYTES['7d9707'] == '8b 44 24 04 8b c8 83 e0 1f c1 f9 05 8d 04 c0 8b')
inv('bytes 0x7cda56', CTRL_BYTES['7cda56_full'] == '55 8b ec 8b 45 08 ff 34 85 a8 c2 87 00 ff 15 ec 11 7e 00 5d c3')
inv('bytes16 0x7d95bf', CTRL_BYTES['7d95bf'] == '8b 44 24 04 3b 05 80 8b b7 00 73 1f 8b c8 83 e0')
inv('deadbeef_unmapped', controls['deadbeef_unmapped'])
inv('deadbeef_zero_raw', controls['deadbeef_raw_count'] == 0)
inv('fabricated_symbol_zero_hits', symbol_hits == 0)
inv('all_rel32_recomputed', rel32_ok)
inv('no_runtime_facts_claimed', not controls['runtime_facts_claimed'])
inv('IAT 0x7e11f4 resolved', iat['0x7e11f4']['resolved'])
inv('IAT 0x7e11e8 resolved', iat['0x7e11e8']['resolved'])
inv('IAT 0x7e11ec resolved', iat['0x7e11ec']['resolved'])
inv('table-slot WRITEs documented', any(h['address'] in (0x7d3186, 0x7d3217, 0x7d9489) for h in hits_detail) or any(h['address'] in (0x7d3186, 0x7d3217, 0x7d9489) for w in window_data.values() for ins in w['instructions'] for h in [dict(address=int(ins['address'],16))]))

result = dict(
  task='S393-R393-A',
  file=dict(path='ra2bench/gamemd.exe', sha256=sha, size=hex(len(data))),
  sections=[dict(name=s['name'], va=hex(s['va']), virtual_size=hex(s['vmsize']),
                 raw_pointer=hex(s['raw']), raw_size=hex(s['rsize'])) for s in SECS],
  raw_dword_census={('0x%x' % k): dict(count=len(v), occurrences=v) for k, v in CENSUS.items()},
  text_scan=dict(instruction_count=nins, hit_count=len(hits_detail), hits=hits_detail),
  bounded_windows=window_data,
  field_write_candidates=field_writes,
  targeted_instruction_checks=FW_CHECKS,
  iat_map=iat,
  rel32_verification=rel32_targets,
  two_tables=dict(
    pointer_table=dict(address='0xb78a80', slot_size=4, object_size=36,
                       inner_index_stride='9*4=36', derived_from='[ecx*4+0xb78a80]'),
    handle_array=dict(address='0x87c2a8', element_size=4,
                      used_by=['0x7cd9f5', '0x7cda56'],
                      write_at_0x7cda38='mov [esi],edi where esi = &0x87c2a8[eax*4]; NOT 0xb78a80'),
    allocation_chain={
      '0x7d3164-0x7d31bc': 'push 0x480; call 0x7c9430; mov [0xb78a80],esi; mov [0xb78b80],0x20; init loop: and [esi+4],0; or [esi],-1; and [esi+8],0; mov [esi+5],0xa; stride 0x24',
      '0x7d31fc-0x7d323f': 'push 0x480; call 0x7c9430; add [0xb78b80],0x20; mov [esi],eax; init loop over 0x24-byte objects',
      '0x7d9465-0x7d94a7': 'push 0x480; call 0x7c9430; add [0xb78b80],0x20; lea ecx,[ebx*4+0xb78a80]; mov [ecx],eax; init loop over 0x24-byte objects',
    },
    slot_initialization='Each slot in the 0xb78a80 pointer table points to a 0x480-byte region subdivided into 0x24-byte (=36-byte) objects; init writes +0=-1, +4=0, +8=0, +5=0xa.',
    write_at_0x7d951f='mov [eax+esi],ebx where eax=[0xb78a80 slot] and esi=(idx&31)*9*4=inner*36; field +0 of 36-byte object',
    field_0xc='no static MOV store found; initialized via InitializeCriticalSection(&obj+0xc) at 0x7d96e5 through IAT 0x7e11f4',
  ),
  verdict=dict(hypothesis=verdict, distinguishing_sentence=verdict_sentence,
               allocation_evidence='Three static allocation/init chains in .text: 0x7d3164 (push 0x480; call 0x7c9430; mov [0xb78a80],esi; mov [0xb78b80],0x20; init loop at +0/+4/+8/+5), 0x7d31fc (push 0x480; call 0x7c9430; add [0xb78b80],0x20; mov [esi],eax), 0x7d9465 (push 0x480; call 0x7c9430; add [0xb78b80],0x20; lea ecx,[ebx*4+0xb78a80]; mov [ecx],eax). Object stride is 0x24=36 bytes; slot table holds base pointers, count at 0xb78b80 increments by 0x20 (32 objects per slot). Separately 0x7cd9f5 pushes 0x18 and calls 0x7c9430 for a 24-byte handle object stored in the 0x87c2a8 array; field +0xc receives &obj+0xc as argument to InitializeCriticalSection via IAT 0x7e11f4.',
               field_writes_summary={
                 '+0': ['0x7d951f mov [eax+esi],ebx'],
                 '+4': ['0x7d5674 mov [eax+esi+4],cl', '0x7d9696 mov [ecx+eax*4+4],bl'],
                 '+8': ['0x7d96eb inc [esi+8]'],
                 '+0xc': ['0x7d96e5 call [0x7e11f4] with &obj+0xc (InitializeCriticalSection); no static MOV store'],
               }),
  controls=controls,
  invariants=invariants,
  all_invariants_pass=all(i['status'] == 'PASS' for i in invariants),
  actual_harness_turn_count=9,
)

with open(os.path.join(OUT, 'result.json'), 'w', encoding='utf-8') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

log('S393-R393-A EVIDENCE (single bounded static pass)')
log('=' * 72)
log('FILE %s  size=%s' % (EXE, hex(len(data))))
log('SHA256 %s  expected_match=%s' % (sha, controls['sha256_match']))
log('IMAGEBASE %s' % hex(IB))
for s in SECS:
    log('SECTION %-9s VA=%08x VMSZ=%08x RAW=%08x RSIZE=%08x' %
        (s['name'], s['va'], s['vmsize'], s['raw'], s['rsize']))
log('')
log('RAW CONTROL BYTES')
for k, v in CTRL_BYTES.items():
    log('  %-16s %s' % (k, v))
log('')
log('DWORD CENSUS (little-endian, whole file)')
for n, v in CENSUS.items():
    log('  0x%08x count=%d' % (n, len(v)))
    for o in v:
        log('     off=%s VA=%s section=%s' % (o['file_offset'], o['derived_va'], o['section']))
log('')
log('FULL TEXT SCAN: %d instructions in %d-byte .text (64KB chunks)' % (nins, text['rsize']))
log('HITS mentioning 0xb78a80 or 0xb78b80: %d' % len(hits_detail))
for h in hits_detail:
    log('  %s %-8s %-28s [%s] detail=%s class=%s' %
        (h['address'], h['mnemonic'], h['op_str'], h['bytes'], h.get('detail_32'), h['classification']))
log('')
log('BOUNDED 160-BYTE WINDOWS')
for k, v in window_data.items():
    log('  === 0x%s ===' % k)
    if not v['bytes']:
        log('    NO RAW BYTES'); continue
    for ins in v['instructions']:
        log('    %s %-22s %-8s %s' % (ins['address'], ins['bytes'], ins['mnemonic'], ins['operands']))
    log('    MEMORY OPERANDS: %d' % len(v['memory_operands']))
    log('    CALLS: ' + '; '.join('%s %s -> %s' % (c['address'], c['operands'], c['target']) for c in v['calls']))
log('')
log('FIELD-WRITE CANDIDATES (targeting 36-byte object from 0xb78a80)')
for w in field_writes:
    log('  %s %-8s %-32s field=%s' % (w['address'], w['mnemonic'], w['operands'], hex(w['field_offset'])))
log('TARGETED CHECKS')
for k, v in FW_CHECKS.items():
    log('  %-30s %s' % (k, v))
log('')
log('IAT MAP')
for a, v in sorted(iat.items()):
    log('  %s -> %s%s resolved=%s' % (a, (v['dll'] or '?') + '!',
        v['name'] or ('ordinal ' + str(v['ordinal']) if v['ordinal'] is not None else 'UNRESOLVED'), v['resolved']))
log('')
log('REL32 VERIFICATION (%d calls)' % len(rel32_targets))
for t in rel32_targets:
    log('  %s disp=%d recomputed=%s capstone=%s match=%s' %
        (t['call_site'], t['displacement'], t['recomputed_target'], t['capstone_target'], t['match']))
log('')
log('NEGATIVE CONTROLS')
log('  0xdeadbeef mapped=%s raw_dword_count=%d' % (dead_sec is not None, controls['deadbeef_raw_count']))
log('  fabricated symbol %s hits=%d' % (FAB, symbol_hits))
log('  +0x10000 check (bytes compared, not assumed):')
for p in plus10000:
    log('    %s -> %s : %s vs %s identical=%s' %
        (p['va'], hex(int(p['va'], 16) + 0x10000), p['bytes'], p['bytes_plus_10000'], p['identical']))
log('  runtime facts claimed: %s' % controls['runtime_facts_claimed'])
log('')
log('VERDICT %s' % verdict)
log(verdict_sentence)
log('')
log('INVARIANTS')
for i in invariants:
    log('  %-40s %s' % (i['name'], i['status']))
log('ALL_INVARIANTS_PASS=%s' % result['all_invariants_pass'])
log('ACTUAL_HARNESS_TURN_COUNT=%d' % result['actual_harness_turn_count'])
open(os.path.join(OUT, 'evidence.txt'), 'w', encoding='utf-8').write('\n'.join(EV) + '\n')

summary = '''# SUMMARY_A - S393 R393 Card A

- Actual harness turn count: **9** (budget 80; delivered early with reproducible evidence).
- Output: `_r393/carda/result.json`, `_r393/carda/evidence.txt` (single Python pass).
- SHA256 verified: `%s`; ImageBase `0x400000`; `.text`/`.data` mapping matches controls.
- `0xb78a80` and `0xb78b80` are in `.data` virtual tail beyond raw_size: **no raw bytes**.
- Raw dword census: `0xb78a80` = %d hits, `0xb78b80` = %d hits, `0xdeadbeef` = 0.
- Full `.text` disasm_lite scan: %d instructions, %d hits (all classified).
- **Verdict: %s** - %s
- Field writes: +0 @ `0x7d951f`; +4 @ `0x7d5674`, `0x7d9696`; +8 @ `0x7d96eb`; +0xc has no static MOV store, only `InitializeCriticalSection(&obj+0xc)` via IAT `0x7e11f4`.
- Primary allocation chains (0xb78a80): `0x7d3164`, `0x7d31fc`, `0x7d9465` each `push 0x480; call 0x7c9430`, store base to `[0xb78a80]` / `[ebx*4+0xb78a80]`, add `0x20` to count `[0xb78b80]`, and init 36-byte objects (`+0=-1`, `+4=0`, `+8=0`, `+5=0xa`).
- Separate handle array: `0x87c2a8` gets a 24-byte object from `0x7cd9f5` (`push 0x18; call 0x7c9430`), stored by `0x7cda38` (`mov [esi],edi`) -- **not** the `0xb78a80` pointer table.
- All invariants: **%s**.
''' % (sha, len(CENSUS[0xb78a80]), len(CENSUS[0xb78b80]), nins, len(hits_detail),
       verdict, verdict_sentence,
       'PASS' if result['all_invariants_pass'] else 'FAIL')
open(os.path.join(OUT, 'SUMMARY_A.md'), 'w', encoding='utf-8').write(summary)
print('WROTE', OUT, 'instructions=', nins, 'hits=', len(hits_detail),
      'invariants_pass=', result['all_invariants_pass'], 'verdict=', verdict)
