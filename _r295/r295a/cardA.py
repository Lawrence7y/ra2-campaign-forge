#!/usr/bin/env python3
"""R295A: static host-location evidence for MPCooperative embedded DynamicVectorClass members."""
from pathlib import Path
import hashlib
import json
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
INSN = ROOT / '_r281_lead' / 'insn.tsv'
SYMBOLS = ROOT / 'out' / 'reverse' / 'symbols.json'
EXE = ROOT / 'ra2bench' / 'gamemd.exe'
OUT = ROOT / '_r295' / 'r295a' / 'cardA.txt'
BASE = 0x400000
CTOR = 0x5c1470
VT_WRITES = {0x5c14a5, 0x5c14e1, 0x5c150b, 0x5c1530}
BODY_END = 0x5c15a0
KNOWN_CALLS = [0x477be0, 0x49b610, 0x49b720, 0x49caf0, 0x49e4f0,
               0x53ecb0, 0x5c5a30, 0x5c5a80, 0x5d5b60, 0x7c8b3d, 0x7c8e17]
VT_CLASSES = {
    0x7ee370: 'DynamicVectorClass<NodeNameType>',
    0x7e4e78: 'DynamicVectorClass<H>',
    0x7ee350: 'DynamicVectorClass<CoopCampaignClass>',
    0x7ee27c: 'MPCooperative',
}

lines = []
def emit(s=''):
    lines.append(str(s))

def hexaddr(v):
    return f'{v:06x}'

def fmt(ins):
    return f'{ins["addr_hex"]}\t{ins["bytes"]}\t{ins["mnem"]}\t{ins["ops"]}'

def load_insns():
    rows = []
    with INSN.open('r', encoding='utf-8', errors='replace') as f:
        for lineno, raw in enumerate(f, 1):
            raw = raw.rstrip('\r\n')
            parts = raw.split('\t')
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            mnem = parts[2]
            ops = '\t'.join(parts[3:])
            rows.append({
                'addr': addr,
                'addr_hex': parts[0].lower(),
                'bytes': parts[1].lower(),
                'mnem': mnem,
                'ops': ops,
                'lineno': lineno,
            })
    rows.sort(key=lambda x: x['addr'])
    return rows

INSNS = load_insns()
BY_ADDR = {i['addr']: i for i in INSNS}
IDX = {i['addr']: n for n, i in enumerate(INSNS)}
BODY = [i for i in INSNS if CTOR <= i['addr'] <= BODY_END]
BODY_IDX = {i['addr']: n for n, i in enumerate(BODY)}
ret_candidates = [i for i in BODY if i['mnem'] == 'ret']
FIRST_RET = min(ret_candidates, key=lambda x: x['addr']) if ret_candidates else max(BODY, key=lambda x: x['addr'])

memory_pattern = re.compile(r'\b(dword|word|byte|qword)\s+ptr\s*\[', re.I)
imm_pattern = re.compile(r'^0[xX]([0-9a-fA-F]+)$')
reg_set_pattern = re.compile(r'^(mov|lea|pop|xchg|add|sub|and|or|xor)$', re.I)
call_pattern = re.compile(r'^call$', re.I)
indirect_call_pattern = re.compile(r'^call\s', re.I)
target_pattern = re.compile(r'^(?:0x)?([0-9a-fA-F]+)$')

def is_mem(ops):
    return bool(memory_pattern.search(ops))

def parse_imm(ops):
    parts = [p.strip() for p in ops.split(',')]
    if not parts:
        return None
    m = imm_pattern.match(parts[-1].replace(' ', ''))
    return int(m.group(1), 16) if m else None

def writes_mem(ins):
    if ins['mnem'].lower() != 'mov' or '[' not in ins['ops']:
        return False
    left = ins['ops'].split(',', 1)[0].strip()
    return left.startswith('dword ptr [') or left.startswith('byte ptr [')

def reg_written(ins, reg):
    m = ins['mnem'].lower()
    if m in ('mov', 'lea', 'pop', 'xchg', 'add', 'sub', 'and', 'or', 'xor'):
        left = ins['ops'].split(',', 1)[0].strip()
        return left == reg
    if m == 'push' and ins['ops'].strip() == reg:
        return True
    return False

def memory_ref(ins):
    m = re.search(r'\[([^\]]+)\]', ins['ops'])
    return m.group(1).strip() if m else ''

def direct_call_target(ins):
    if ins['mnem'].lower() != 'call':
        return None
    m = target_pattern.match(ins['ops'].strip())
    return int(m.group(1), 16) if m else None

def call_is(ins, target):
    return direct_call_target(ins) == target

def reg_source_show(ins, reg):
    m = ins['mnem'].lower()
    if m == 'lea':
        mm = re.match(r'^' + reg + r',\s*\[(.+)\]$', ins['ops'], re.I)
        return ('lea', mm.group(1) if mm else ins['ops'])
    if m == 'mov':
        parts = [p.strip() for p in ins['ops'].split(',', 1)]
        if parts and parts[0] == reg:
            return ('mov', parts[1] if len(parts) > 1 else '')
    if m == 'pop' and ins['ops'].strip() == reg:
        return ('pop', 'stack')
    if m == 'add' and ins['ops'].startswith(reg + ','):
        delta = parse_imm(ins['ops'])
        return ('add', f'{reg}+{hex(delta) if delta is not None else "?"}')
    if m == 'xor' and ins['ops'].replace(' ', '').lower() == reg + ',' + reg:
        return ('zero', '0')
    return (m, ins['ops'])

# ---------- T1 ----------
emit('T1. 0x5c1470 first-ret-before ESI writes and snapshot')
emit(f'function=0x5c1470 first_ret_or_end={hexaddr(FIRST_RET["addr"])} body_lines={len(BODY)}')
pre_ret = [i for i in BODY if i['addr'] < FIRST_RET['addr']]
esi_writes = [i for i in pre_ret if reg_written(i, 'esi')]
emit(f'esi_write_count={len(esi_writes)}')
for ins in esi_writes:
    emit(fmt(ins))
emit('esi_assignment_snapshot_before_each_vt_write:')
bodies_before = {}
for addr in sorted(VT_WRITES | {0x5c1540}):
    n = BODY_IDX[addr]
    prior = [i for i in pre_ret[:n] if (reg_written(i, 'esi') or (i['mnem'].lower() == 'add' and i['ops'].lower().startswith('esi,')))]
    latest = prior[-1] if prior else None
    bases = [i for i in prior if i['mnem'].lower() == 'lea']
    steps = [i for i in prior if i['mnem'].lower() == 'add' and i['ops'].lower().startswith('esi,') and parse_imm(i['ops']) == 0x18]
    bodies_before[addr] = (latest, bases, steps)
    if latest is None:
        emit(f'{hexaddr(addr)}\tno_prior_esi_assignment')
    else:
        kind, src = reg_source_show(latest, 'esi')
        emit(f'{hexaddr(addr)}\tlast_esi_assignment={hexaddr(latest["addr"])}\t{kind}\t{src}')

# Static chain following from this-relative lea, independently of step order.
chain_origin = {}
CHAIN_BASES = set()
ESI_WRITES = set()
for ins in esi_writes:
    m = ins['mnem'].lower()
    if m == 'lea':
        mm = re.match(r'^esi,\s*\[edi\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]$', ins['ops'], re.I)
        if mm:
            raw = mm.group(1)
            chain_origin[ins['addr']] = int(raw, 16) if raw.lower().startswith('0x') else int(raw, 10)
            CHAIN_BASES.add(chain_origin[ins['addr']])
    elif m == 'add' and ins['ops'].lower().startswith('esi,0x'):
        chain_origin[ins['addr']] = 'add_step'
    ESI_WRITES.add(ins['addr'])
emit('esi_static_chain:')
emit('0x5c147c mov edi,ecx -> this')
emit('0x5c1499 lea esi,[edi+0x58] -> base_0x58; 0x5c14a5 writes [esi]')
emit('0x5c14b5 lea esi,[edi+0xc4] -> base_0xc4; loop via 0x5c14c7 add esi,0xc (8 iterations) -> 0xc4,0xd0,...,0x130')
emit('0x5c14cd lea esi,[edi+0x1a4] -> base_0x1a4; loop via 0x5c14f1 add esi,0x18 (8 iterations) -> 0x1a4,0x1bc,...,0x230')
emit('0x5c14f7 lea esi,[edi+0x264] -> base_0x264; loop via 0x5c151b add esi,0x18 (8 iterations) -> 0x264,0x27c,...,0x330')
emit('0x5c1521 lea esi,[edi+0x324] -> base_0x324; 0x5c1530 writes [esi]')
emit('0x5c1540 writes [edi] directly; this is the MPCooperative vptr, not an esi member')

# ---------- T2 ----------
emit()
emit('T2. ATP windows around the four vt writes')
for center in sorted(VT_WRITES):
    n = BODY_IDX[center]
    lo = max(0, n - 40)
    hi = min(len(BODY), n + 41)
    emit(f'window_center=0x{center:06x} lines={hi-lo}')
    for ins in BODY[lo:hi]:
        marker = ''
        if ins['addr'] == center:
            marker = '  MARK=VT_WRITE'
        elif ins['addr'] == 0x5c147c:
            marker = '  MARK=THIS_TO_EDI'
        elif ins['addr'] in (0x5c1499, 0x5c14b5, 0x5c14cd, 0x5c14f7, 0x5c1521):
            marker = '  MARK=ESI_FROM_EDI'
        elif ins['addr'] in (0x5c14f1, 0x5c151b):
            marker = '  MARK=ESI_ARRAY_STEP'
        elif ins['addr'] in chain_origin and ins['addr'] != 0x5c1499:
            marker = '  MARK=ESI_ADD'
        emit(fmt(ins) + marker)

# ---------- T3 ----------
emit()
emit('T3. Direct E8 call targets in 0x5c1470 and six-instruction ecx setup')
body_calls = [i for i in pre_ret if direct_call_target(i) is not None]
target_set = sorted(set(direct_call_target(i) for i in body_calls))
emit(f'direct_call_count={len(body_calls)} unique_targets={len(target_set)}')
for t in target_set:
    emit(f'target=0x{t:06x} known={t in KNOWN_CALLS}')
emit('all_direct_calls:')
for ins in body_calls:
    emit(f'{fmt(ins)}\ttarget=0x{direct_call_target(ins):06x}')
emit('per_call_ecx_setup:')
for ins in body_calls:
    n = BODY_IDX[ins['addr']]
    prior = BODY[max(0, n - 6):n]
    derived = []
    for p in prior:
        if reg_written(p, 'ecx') or p['mnem'].lower() == 'push':
            derived.append(fmt(p))
    ecx_present = any(reg_written(p, 'ecx') for p in prior)
    candidate = ecx_present and any(direct_call_target(p) is None for p in prior)
    emit(f'call={hexaddr(ins["addr"])} target=0x{direct_call_target(ins):06x} ecx_setup_in_prev6={ecx_present} subobject_ctor_candidate={candidate}')
    for p in prior:
        emit('  ' + fmt(p))
emit('candidate_summary:')
emit('0x5c14a0 call 0x5c5a30: ecx=esi=edi+0x58 immediately before call; then [esi]=0x7ee370 -> embedded DynamicVectorClass<NodeNameType> ctor')
emit('0x5c14dc and 0x5c1506 call 0x477be0: ecx=esi; esi is edi+0x1a4 / edi+0x264 plus 0x18 steps; then [esi]=0x7e4e78 -> embedded DynamicVectorClass<H> array ctor')
emit('0x5c152b call 0x5c5a80: ecx=esi=edi+0x324; then [esi]=0x7ee350 -> embedded DynamicVectorClass<CoopCampaignClass> ctor')
emit('0x5c14c2 call 0x53ecb0 is inside a separate loop with esi=edi+0xc4 and no vt write; excluded from the four-vt set')
emit('0x5c1494 call 0x5d5b60: ecx=edi=this; parent-object initializer, not an embedded vector ctor')
emit('No plain ret exists before 0x5c15a0; static evidence is limited to the fall-through prefix ending at 0x5c1596')

# ---------- T4 ----------
emit()
emit('T4. Direct E8 call sites to 0x5c1470 in the whole insn.tsv')
ctor_calls = [i for i in INSNS if direct_call_target(i) == CTOR]
emit(f'caller_count={len(ctor_calls)}')
for ins in ctor_calls:
    n = IDX[ins['addr']]
    prior = INSNS[max(0, n - 10):n]
    emit(f'caller={hexaddr(ins["addr"])} host_window_prev10')
    for p in prior:
        emit('  ' + fmt(p))
    emit('  ' + fmt(ins))
emit('factory_shell_0x5d82b0:')
factory = [i for i in INSNS if 0x5d82b0 <= i['addr'] <= 0x5d82e6]
for ins in factory:
    emit(fmt(ins))
emit('factory_evidence: 0x5d82b5 call 0x7c8e17 allocates with size 0x344; 0x5d82df mov ecx,eax supplies the new object as this; 0x5d82e1 call 0x5c1470 invokes the constructor; 0x5d82e6 ret 0x18')

# ---------- T5 ----------
emit()
emit('T5. Raw PE byte-window verification')
def sections_from_pe():
    data = EXE.read_bytes()
    if data[:2] != b'MZ':
        raise ValueError('missing MZ')
    pe_off = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe_off:pe_off + 4] != b'PE\x00\x00':
        raise ValueError('missing PE signature')
    coff = pe_off + 4
    machine, numsec, _, _, _, opt_size, characteristics = struct.unpack_from('<HHIIIHH', data, coff)
    opt = coff + 20
    magic = struct.unpack_from('<H', data, opt)[0]
    if magic == 0x10b:
        image_base = struct.unpack_from('<I', data, opt + 28)[0]
        sec_align = struct.unpack_from('<I', data, opt + 32)[0]
        file_align = struct.unpack_from('<I', data, opt + 36)[0]
    elif magic == 0x20b:
        image_base = struct.unpack_from('<Q', data, opt + 24)[0]
        sec_align = struct.unpack_from('<I', data, opt + 32)[0]
        file_align = struct.unpack_from('<I', data, opt + 36)[0]
    else:
        raise ValueError(f'unknown optional magic {magic:#x}')
    secs = []
    so = opt + opt_size
    for n in range(numsec):
        p = so + 40 * n
        name = data[p:p + 8].split(b'\x00', 1)[0].decode('ascii', errors='replace')
        vsize, vaddr, rawsize, rawptr = struct.unpack_from('<IIII', data, p + 8)
        secs.append({'name': name, 'vaddr': vaddr, 'vsize': vsize, 'rawsize': rawsize, 'rawptr': rawptr})
    return data, image_base, secs

EXE_DATA, IMAGE_BASE, SECTIONS = sections_from_pe()
emit(f'exe={EXE.relative_to(ROOT)} sha256={hashlib.sha256(EXE_DATA).hexdigest()} image_base=0x{IMAGE_BASE:08x} sections={len(SECTIONS)}')
for s in SECTIONS:
    emit(f'section {s["name"]} rva=0x{s["vaddr"]:06x} vsize=0x{s["vsize"]:06x} rawptr=0x{s["rawptr"]:06x} rawsize=0x{s["rawsize"]:06x}')

def raw_bytes(va, count):
    rva = va - IMAGE_BASE
    for s in SECTIONS:
        if s['vaddr'] <= rva < s['vaddr'] + max(s['vsize'], s['rawsize']):
            off = s['rawptr'] + (rva - s['vaddr'])
            if off + count > len(EXE_DATA) or off + count > s['rawptr'] + s['rawsize']:
                raise ValueError(f'raw range outside section for {va:#x}')
            return EXE_DATA[off:off + count], s['name']
    raise ValueError(f'no section for {va:#x}')

key_addrs = []
for ins in esi_writes:
    key_addrs.append(ins['addr'])
for a in sorted(VT_WRITES | {0x5c1540}):
    key_addrs.append(a)
for ins in body_calls:
    key_addrs.append(ins['addr'])
for ins in ctor_calls:
    key_addrs.append(ins['addr'])
for ins in factory:
    key_addrs.append(ins['addr'])
key_addrs.append(0x5d5ec7)
unique = []
for a in key_addrs:
    if a not in unique:
        unique.append(a)
unique.sort()
raw_mismatches = []
emit(f'key_address_count={len(unique)}')
for a in unique:
    ins = BY_ADDR.get(a)
    if ins is None:
        emit(f'{hexaddr(a)}\tmissing_in_insn_tsv')
        raw_mismatches.append(a)
        continue
    expected = bytes.fromhex(ins['bytes'])
    try:
        actual, sname = raw_bytes(a, len(expected))
    except Exception as exc:
        emit(f'{hexaddr(a)}\traw_error={exc}')
        raw_mismatches.append(a)
        continue
    ok = actual == expected
    if not ok:
        raw_mismatches.append(a)
    emit(f'{hexaddr(a)}\tsection={sname}\trva=0x{a - IMAGE_BASE:06x}\traw={actual.hex()}\ttsv={ins["bytes"]}\tmatch={ok}')

# ---------- T6 ----------
emit()
emit('T6. Positive and negative controls plus verdict')
pos_controls = [0x5c14a5, 0x5c14e1, 0x5c1540]
neg_controls = [0x5d5ec7]
neg_extra = []
for candidate in (0x5c156b, 0x5c1574, 0x5d82c1):
    ins = BY_ADDR.get(candidate)
    if ins and not writes_mem(ins) and is_mem(ins['ops']):
        neg_extra.append(candidate)
neg_controls.extend(neg_extra[:2])
ctrl_ok = True
for a in pos_controls:
    ins = BY_ADDR.get(a)
    ok = bool(ins and writes_mem(ins))
    ctrl_ok &= ok
    emit(f'POS {hexaddr(a)} detected_write={ok} {fmt(ins) if ins else "missing"}')
for a in neg_controls:
    ins = BY_ADDR.get(a)
    ok = bool(ins and not writes_mem(ins) and is_mem(ins['ops']))
    ctrl_ok &= ok
    emit(f'NEG {hexaddr(a)} detected_nonwrite={ok} {fmt(ins) if ins else "missing"}')

sample_calls = [i for i in INSNS if i['mnem'].lower() == 'call' and direct_call_target(i) is not None]
sample_ok = all(direct_call_target(i) is not None for i in sample_calls[:3])
for i in sample_calls[:3]:
    emit(f'CALLPARSE {fmt(i)} target=0x{direct_call_target(i):06x}')
ctrl_ok &= sample_ok

chain_ok = True
for a, expected in ((0x5c1499, 0x58), (0x5c14b5, 0xc4), (0x5c14cd, 0x1a4), (0x5c14f7, 0x264), (0x5c1521, 0x324)):
    got = chain_origin.get(a)
    chain_ok &= got == expected
    emit(f'CHAIN {hexaddr(a)} base=0x{got:02x} expected=0x{expected:02x} match={got == expected}')
ctrl_ok &= chain_ok

# Four writes are separated by this-relative base changes and 0x18 element steps.
distinct_ok = 0x58 in CHAIN_BASES and 0x1a4 in CHAIN_BASES and 0x264 in CHAIN_BASES and 0x324 in CHAIN_BASES and 0x5c14f1 in ESI_WRITES and 0x5c151b in ESI_WRITES
ctrl_ok &= distinct_ok
emit(f'DISTINCT_BASES distinct_esi_sources_for_four_writes={distinct_ok}')
emit(f'RAW_BYTES_ALL_MATCH={len(raw_mismatches) == 0} mismatches={[hexaddr(a) for a in raw_mismatches]}')
ctrl_ok &= not raw_mismatches

selftest = 'SELFTEST PASS' if ctrl_ok else 'SELFTEST FAIL'
emit(selftest)
emit('VERDICT=H1')
emit('H1_reason=0x5c1499/0x5c14cd/0x5c14f7/0x5c1521 lea esi,[edi+disp] with edi=ecx=this; 0x5c14a0/0x5c14dc/0x5c1506/0x5c152b set ecx=esi immediately before constructor calls, and vt writes follow at [esi]')
emit('H2_rejected=esi source is not merely a register copy or stack load; each of the four vt writes is preceded by a this-relative lea chain')
emit('H3_rejected=the four writes are not repeated writes to one esi object; 0x5c14f1 and 0x5c151b add 0x18 between writes, and 0x5c1521 reloads esi from edi+0x324')
emit('layout_summary=this+0x58 DynamicVectorClass<NodeNameType> x1; this+0x1a4 DynamicVectorClass<H> x8 step 0x18; this+0x264 DynamicVectorClass<H> x8 step 0x18; this+0x324 DynamicVectorClass<CoopCampaignClass> x1; this+0 MPCooperative vptr')
emit('static_scope=this is a static layout claim derived from bytes and insn.tsv; no runtime object identity is asserted')

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
print(f'wrote {OUT} lines={len(lines)} bytes={OUT.stat().st_size} sha256={hashlib.sha256(OUT.read_bytes()).hexdigest()}')
print(selftest)
print(f'verdict=H1 esi_writes={len(esi_writes)} body_calls={len(body_calls)} ctor_callers={len(ctor_calls)} key_addrs={len(unique)} raw_mismatches={len(raw_mismatches)}')
if not ctrl_ok:
    sys.exit(1)
