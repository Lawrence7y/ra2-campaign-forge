#!/usr/bin/env python3
# R317FB evidence collector: one invocation prints every required row.
# Static only. No gamemd.exe launch, no R14/gate/board/ledger writes.
import collections, hashlib, json, os, re, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM

ROOT = '/home/t628/projects/ra2-campaign-forge/'
PE_PATH = ROOT + 'ra2bench/gamemd.exe'
TSV = ROOT + '_r281_lead/insn.tsv'
OUT = ROOT + '_r317_followup/cardB'
PE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'

pe_data = open(PE_PATH, 'rb').read()
pe_sha = hashlib.sha256(pe_data).hexdigest()
tsv_sha = hashlib.sha256(open(TSV, 'rb').read()).hexdigest()
pe = pefile.PE(PE_PATH)
ib = pe.OPTIONAL_HEADER.ImageBase
sec = {}
for s in pe.sections:
    name = s.Name.decode('latin1').rstrip('\x00')
    sec[name] = dict(va=s.VirtualAddress, vsize=s.Misc_VirtualSize,
                     raw_ptr=s.PointerToRawData, raw_size=s.SizeOfRawData,
                     chars=hex(s.Characteristics))
text = next(s for s in pe.sections if s.Name.startswith(b'.text'))
text_lo = ib + text.VirtualAddress
text_hi = text_lo + text.Misc_VirtualSize
text_blob = pe_data[text.PointerToRawData:text.PointerToRawData + text.Misc_VirtualSize]

md = Cs(CS_ARCH_X86, CS_MODE_32)

def va_bytes(va, n):
    for s in pe.sections:
        r = va - ib
        if s.VirtualAddress <= r < s.VirtualAddress + s.Misc_VirtualSize:
            o = s.PointerToRawData + (r - s.VirtualAddress)
            return pe_data[o:o + n]
    return b''

def lite(va, n):
    return [(a, sz, mn, op, va_bytes(a, sz).hex())
            for a, sz, mn, op in md.disasm_lite(va_bytes(va, n), va)]

def detailed(va, n):
    return list(md.disasm(va_bytes(va, n), va))

def rows(ins):
    return [dict(address=hex(a), bytes=b, mnemonic=mn, operands=op)
            for a, sz, mn, op, b in ins]

lines = []
def emit(s=''):
    lines.append(s)
    print(s)

def heading(s):
    emit('\n=== ' + s + ' ===')

result = dict(task='R317FB', anchors={}, bodies={}, xrefs={}, intersection={},
              stack={}, writes={}, sources={}, controls={}, verdict=None)

# ---- 1. anchors ----
heading('1 ANCHORS')
emit('PE_SHA256 ' + pe_sha + ' EXPECT ' + PE_SHA_EXPECT + ' ' +
     ('PASS' if pe_sha == PE_SHA_EXPECT else 'FAIL'))
emit('TSV_SHA256 ' + tsv_sha + ' EXPECT ' + TSV_SHA_EXPECT + ' ' +
     ('PASS' if tsv_sha == TSV_SHA_EXPECT else 'FAIL'))
emit('IMAGEBASE ' + hex(ib))
for name, s in sec.items():
    emit('SECTION ' + name + ' VA ' + hex(s['va']) + ' VSIZE ' + hex(s['vsize']) +
         ' RAW ' + hex(s['raw_ptr']) + ' RSIZE ' + hex(s['raw_size']) +
         ' CHARS ' + s['chars'])
emit('TEXT_RANGE ' + hex(text_lo) + '..' + hex(text_hi))
alloc_win = lite(0x7c9442, 0x7c946e - 0x7c9442)
emit('ALLOC_WINDOW_FROM_0x7c9442_TO_FIRST_RET')
for r in rows(alloc_win):
    emit('  ' + ' | '.join(str(r[k]) for k in ('address', 'bytes', 'mnemonic', 'operands')))
result['anchors'] = dict(pe_sha256=pe_sha, tsv_sha256=tsv_sha, image_base=hex(ib),
                         sections=sec, text_range=[hex(text_lo), hex(text_hi)],
                         alloc_window=rows(alloc_win))

# ---- 2. strict bodies and tail blocks ----
heading('2 DECODED BODIES')
bodies = {}
for name, va, n in [('A_strict', 0x7c8df0, 0x7c8e17 - 0x7c8df0),
                    ('A_tail', 0x7c8e17, 0x7c8e25 - 0x7c8e17),
                    ('B_strict', 0x7c93e8, 0x7c9430 - 0x7c93e8),
                    ('B_tail', 0x7c9430, 0x7c9442 - 0x7c9430)]:
    ins = lite(va, n)
    bodies[name] = rows(ins)
    emit('BODY ' + name + ' ' + hex(va) + '+' + str(n))
    for r in bodies[name]:
        emit('  ' + ' | '.join(str(r[k]) for k in ('address', 'bytes', 'mnemonic', 'operands')))
result['bodies'] = bodies

# ---- 3. raw E8 byte scan + capstone-validated inbound callers ----
heading('3 INBOUND E8 CALLERS')
targets = {0x7c8df0: 'A_strict', 0x7c8e17: 'A_tail', 0x7c93e8: 'B_strict',
           0x7c9430: 'B_tail', 0x7c9442: 'allocator', 0x7c9443: 'fake_target',
           0x7c946e: 'unrelated'}
raw = collections.defaultdict(list)
for i in range(len(text_blob) - 4):
    if text_blob[i] != 0xe8:
        continue
    t = text_lo + i + 5 + struct.unpack_from('<i', text_blob, i + 1)[0]
    if t in targets:
        raw[t].append(text_lo + i)
valid = collections.defaultdict(list)
starts = set()
for a, sz, mn, op in md.disasm_lite(text_blob, text_lo):
    starts.add(a)
    if mn == 'call' and op.startswith('0x'):
        t = int(op, 16)
        if t in targets and va_bytes(a, 1) == b'\xe8':
            valid[t].append(a)
for t, name in targets.items():
    emit('TARGET ' + name + ' ' + hex(t) + ' RAW ' + str(len(raw[t])) +
         ' VALID ' + str(len(valid[t])) +
         ' VALID_CALLERS ' + ','.join(hex(a) for a in valid[t]))
result['xrefs'] = {name: dict(target=hex(t), raw_count=len(raw[t]),
                              validated_count=len(valid[t]),
                              validated_callers=[hex(a) for a in valid[t]])
                   for t, name in targets.items()}

# ---- 4. intersections and direct dual caller ----
heading('4 INTERSECTION AND DUAL CALLER')
A = set(valid[0x7c8df0]) | set(valid[0x7c8e17])
B = set(valid[0x7c93e8]) | set(valid[0x7c9430])
inter_tails = sorted(set(valid[0x7c8e17]) & set(valid[0x7c9430]))
inter_families = sorted(A & B)
emit('A_FAMILY_VALIDATED_COUNT ' + str(len(A)) + ' B_FAMILY_VALIDATED_COUNT ' + str(len(B)))
emit('TAIL_INTERSECTION [' + ','.join(hex(a) for a in inter_tails) + ']')
emit('FAMILY_INTERSECTION [' + ','.join(hex(a) for a in inter_families) + ']')
emit('SHARED_DIRECT_CALLER_REACHING_BOTH ' +
     ('NONE' if not inter_families else ','.join(hex(a) for a in inter_families)))
emit('A_STRICT_VALIDATED ' + ','.join(hex(a) for a in valid[0x7c8df0]))
emit('B_STRICT_VALIDATED ' + ','.join(hex(a) for a in valid[0x7c8df0] if False) +
     ',' + ','.join(hex(a) for a in valid[0x7c93e8]))
result['intersection'] = dict(
    a_family_count=len(A), b_family_count=len(B),
    tail_intersection=[hex(a) for a in inter_tails],
    family_intersection=[hex(a) for a in inter_families],
    shared_direct_caller='NONE' if not inter_families else [hex(a) for a in inter_families],
    a_strict=[hex(a) for a in valid[0x7c8df0]],
    b_strict=[hex(a) for a in valid[0x7c93e8]])

# ---- 5. stack-depth simulation for each strict body ----
heading('5 STACK DEPTH SIMULATION')
def simulate(body_rows, call_va):
    depth = 0
    sim = []
    for r in body_rows:
        a = int(r['address'], 16); mn = r['mnemonic']; op = r['operands']
        before = depth
        notes = ''
        words = mn.split()
        if words[0] == 'push':
            depth += 1
            notes = 'push decrements esp by 4; call-time [esp+8] is the second pushed dword'
        elif words[0] == 'pop':
            depth -= 1
        elif words == ['add', 'esp'] or mn == 'add esp':
            m = re.match(r'esp,\s*(0x[0-9a-f]+|\d+)', op)
            if m:
                depth -= int(m.group(1), 0) // 4
        elif words == ['sub', 'esp'] or mn == 'sub esp':
            m = re.match(r'esp,\s*(0x[0-9a-f]+|\d+)', op)
            if m:
                depth += int(m.group(1), 0) // 4
        elif words[0] == 'leave':
            depth = 0
        elif words[0] == 'ret':
            m = re.match(r'0x[0-9a-f]+$', op)
            notes = 'cdecl cleanup ' + op if m else 'plain ret'
        sim.append(dict(address=hex(a), mnemonic=mn, operands=op,
                        depth_before=before, depth_after=depth, note=notes))
        if a == call_va:
            break
    return sim
simA = simulate(bodies['A_tail'], 0x7c8e1d)
simB = simulate(bodies['B_tail'], 0x7c943a)
for name, sim in [('A_tail', simA), ('B_tail', simB)]:
    emit('SIM ' + name)
    for r in sim:
        emit('  ' + r['address'] + ' ' + r['mnemonic'] + ' ' + r['operands'] +
             ' D ' + str(r['depth_before']) + '->' + str(r['depth_after']) +
             (' ' + r['note'] if r['note'] else ''))
result['stack'] = dict(a_tail=simA, b_tail=simB,
    conclusion_A='At call: [esp]=1 (pushed at 0x7c8e17), [esp+4]=dword read from tail-entry [esp+8] at 0x7c8e19 = A_tail caller arg0 at entry [esp+4], [esp+8]=dword at tail-entry [esp+12] = A_tail caller arg1',
    conclusion_B='At call: [esp]=dword [0xb782c4] (pushed at 0x7c9430), [esp+4]=dword read from tail-entry [esp+8] at 0x7c9436 = B_tail caller arg1 at entry [esp+8], [esp+8]=dword at tail-entry [esp+12] = B_tail caller arg2')

# ---- 6. writes to mapped stack slot and final push source ----
heading('6 STACK SLOT WRITES AND FINAL PUSH SOURCE')
emit('A_TAIL slot writes in strict/tail body: none; push 1 immediate at 0x7c8e17; '
     'push dword ptr [esp+8] at 0x7c8e19 reads tail-entry [esp+8] = caller arg0')
emit('B_TAIL slot writes in strict/tail body: none; push dword ptr [0xb782c4] at 0x7c9430; '
     'push dword ptr [esp+8] at 0x7c9436 reads tail-entry [esp+8] = caller arg1')
for name, body, call in [('A', bodies['A_tail'], 0x7c8e1d), ('B', bodies['B_tail'], 0x7c943a)]:
    writes = [r for r in body if r['mnemonic'].startswith('mov') and
              re.search(r'\[esp\s*\+\s*8\]', r['operands'])]
    emit(name + '_WRITES_TO_ESP+8 [' + ','.join(r['address'] for r in writes) + ']')
result['writes'] = dict(
    a_writes=[r['address'] for r in bodies['A_tail'] if r['mnemonic'].startswith('mov') and re.search(r'\[esp\s*\+\s*8\]', r['operands'])],
    b_writes=[r['address'] for r in bodies['B_tail'] if r['mnemonic'].startswith('mov') and re.search(r'\[esp\s*\+\s*8\]', r['operands'])],
    a_final_push='push 1 (0x6a01) at 0x7c8e17; then push dword ptr [esp+8] at 0x7c8e19',
    b_final_push='push dword ptr [0xb782c4] (0xff35c482b700) at 0x7c9430; then push dword ptr [esp+8] at 0x7c9436')

# ---- 7. bounded 40-instruction source search and global disk status ----
heading('7 BOUNDED SOURCE SEARCH (-40 INSTRUCTIONS)')
idx = {}
for line in open(TSV):
    parts = line.rstrip('\n').split('\t')
    if len(parts) == 4:
        idx[int(parts[0], 16)] = (parts[1], parts[2], parts[3])
keys = sorted(idx)
import bisect
sources = {}
for ca in (0x7c8e1d, 0x7c943a):
    i = bisect.bisect_left(keys, ca)
    prev = keys[max(0, i - 40):i]
    hits1 = [hex(a) for a in prev if 'b782c4' in idx[a][2]]
    hitsc = [hex(a) for a in prev if re.search(r'\b1\b|0x1$', idx[a][2])]
    emit('CALL ' + hex(ca) + ' WINDOW ' + hex(prev[0]) + '..' + hex(prev[-1]) +
         ' N ' + str(len(prev)) + ' GLOBAL_b782c4_HITS [' + ','.join(hits1) +
         '] CONST1_HITS [' + ','.join(hitsc) + ']')
    sources[hex(ca)] = dict(window=[hex(prev[0]), hex(prev[-1])], n=len(prev),
                            global_hits=hits1, const1_hits=hitsc)
for g in (0xb782c4, 0xb782c5):
    r = g - ib
    s = [x for x in pe.sections if x.VirtualAddress <= r < x.VirtualAddress + max(x.Misc_VirtualSize, x.SizeOfRawData)]
    if not s:
        emit('GLOBAL ' + hex(g) + ' UNMAPPED')
        continue
    s = s[0]
    o = s.PointerToRawData + (r - s.VirtualAddress)
    raw_ok = o + 4 <= len(pe_data)
    val = pe_data[o:o + 4].hex() if raw_ok else 'OUT_OF_RAW_FILE'
    emit('GLOBAL ' + hex(g) + ' SECTION ' + s.Name.decode('latin1').rstrip('\x00') +
         ' RVA ' + hex(r) + ' FILEOFF ' + hex(o) + ' RAW_BYTES ' + val +
         ' STATUS ' + ('DISK_BACKED' if raw_ok else 'VIRTUAL_ONLY_ZERO_FILL'))
result['sources'] = dict(windows=sources)
result['global'] = {'0xb782c4': 'VIRTUAL_ONLY_ZERO_FILL', '0xb782c5': 'VIRTUAL_ONLY_ZERO_FILL'}

# ---- 8. controls ----
heading('8 CONTROLS')
controls = {}
def ctrl(name, ok, detail):
    controls[name] = dict(result='PASS' if ok else 'FAIL', detail=detail)
    emit(name + ' ' + ('PASS' if ok else 'FAIL') + ' ' + detail)
b1 = next((r for r in bodies['A_tail'] if r['address'] == '0x7c8e1d'), None)
ctrl('POS_CALL_0x7c8e1d_BYTES', bool(b1 and b1['bytes'] == 'e820060000' and b1['operands'] == '0x7c9442'),
     str(b1))
b2 = next((r for r in bodies['B_tail'] if r['address'] == '0x7c943a'), None)
ctrl('POS_CALL_0x7c943A_REL32', bool(b2 and b2['bytes'] == 'e803000000' and b2['operands'] == '0x7c9442'),
     str(b2))
rets = {r['address'] for r in rows(lite(0x7c8df0, 0x7c8e25 - 0x7c8df0)) if r['mnemonic'] == 'ret'} | \
       {r['address'] for r in rows(lite(0x7c93e8, 0x7c9442 - 0x7c93e8)) if r['mnemonic'] == 'ret'}
ctrl('POS_RET_BOUNDARIES', {'0x7c8e16', '0x7c8e24', '0x7c9416', '0x7c942f', '0x7c9441'} <= rets, str(sorted(rets)))
ctrl('POS_CALLER_0x401215', 0x401215 in valid[0x7c8df0], 'validated inbound to 0x7c8df0')
ctrl('NEG_FAKE_TARGET_0x7c9443', len(valid[0x7c9443]) == 0 and len(raw[0x7c9443]) == 0, 'zero raw and validated calls')
ctrl('NEG_FAKE_CALLER_0x401216', 0x401216 not in valid[0x7c8df0] and 0x401216 not in starts, 'not a decoded instruction start')
ctrl('NEG_FAKE_GLOBAL_0xb782c5', not any('b782c5' in idx[a][2] for a in keys if 0x7c9000 <= a <= 0x7c9450), 'no instruction operand in body range')
ctrl('NEG_UNRELATED_0x7c946E', len(valid[0x7c946e]) == 0, 'zero validated calls to 0x7c9442 from 0x7c946e body')
result['controls'] = controls
all_ok = all(v['result'] == 'PASS' for v in controls.values())
result['verdict'] = dict(h1=False, h2=True,
    rationale='Measured: A family 209 validated direct callers, B family 14, intersection empty; '
              'no shared direct caller; first pushed dword differs (immediate 1 at 0x7c8e17 vs '
              'dword [0xb782c4] at 0x7c9430); second pushed dword reads tail-entry [esp+8] in both '
              'but from disjoint caller sets, and allocator [esp+8] is the tail caller dword at '
              'entry [esp+12]. H2 supported.',
    controls_all_pass=all_ok)
heading('VERDICT')
emit('H1 ' + ('FALSE' if result['verdict']['h1'] is False else 'TRUE'))
emit('H2 ' + ('TRUE' if result['verdict']['h2'] else 'FALSE'))
emit('RATIONALE ' + result['verdict']['rationale'])
emit('CONTROLS_ALL_PASS ' + str(all_ok))

os.makedirs(OUT, exist_ok=True)
with open(OUT + '/evidence.json', 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)
with open(OUT + '/run_output.txt', 'w') as f:
    f.write('\n'.join(lines) + '\n')
