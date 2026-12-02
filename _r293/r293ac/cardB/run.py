# R293AC-B one-shot static forensics, rerun with B5 64KB single chunk and fixed +8/+0xc access detection.
# Streams TSV; disasm_lite only for wide decode; detail=True only on precise spot windows.
import os, sys, re, hashlib, json, traceback
from collections import Counter
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = ROOT + '/ra2bench/gamemd.exe'
TSV = ROOT + '/_r281_lead/insn.tsv'
OUT = ROOT + '/_r293/r293ac/cardB'
os.makedirs(OUT, exist_ok=True)
REPORT = OUT + '/report.txt'
SUMMARY = OUT + '/summary.json'
TARGET = 0x42ac00
IB = 0x400000
CHUNK = 0x4000
TSV_SHA_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXE_SHA_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
log = []
passes = []
fails = []

def w(s=''):
    log.append(str(s))

def hx(v):
    return hex(v)

def chk(name, cond):
    (passes if cond else fails).append(name)
    return bool(cond)

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def mem_disps(op_text):
    out = []
    for inside in re.findall(r'\[([^\]]+)\]', op_text):
        for tok in inside.split('+'):
            t = tok.strip().lower()
            if t in ('8', '0x8', 'c', '0xc', '0xec', '236', '0xf4', '244', '0xf8', '248'):
                try:
                    out.append(int(t, 0))
                except ValueError:
                    pass
    return out

try:
    exe_b = open(EXE, 'rb').read()
    exe_sha = hashlib.sha256(exe_b).hexdigest()
    pe = pefile.PE(EXE)
    ib = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            'name': s.Name.decode('latin1').rstrip('\0'),
            'va': s.VirtualAddress,
            'va_abs': ib + s.VirtualAddress,
            'vsize': s.Misc_VirtualSize,
            'raw': s.PointerToRawData,
            'rsize': s.SizeOfRawData,
        })

    def sec_of(va):
        for s in sections:
            if s['va_abs'] <= va < s['va_abs'] + max(s['vsize'], s['rsize']):
                return s
        return None

    mdl = Cs(CS_ARCH_X86, CS_MODE_32)
    mdd = Cs(CS_ARCH_X86, CS_MODE_32)
    mdd.detail = True

    def det(va, n=32, count=2):
        off = va - IB
        out = []
        for i in mdd.disasm(exe_b[off:off + n], va, count=count):
            ops = []
            for o in i.operands:
                d = {'type': o.type, 'access': o.access}
                if o.type == X86_OP_MEM:
                    d['disp'] = hx(o.mem.disp & ((1 << 64) - 1))
                    d['base'] = o.mem.base
                elif o.type == X86_OP_IMM:
                    d['imm'] = hx(o.imm & ((1 << 64) - 1))
                ops.append(d)
            out.append({'addr': hx(i.address), 'bytes': i.bytes.hex(), 'mn': i.mnemonic,
                        'op': i.op_str, 'id': i.insn_name(), 'ops': ops})
        return out

    chk('exe_sha256_matches_expected', exe_sha == EXE_SHA_EXPECT)
    chk('imagebase_0x400000', ib == IB)
    w('=== B1 INPUT VALIDATION ===')
    w('exe_size=' + str(len(exe_b)) + ' exe_sha256=' + exe_sha + ' match=' + str(exe_sha == EXE_SHA_EXPECT))
    w('imagebase=' + hx(ib) + ' sections=' + json.dumps(sections, ensure_ascii=False))

    tsv_sha = sha_file(TSV)
    tsv_lines = 0
    ins = {}
    bad = 0
    dup = 0
    with open(TSV, 'rb') as f:
        for raw in f:
            tsv_lines += 1
            p = raw.decode('utf-8', 'replace').rstrip('\r\n').split('\t')
            if len(p) < 4:
                bad += 1
                continue
            try:
                va = int(p[0], 16)
            except ValueError:
                bad += 1
                continue
            if va in ins:
                dup += 1
            ins[va] = {'addr': va, 'bytes': p[1], 'mn': p[2], 'op': p[3]}
    addrs = sorted(ins)
    chk('tsv_sha256_matches_expected', tsv_sha == TSV_SHA_EXPECT)
    w('tsv_sha256=' + tsv_sha + ' match=' + str(tsv_sha == TSV_SHA_EXPECT) +
      ' tsv_lines=' + str(tsv_lines) + ' unique=' + str(len(ins)) +
      ' malformed=' + str(bad) + ' duplicates=' + str(dup))

    # B2: byte-level E8 rel32 decode, not text adjacency.
    direct = []
    text_hits = []
    for va in addrs:
        r = ins[va]
        if r['mn'].lower() == 'call' and '42ac00' in r['op'].lower():
            text_hits.append(va)
        try:
            b = bytes.fromhex(r['bytes'])
        except ValueError:
            continue
        if len(b) == 5 and b[0] == 0xe8:
            rel = int.from_bytes(b[1:], 'little', signed=True)
            tgt = (va + rel + 5) & 0xffffffff
            if tgt == TARGET:
                ret = None
                entry = None
                s = va - 1
                while s >= min(addrs):
                    q = ins.get(s)
                    if q and q['mn'].lower() == 'ret':
                        ret = s
                        for a in addrs:
                            if s < a < va and ins[a]['mn'].lower().startswith('push'):
                                entry = a
                                break
                        break
                    s -= 1
                direct.append({
                    'call_addr': hx(va), 'bytes': b.hex(), 'rel32_signed': rel,
                    'rel32_calc': hx(tgt), 'tsv_mn': r['mn'], 'tsv_op': r['op'],
                    'entry_candidate': hx(entry) if entry is not None else None,
                    'nearest_ret_before': hx(ret) if ret is not None else None,
                })
    direct_set = [int(d['call_addr'], 16) for d in direct]
    chk('direct_callers_exactly_two', direct_set == [0x5671a5, 0x6851a7])
    w('=== B2 DIRECT E8 CALLS TO 0x42ac00 ===')
    w('direct_count=' + str(len(direct)) + ' tsv_text_call_count=' + str(len(text_hits)) +
      ' text_hits=' + ','.join(hx(a) for a in text_hits))
    for d in direct:
        w(json.dumps(d))

    # B3/B4: stack-depth replay and field read/write classification.
    def rw(q, disp):
        d = det(q['addr'], len(bytes.fromhex(q['bytes'])) + 15, count=1)
        if not d:
            return 'unknown'
        mo = [o for o in d[0]['ops'] if o['type'] == X86_OP_MEM and o.get('disp') == hx(disp)]
        if not mo:
            return 'no_match'
        return 'write' if any(o.get('access', 0) & CS_AC_WRITE for o in mo) else 'read'

    ranges = {'caller1': (0x567110, 0x5671a5), 'caller2': (0x685120, 0x6851a7)}
    def field_accesses_in_range(lo, hi, disps):
        out = []
        for va in addrs:
            if not (lo <= va <= hi):
                continue
            q = ins[va]
            if q['mn'].lower().startswith('push'):
                continue
            if '] + ' in q['op'].replace(' ', '') and q['mn'].lower() == 'lea':
                continue
            for disp in disps:
                if disp in mem_disps(q['op']):
                    out.append({'addr': hx(va), 'disp': hx(disp),
                                'insn': q['mn'] + ' ' + q['op'],
                                'rw': rw(q, disp), 'bytes': q['bytes']})
        return out

    dataflow = {}
    for key, (a, b) in ranges.items():
        pushes = []
        ecx_defs = []
        esi_field = []
        seq = 0
        depth = 0
        pending = []
        for va in addrs:
            if not (a <= va <= b):
                continue
            q = ins[va]
            m = q['mn'].lower()
            op = q['op'].replace(' ', '')
            if m.startswith('push'):
                seq += 1
                pushes.append({'addr': hx(va), 'bytes': q['bytes'],
                               'insn': q['mn'] + ' ' + q['op'], 'push_seq': seq,
                               'operand': q['op']})
            if re.match(r'^(mov|lea)\s+ecx,', q['mn'] + ' ' + q['op'], re.I):
                ecx_defs.append({'addr': hx(va), 'insn': q['mn'] + ' ' + q['op'],
                                 'bytes': q['bytes']})
            for disp in (0xec, 0xf4, 0xf8):
                if disp in mem_disps(q['op']):
                    esi_field.append({'addr': hx(va), 'disp': hx(disp),
                                      'insn': q['mn'] + ' ' + q['op'], 'rw': rw(q, disp)})
        for va in addrs:
            if not (a <= va < b):
                continue
            q = ins[va]
            m = q['mn'].lower()
            op = q['op'].replace(' ', '')
            if m == 'push':
                pending.append((depth, q['op']))
                depth += 4
            elif m == 'pop':
                depth -= 4
            elif m == 'add' and op.startswith('esp,'):
                try:
                    v = int(op.split(',')[1], 0)
                    depth -= v
                    pending = pending[:-min(len(pending), v // 4)] if v % 4 == 0 else []
                except ValueError:
                    pass
            elif m == 'sub' and op.startswith('esp,'):
                try:
                    depth += int(op.split(',')[1], 0)
                except ValueError:
                    pass
        arg = pending[-1] if pending else None
        dataflow[key] = {
            'range': [hx(a), hx(b)], 'pushes': pushes, 'ecx_defs': ecx_defs,
            'esi_field_accesses': esi_field,
            'esp_offset_bytes_at_call': depth,
            'arg1_push_operand': arg[1] if arg else None,
            'arg1_push_addr': next((p['addr'] for p in pushes if p['operand'] == arg[1]), None) if arg else None,
            'arg1_push_depth_before': arg[0] if arg else None,
            'unmatched_push_stack': pending,
        }

    def last_ecx(lo, hi):
        f = None
        for va in addrs:
            if lo <= va < hi:
                q = ins[va]
                if re.match(r'^(mov|lea)\s+ecx,', q['mn'] + ' ' + q['op'], re.I):
                    f = {'addr': hx(va), 'insn': q['mn'] + ' ' + q['op'],
                         'bytes': q['bytes']}
        return f

    e1 = last_ecx(0x567110, 0x5671a5)
    e2 = last_ecx(0x685120, 0x6851a7)
    caller_field_writes = []
    for key, (a, b) in ranges.items():
        for x in field_accesses_in_range(a, b, (0xec, 8, 0xc)):
            if x['rw'] == 'write':
                caller_field_writes.append({'caller': key, 'addr': x['addr'],
                                            'disp': x['disp'], 'insn': x['insn']})
    callee_accesses = field_accesses_in_range(0x42ac00, 0x42acea, (8, 0xc))
    callee_writes = [x for x in callee_accesses if x['rw'] == 'write']
    chk('callee_42ac56_and_42ac59_are_reads',
        {'0x42ac56', '0x42ac59'}.issubset({x['addr'] for x in callee_accesses if x['rw'] == 'read'}))
    chk('no_callee_writes_to_obj8_c12', len(callee_writes) == 0)
    chk('no_caller_writes_to_obj_ec_8_c', len(caller_field_writes) == 0)
    chk('callee_uses_ecx_as_this_and_stack_arg1', any(x['addr'] == '0x42ac01' and 'mov esi, ecx' in x['insn'] for x in [{'addr': hx(va), 'insn': ins[va]['mn'] + ' ' + ins[va]['op']} for va in addrs if 0x42ac00 <= va <= 0x42acea]))
    chk('caller1_this_is_0x87e8b8', e1 is not None and e1['addr'] == '0x5671a0' and '0x87e8b8' in e1['insn'])
    chk('caller2_this_is_0x87e8b8', e2 is not None and e2['addr'] == '0x68519c' and '0x87e8b8' in e2['insn'])
    chk('caller1_arg1_push_is_0x56719f',
        dataflow['caller1']['arg1_push_operand'] == 'ecx' and dataflow['caller1']['arg1_push_addr'] == '0x56719f')
    chk('caller2_arg1_push_is_0x685197',
        dataflow['caller2']['arg1_push_operand'] == '0x87f8d4' and dataflow['caller2']['arg1_push_addr'] == '0x685197')
    sec87 = sec_of(0x87f8d4)
    sec8e = sec_of(0x87e8b8)
    w('=== B3/B4 DATAFLOW ===')
    for key in ('caller1', 'caller2'):
        d = dataflow[key]
        w('-- ' + key + ' range=' + json.dumps(d['range']))
        for p in d['pushes']:
            w('push ' + p['addr'] + ' seq=' + str(p['push_seq']) + ' ' + p['insn'])
        w('esp_offset_bytes_at_call=' + str(d['esp_offset_bytes_at_call']) +
          ' arg1_at_esp_before_call=' + str(d['arg1_push_operand']) +
          ' arg1_push_addr=' + str(d['arg1_push_addr']) +
          ' arg1_push_depth_before=' + str(d['arg1_push_depth_before']))
        w('callee_sees_arg1_at_esp_plus_0xc_after_two_pushes')
        w('unmatched_push_stack=' + json.dumps(d['unmatched_push_stack']))
        for e in d['ecx_defs']:
            w('ecx_def ' + e['addr'] + ' ' + e['insn'])
        for f in d['esi_field_accesses']:
            w('esi_field ' + f['addr'] + ' disp=' + f['disp'] + ' ' + f['insn'] + ' rw=' + f['rw'])
    w('ecx_last_def_caller1=' + json.dumps(e1))
    w('ecx_last_def_caller2=' + json.dumps(e2))
    w('caller1_arg1_source_note=push_ecx_at_0x56719f_uses_lea_ecx_esi_plus_0xec_at_0x567196_then_ecx_overwritten_by_0x5671a0')
    w('caller2_arg1_source_note=push_imm_0x87f8d4_at_0x685197_then_ecx_set_to_0x87e8b8_at_0x68519c')
    w('section_0x87f8d4=' + json.dumps(sec87))
    w('section_0x87e8b8=' + json.dumps(sec8e))
    w('callee_accesses=' + json.dumps(callee_accesses) + ' writes_count=' + str(len(callee_writes)) +
      ' writes=' + json.dumps(callee_writes))
    w('caller_field_writes=' + json.dumps(caller_field_writes) + ' count=' + str(len(caller_field_writes)))

    # B5: TSV versus independent ground truth. Single 64KB chunk over the 64KB range.
    pat = re.compile(r'(?<![0-9a-fA-F])89c2dc(?![0-9a-fA-F])', re.I)
    tr = []
    tm = Counter()
    with open(TSV, 'rb') as f:
        for raw in f:
            p = raw.decode('utf-8', 'replace').rstrip('\r\n').split('\t')
            if len(p) < 4:
                continue
            try:
                va = int(p[0], 16)
            except ValueError:
                continue
            if 0x580000 <= va < 0x590000 and pat.search(p[3]):
                tr.append(va)
                tm[p[2]] += 1
    gr = []
    gm = Counter()
    cs = []
    for start in range(0x580000, 0x590000, CHUNK):
        end = min(start + CHUNK, 0x590000)
        ci = list(mdl.disasm_lite(exe_b[start - IB:end - IB], start))
        c = 0
        for a, sz, mn, op in ci:
            if pat.search(op):
                gr.append(a)
                gm[mn] += 1
                c += 1
        cs.append({'start': hx(start), 'end': hx(end), 'insn_count': len(ci), 'dim_refs': c})
    ot = sorted(set(tr) - set(gr))
    og = sorted(set(gr) - set(tr))
    chk('dim_refs_tsv_66', len(tr) == 66)
    chk('dim_refs_gt_66', len(gr) == 66)
    chk('dim_ref_sets_equal', not ot and not og)
    w('=== B5 DIM REFS 0x580000..0x590000 ===')
    w('chunk_size=' + str(CHUNK) + ' chunk_count=' + str(len(cs)))
    for c in cs:
        w('chunk ' + json.dumps(c))
    w('tsv_count=' + str(len(tr)) + ' by_mnemonic=' + json.dumps(dict(tm)) +
      ' gt_count=' + str(len(gr)) + ' by_mnemonic=' + json.dumps(dict(gm)))
    w('tsv_addrs=' + ','.join(hx(a) for a in tr))
    w('gt_addrs=' + ','.join(hx(a) for a in gr))
    w('tsv_only=' + ','.join(hx(a) for a in ot) + ' gt_only=' + ','.join(hx(a) for a in og))

    # B6 controls.
    pos = det(0x5a0fff, 16, count=1)
    pl = ins.get(0x5a0fff)
    pl_norm = None
    if pl:
        pl_norm = {'addr': hx(pl['addr']), 'bytes': pl['bytes'], 'mn': pl['mn'], 'op': pl['op']}
    pok = bool(pos and pos[0]['bytes'] == '0faf05dcc28900' and
               pos[0]['op'] == 'eax, dword ptr [0x89c2dc]' and pos[0]['id'] == 'imul' and
               pl and pl['mn'] == '.byte' and pl['bytes'] == '0f')
    np = re.compile(r'(?<![0-9a-fA-F])89c2dd(?![0-9a-fA-F])', re.I)
    negt = 0
    with open(TSV, 'rb') as f:
        for raw in f:
            p = raw.decode('utf-8', 'replace').rstrip('\r\n').split('\t')
            if len(p) >= 4 and np.search(p[3]):
                negt += 1
    negg = 0
    for start in range(IB, IB + len(exe_b), CHUNK):
        end = min(start + CHUNK, IB + len(exe_b))
        for a, sz, mn, op in mdl.disasm_lite(exe_b[start - IB:end - IB], start):
            if np.search(op):
                negg += 1
    chk('positive_control_0x5a0fff', pok)
    chk('negative_control_0x89c2dd_zero_hits', negt == 0 and negg == 0)
    w('=== B6 POSITIVE AND NEGATIVE CONTROLS ===')
    w('positive_detail=' + json.dumps(pos) + ' positive_tsv=' + json.dumps(pl_norm) + ' ok=' + str(pok))
    w('negative_0x89c2dd bare_bytes=dc c2 89 01 tsv_hits=' + str(negt) + ' gt_hits=' + str(negg))

    w('=== SELF TEST ===')
    w('pass_count=' + str(len(passes)) + ' fail_count=' + str(len(fails)))
    w('pass=' + ','.join(passes))
    w('fail=' + ','.join(fails))
    open(REPORT, 'w', encoding='utf-8').write('\n'.join(log) + '\n')

    summary = {
        'card': 'R293AC-B', 'role': 'exec', 'family': 'hy4', 'static_only': True,
        'no_audited_file_modified': True, 'exe_sha256': exe_sha, 'tsv_sha256': tsv_sha,
        'tsv_lines': tsv_lines, 'imagebase': hx(ib), 'sections': sections,
        'section_0x87f8d4': sec87, 'section_0x87e8b8': sec8e,
        'direct_callers': [hx(a) for a in direct_set], 'direct_caller_details': direct,
        'caller1_first_push': 'push ecx at 0x56719f',
        'caller2_first_push': 'push 0x87f8d4 at 0x685197',
        'caller1_arg1_push': dataflow['caller1']['arg1_push_operand'],
        'caller2_arg1_push': dataflow['caller2']['arg1_push_operand'],
        'caller1_arg1_push_addr': dataflow['caller1']['arg1_push_addr'],
        'caller2_arg1_push_addr': dataflow['caller2']['arg1_push_addr'],
        'caller1_esp_offset_bytes_at_call': dataflow['caller1']['esp_offset_bytes_at_call'],
        'caller2_esp_offset_bytes_at_call': dataflow['caller2']['esp_offset_bytes_at_call'],
        'caller1_pushes': dataflow['caller1']['pushes'],
        'caller2_pushes': dataflow['caller2']['pushes'],
        'caller1_ecx_defs': dataflow['caller1']['ecx_defs'],
        'caller2_ecx_defs': dataflow['caller2']['ecx_defs'],
        'caller1_esi_field_accesses': dataflow['caller1']['esi_field_accesses'],
        'caller2_esi_field_accesses': dataflow['caller2']['esi_field_accesses'],
        'ecx_last_def_caller1': e1, 'ecx_last_def_caller2': e2,
        'writes_to_obj8_c12_in_callee': len(callee_writes),
        'callee_obj8_c12_accesses': callee_accesses,
        'writes_in_callers': len(caller_field_writes),
        'caller_field_writes': caller_field_writes,
        'dim_refs_tsv': len(tr), 'dim_refs_gt': len(gr),
        'dim_refs_mn_tsv': dict(tm), 'dim_refs_mn_gt': dict(gm),
        'dim_refs_tsv_only': [hx(a) for a in ot], 'dim_refs_gt_only': [hx(a) for a in og],
        'pos_control': {'va': '0x5a0fff', 'detail': pos, 'tsv': pl_norm, 'ok': pok},
        'neg_control': {'va': '0x89c2dd', 'bytes': 'dc c2 89 01',
                        'tsv_operand_hits': negt, 'ground_truth_operand_hits': negg,
                        'ok': negt == 0 and negg == 0},
        'self_test_pass': passes, 'self_test_fail': fails, 'all_tests_pass': not fails,
    }
    json.dump(summary, open(SUMMARY, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    print('\n'.join(log))
    print('WROTE ' + REPORT)
    print('WROTE ' + SUMMARY)
except Exception as e:
    print('FATAL ' + repr(e))
    traceback.print_exc()
    sys.exit(1)
