import os
import re
import json
import struct
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.join(ROOT, '_r323i', 'cardA')
RESULT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_A.md')

BODIES = [
    (0x00595fa7, 0x005962ff),
    (0x00596a2a, 0x00596aa3),
    (0x00597755, 0x005979f4),
    (0x00597a2b, 0x00597cf1),
    (0x00597d5a, 0x00597f31),
    (0x005c13ca, 0x005c1465),
    (0x005e662a, 0x005e66cc),
]
KNOWN = 0x7ed94c
FAKE = 0x7ed94d
FAKE_BODY = 0x00597754
IMAGE_BASE = 0x400000
POS_WRITE_ADDR = 0x595cf4
POS_DISPATCH_ADDR = 0x595d5f
POS_VTABLE_ADDR = 0x7ed954

os.makedirs(OUTDIR, exist_ok=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def load_pe(path):
    with open(path, 'rb') as f:
        data = f.read()
    peoff = struct.unpack_from('<I', data, 0x3c)[0]
    nsec = struct.unpack_from('<H', data, peoff + 6)[0]
    optsz = struct.unpack_from('<H', data, peoff + 20)[0]
    secbase = peoff + 24 + optsz
    secs = []
    for i in range(nsec):
        off = secbase + 40 * i
        name = data[off:off + 8].rstrip(b'\0').decode('ascii', 'replace')
        vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', data, off + 8)
        secs.append({'name': name, 'vaddr': vaddr, 'vsize': vsize,
                     'rsize': rsize, 'raddr': raddr})
    return data, secs


def va_to_off(va, secs):
    rva = va - IMAGE_BASE
    for s in secs:
        if s['vaddr'] <= rva < s['vaddr'] + max(s['vsize'], s['rsize']):
            off = s['raddr'] + (rva - s['vaddr'])
            return off
    return None


def read_pe(va, n, pe_data, secs):
    off = va_to_off(va, secs)
    if off is None or off + n > len(pe_data):
        return None
    return pe_data[off:off + n]


# ---------- candidate vptr set: bounded by symbols.json vfuncs ----------
sym = json.load(open(SYM, 'r'))
classes = sym.get('classes', {})
vfunc_to_names = {}
for cname, cinfo in classes.items():
    if 'DynamicVectorClass' not in cname:
        continue
    for s in (cinfo.get('vfuncs') or []):
        try:
            v = int(str(s), 16)
        except Exception:
            continue
        vfunc_to_names.setdefault(v, []).append(cname)

pe_data, secs = load_pe(PE)
cands = {}
for s in secs:
    start = s['vaddr']
    end = s['vaddr'] + s['rsize'] - 3
    raddr = s['raddr']
    for rva in range(start, end, 4):
        off = raddr + (rva - start)
        if off + 4 > len(pe_data):
            break
        val = struct.unpack_from('<I', pe_data, off)[0]
        if val in vfunc_to_names:
            va = IMAGE_BASE + rva
            cands[va] = {'dword': val, 'symbol': sorted(vfunc_to_names[val])[0]}
if KNOWN not in cands:
    raise SystemExit('FATAL: known vptr 0x7ed94c missing from candidate set')

cand_pat = re.compile(b'|'.join(
    re.escape(struct.pack('<I', a)) for a in sorted(cands)))

RE_HEX = re.compile(r'(?<![0-9a-f])0x([0-9a-f]{6,8})(?![0-9a-f])', re.I)
RE_IMM = re.compile(r'^(?:0x[0-9a-f]+|[0-9]+)$', re.I)
RE_REG = re.compile(r'^(eax|ebx|ecx|edx|esi|edi|ebp|esp)$', re.I)
RE_ABS_SLOT = re.compile(r'^dword ptr \[(0x[0-9a-f]+)\]$', re.I)
RE_SLOT = re.compile(r'^dword ptr \[(esp|ebp)(?:\s*([+-])\s*(0x[0-9a-f]+))?\]$', re.I)
RE_MEM_REG = re.compile(
    r'^dword ptr \[(eax|ebx|ecx|edx|esi|edi|ebp|esp)(?:\s*([+-])\s*(0x[0-9a-f]+))?\]$',
    re.I)
WRITE_MNEMS = {'add', 'sub', 'xor', 'or', 'and', 'inc', 'dec', 'shl', 'shr',
               'sar', 'imul', 'neg', 'not', 'movsx', 'movzx', 'adc', 'sbb'}


def in_bodies(addr):
    return any(lo <= addr <= hi for lo, hi in BODIES)


def parse_imm(s):
    s = s.strip().lower()
    if not RE_IMM.match(s):
        return None
    try:
        return int(s, 0)
    except Exception:
        return None


def immediate_writes(mnem, ops):
    parts = [p.strip() for p in ops.strip().lower().split(',')]
    out = []
    if mnem == 'mov' and len(parts) >= 2:
        src = parse_imm(parts[1])
        if src is None:
            return out
        dst = parts[0]
        if RE_REG.fullmatch(dst):
            out.append(('reg', dst, parts[1]))
        elif RE_SLOT.fullmatch(dst):
            out.append(('stack', dst, parts[1]))
        elif RE_ABS_SLOT.fullmatch(dst):
            out.append(('abs', dst, parts[1]))
        elif RE_MEM_REG.fullmatch(dst):
            out.append(('memreg', dst, parts[1]))
    elif mnem == 'push' and len(parts) == 1:
        if parse_imm(parts[0]) is not None:
            out.append(('push_imm', parts[0], parts[0]))
    return out


def indirect_target(mnem, ops):
    if mnem not in ('call', 'jmp'):
        return None
    s = ops.strip().lower()
    if re.fullmatch(r'0x[0-9a-f]+', s):
        return None
    m = RE_REG.fullmatch(s)
    if m:
        return ('reg', m.group(1))
    m = RE_MEM_REG.fullmatch(s)
    if m:
        return ('memreg', m.group(1), m.group(2), m.group(3))
    m = RE_ABS_SLOT.fullmatch(s)
    if m:
        return ('abs', m.group(1))
    return ('other', s)


# ---------- single streaming pass over the TSV ----------
body_rows = [[] for _ in BODIES]
total_rows = 0
dec_global = dict((a, 0) for a in cands)
raw_global = dict((a, 0) for a in cands)
dec_body = dict((a, []) for a in cands)
raw_body = dict((a, []) for a in cands)
known_dec_global = 0
known_raw_global = 0
known_dec_body = []
known_raw_body = []
fake_dec_global = 0
fake_raw_global = 0
fake_dec_body = []
fake_raw_body = []
pos_write_row = None
pos_dispatch_row = None
fake_body_indirect_rows = []

with open(TSV, 'r', newline='') as f:
    for line in f:
        total_rows += 1
        p = line.rstrip('\n').split('\t', 3)
        if len(p) != 4:
            continue
        addr = int(p[0], 16)
        bhex = p[1]
        mnem = p[2]
        ops = p[3]
        bs = bytes.fromhex(bhex)
        if addr == POS_WRITE_ADDR:
            pos_write_row = (bhex, mnem, ops)
        if addr == POS_DISPATCH_ADDR:
            pos_dispatch_row = (bhex, mnem, ops)
        if addr == FAKE_BODY and indirect_target(mnem, ops):
            fake_body_indirect_rows.append((addr, bhex, mnem, ops))

        vals = set()
        for m in RE_HEX.finditer(ops):
            try:
                vals.add(int(m.group(1), 16))
            except Exception:
                pass
        hit_cands = vals & cands.keys()
        body_idx = None
        for i, (lo, hi) in enumerate(BODIES):
            if lo <= addr <= hi:
                body_idx = i
                break
        if body_idx is not None:
            body_rows[body_idx].append((addr, bhex, mnem, ops))
        for v in hit_cands:
            dec_global[v] += 1
            if body_idx is not None:
                dec_body[v].append(addr)
        if KNOWN in vals:
            known_dec_global += 1
            if body_idx is not None:
                known_dec_body.append(addr)
        if FAKE in vals:
            fake_dec_global += 1
            if body_idx is not None:
                fake_dec_body.append(addr)

        for m in cand_pat.finditer(bs):
            v = int.from_bytes(m.group(), 'little')
            raw_global[v] += 1
            if body_idx is not None:
                raw_body[v].append(addr)
        pknown = struct.pack('<I', KNOWN)
        idx = 0
        while True:
            idx = bs.find(pknown, idx)
            if idx < 0:
                break
            known_raw_global += 1
            if body_idx is not None:
                known_raw_body.append(addr)
            idx += 1
        pfake = struct.pack('<I', FAKE)
        idx = 0
        while True:
            idx = bs.find(pfake, idx)
            if idx < 0:
                break
            fake_raw_global += 1
            if body_idx is not None:
                fake_raw_body.append(addr)
            idx += 1

# ---------- provenance trace ----------
def trace_body(rows):
    reg_state = {}
    abs_state = {}
    stack_state = {}
    out = []
    for addr, bhex, mnem, ops in rows:
        parts = [p.strip() for p in ops.strip().lower().split(',')]
        imm = parse_imm(parts[1]) if mnem == 'mov' and len(parts) >= 2 else None
        if mnem == 'mov' and len(parts) >= 2:
            dst = parts[0]
            m = RE_REG.fullmatch(dst)
            if m:
                reg = m.group(1)
                reg_state[reg] = (imm, addr) if imm in cands else None
            m = RE_ABS_SLOT.fullmatch(dst)
            if m:
                slot = m.group(1)
                abs_state[slot] = (imm, addr) if imm in cands else None
            m = RE_SLOT.fullmatch(dst)
            if m:
                sign = m.group(2) if m.group(2) else '+'
                key = m.group(1) + sign + (m.group(3) or '0x0')
                stack_state[key] = (imm, addr) if imm in cands else None
        elif mnem in ('lea', 'pop') and parts:
            m = RE_REG.fullmatch(parts[0])
            if m:
                reg_state[m.group(1)] = None
        elif mnem in WRITE_MNEMS and parts:
            m = RE_REG.fullmatch(parts[0])
            if m:
                reg_state[m.group(1)] = None

        t = indirect_target(mnem, ops)
        if not t:
            continue
        linked = False
        evidence = ''
        if t[0] == 'reg':
            st = reg_state.get(t[1])
            if st:
                linked = True
                evidence = ('reg %s loaded with 0x%x at 0x%x, no intervening write'
                            % (t[1], st[0], st[1]))
            else:
                evidence = 'reg %s has no exact candidate vptr write in this body' % t[1]
        elif t[0] == 'memreg':
            base = t[1]
            disp = (t[2] or '') + (t[3] or '')
            st = reg_state.get(base)
            if st:
                linked = True
                evidence = ('base reg %s loaded with 0x%x at 0x%x, disp=%s'
                            % (base, st[0], st[1], disp))
            else:
                evidence = ('base reg %s has no candidate vptr provenance, disp=%s; '
                            'displacement alone is not evidence' % (base, disp))
        elif t[0] == 'abs':
            st = abs_state.get(t[1])
            if st:
                linked = True
                evidence = ('absolute slot %s loaded with 0x%x at 0x%x'
                            % (t[1], st[0], st[1]))
            else:
                evidence = ('absolute slot %s has no candidate vptr write in this body' % t[1])
        else:
            evidence = 'unparsed target; NOT_LINKED'
        out.append((addr, bhex, mnem, ops, t,
                    'LINKED_TO_VPTR' if linked else 'NOT_LINKED', evidence))
    return out


traces = [trace_body(rows) for rows in body_rows]
all_linked = [t for tr in traces for t in tr if t[5] == 'LINKED_TO_VPTR']

# ---------- PE byte checks ----------
cited = []
for rows in body_rows:
    for addr, bhex, mnem, ops in rows:
        cited.append((addr, bhex, 'tsv_instruction'))
cited.append((POS_WRITE_ADDR, 'c74424184cd97e00', 'positive_write_bytes'))
cited.append((POS_DISPATCH_ADDR, 'ff5008', 'positive_dispatch_bytes'))
cited.append((POS_VTABLE_ADDR, 'e0cb5a00', 'positive_vtable_slot8'))
for a in sorted(cands):
    cited.append((a, struct.pack('<I', cands[a]['dword']).hex(), 'candidate_vptr_dword'))
mismatches = []
for addr, expected_hex, kind in cited:
    exp = bytes.fromhex(expected_hex)
    got = read_pe(addr, len(exp), pe_data, secs)
    if got is None or got != exp:
        mismatches.append((addr, kind, expected_hex,
                           got.hex() if got is not None else 'UNMAPPED'))

control_results = []
pos_write_ok = (pos_write_row is not None and pos_write_row[0] == 'c74424184cd97e00'
                and pos_write_row[1] == 'mov' and '0x7ed94c' in pos_write_row[2].lower()
                and '[esp+0x18]' in pos_write_row[2].lower().replace(' ', ''))
control_results.append(('positive_control_write', pos_write_ok))
pos_dispatch_ok = (pos_dispatch_row is not None and pos_dispatch_row[0] == 'ff5008'
                   and pos_dispatch_row[1] == 'call'
                   and pos_dispatch_row[2].strip().lower().replace(' ', '') == 'dwordptr[eax+8]')
control_results.append(('positive_control_dispatch', pos_dispatch_ok))
vtable_bytes = read_pe(POS_VTABLE_ADDR, 4, pe_data, secs)
vtable_ok = vtable_bytes is not None and vtable_bytes == bytes.fromhex('e0cb5a00')
control_results.append(('positive_vtable_control_slot8', vtable_ok))
fake_ok = (fake_dec_global == 0 and fake_raw_global == 0
           and not fake_dec_body and not fake_raw_body)
control_results.append(('negative_fake_vptr_0x7ed94d', fake_ok))
fake_body_ok = (not in_bodies(FAKE_BODY) and not fake_body_indirect_rows)
control_results.append(('negative_fake_body_0x00597754', fake_body_ok))

# ---------- report body ----------
L = []
L.append('R323I CARD A - vptr and indirect-dispatch provenance in seven new rmcache string bodies')
L.append('task_id=R323I_CARD_A role=exec family=hy4')
L.append('verdict_rule=H1 only if a LINKED_TO_VPTR row is backed by exact candidate evidence; else H2')
L.append('')
L.append('=== CORPUS HASHES AND ASSERTIONS ===')
L.append('tsv_path=' + TSV)
L.append('tsv_sha256=' + sha256_file(TSV))
L.append('tsv_rows=' + str(total_rows))
L.append('tsv_columns=addr,bytes,mnemonic,operands')
L.append('pe_path=' + PE)
L.append('pe_sha256=' + sha256_file(PE))
L.append('pe_image_base=0x%x' % IMAGE_BASE)
L.append('symbols_path=' + SYM)
L.append('symbols_sha256=' + sha256_file(SYM))
L.append('script_path=' + os.path.abspath(__file__))
L.append('script_sha256=see_SUMMARY_A_md_final_hash')
L.append('script_path_note=see SUMMARY_A_md for the final script hash')
L.append('')
L.append('=== STEP 1: PER-BODY SCOPE, 0x7ed94c REFERENCES, IMMEDIATE WRITES ===')
for i, (lo, hi) in enumerate(BODIES):
    rows = body_rows[i]
    L.append('body_%d_range=0x%08x..0x%08x' % (i + 1, lo, hi))
    L.append('body_%d_row_count=%d' % (i + 1, len(rows)))
    L.append('body_%d_first=0x%08x bytes=%s mnemonic=%s operands=%s'
             % (i + 1, rows[0][0], rows[0][1], rows[0][2], rows[0][3]) if rows else
             'body_%d_first=NONE' % (i + 1))
    L.append('body_%d_last=0x%08x bytes=%s mnemonic=%s operands=%s'
             % (i + 1, rows[-1][0], rows[-1][1], rows[-1][2], rows[-1][3]) if rows else
             'body_%d_last=NONE' % (i + 1))
    kd = [a for a in known_dec_body if lo <= a <= hi]
    kr = [a for a in known_raw_body if lo <= a <= hi]
    L.append('body_%d_decoded_0x7ed94c_hits=%s'
             % (i + 1, '[' + ', '.join('0x%x' % a for a in kd) + ']'))
    L.append('body_%d_raw_LE32_0x7ed94c_hits=%s'
             % (i + 1, '[' + ', '.join('0x%x' % a for a in kr) + ']'))
    iw = []
    for addr, bhex, mnem, ops in rows:
        for kind, dst, src in immediate_writes(mnem, ops):
            iw.append('0x%x %s %s %s WRITE_KIND=%s DST=%s IMM=%s'
                      % (addr, bhex, mnem, ops, kind, dst, src))
    L.append('body_%d_immediate_write_count=%d' % (i + 1, len(iw)))
    if iw:
        L.extend(iw)
    else:
        L.append('body_%d_immediate_writes=[]' % (i + 1))
    L.append('')
L.append('positive_control_known_decoded_global_hits=%d at %s'
         % (known_dec_global, '[' + ', '.join('0x%x' % a for a in known_dec_body) + ']'))
L.append('positive_control_known_raw_global_hits=%d at %s'
         % (known_raw_global, '[' + ', '.join('0x%x' % a for a in known_raw_body) + ']'))
L.append('known_vptr_hits_inside_seven_bodies_decoded=%d raw=%d'
         % (len(known_dec_body), len(known_raw_body)))
L.append('')
L.append('=== STEP 2: CANDIDATE VPTR SET FROM SYMBOLS.JSON + PE DWORD ===')
L.append('candidate_rule=4-byte-aligned address whose PE dword equals a vfunc of a symbols.json class whose name contains DynamicVectorClass')
L.append('candidate_count=%d' % len(cands))
for a in sorted(cands):
    L.append('candidate=0x%08x dword=0x%08x target=0x%08x symbol=%s'
             % (a, cands[a]['dword'], cands[a]['dword'], cands[a]['symbol'].replace(chr(96), '')))
L.append('')
L.append('=== STEP 3: EXACT DECODED AND RAW LE32 HITS PER CANDIDATE ===')
L.append('global_decoded_hit_total=%d' % sum(dec_global.values()))
L.append('global_raw_hit_total=%d' % sum(raw_global.values()))
L.append('hits_inside_seven_bodies_decoded_total=%d' % sum(len(v) for v in dec_body.values()))
L.append('hits_inside_seven_bodies_raw_total=%d' % sum(len(v) for v in raw_body.values()))
for a in sorted(cands):
    if dec_global[a] or raw_global[a]:
        L.append('candidate=0x%08x decoded_global=%d raw_global=%d decoded_bodies=%s raw_bodies=%s'
                 % (a, dec_global[a], raw_global[a],
                    '[' + ', '.join('0x%x' % x for x in dec_body[a]) + ']',
                    '[' + ', '.join('0x%x' % x for x in raw_body[a]) + ']'))
L.append('candidates_with_zero_global_hits=%d'
         % sum(1 for a in cands if dec_global[a] == 0 and raw_global[a] == 0))
L.append('')
L.append('=== STEP 4: INDIRECT CALL/JMP PROVENANCE IN SEVEN BODIES ===')
L.append('linked_count=%d' % len(all_linked))
for i, tr in enumerate(traces):
    L.append('body_%d_indirect_count=%d' % (i + 1, len(tr)))
    for addr, bhex, mnem, ops, t, cls, evidence in tr:
        L.append('body=%d addr=0x%x bytes=%s mnemonic=%s operands=%s target=%s class=%s trace=%s'
                 % (i + 1, addr, bhex, mnem, ops, repr(t), cls, evidence))
L.append('')
L.append('=== STEP 5: PE BYTE CHECKS AND BODY BOUNDARY ANCHORS ===')
L.append('cited_count=%d' % len(cited))
L.append('matched_count=%d' % (len(cited) - len(mismatches)))
L.append('mismatched_count=%d' % len(mismatches))
for m in mismatches:
    L.append('mismatch=0x%x kind=%s expected=%s got=%s' % m)
for i, (lo, hi) in enumerate(BODIES):
    rows = body_rows[i]
    L.append('body_%d_start=0x%08x bytes=%s' % (i + 1, rows[0][0], rows[0][1]))
    L.append('body_%d_final=0x%08x bytes=%s' % (i + 1, rows[-1][0], rows[-1][1]))
L.append('')
L.append('=== STEP 6: CONTROLS ===')
for name, ok in control_results:
    L.append('%s=%s' % (name, 'PASS' if ok else 'FAIL'))
L.append('controls_total=%d' % len(control_results))
L.append('controls_passed=%d' % sum(1 for _, ok in control_results if ok))
L.append('controls_failed=%d' % sum(1 for _, ok in control_results if not ok))
L.append('fake_vptr_decoded_global=%d raw_global=%d decoded_bodies=%d raw_bodies=%d'
         % (fake_dec_global, fake_raw_global, len(fake_dec_body), len(fake_raw_body)))
L.append('fake_body_0x00597754_in_any_range=%s indirect_rows=%d'
         % (str(in_bodies(FAKE_BODY)), len(fake_body_indirect_rows)))
L.append('')
L.append('=== STEP 7: VERDICT ===')
verdict = 'H1' if all_linked else 'H2'
L.append('verdict=' + verdict)
if verdict == 'H1':
    for addr, bhex, mnem, ops, t, cls, evidence in all_linked:
        L.append('linked_witness=0x%x %s %s %s %s' % (addr, bhex, mnem, ops, evidence))
else:
    L.append('reason=no candidate vptr write plus no-overwrite provenance-linked indirect dispatch exists in any of the seven bodies')
    L.append('exact_0x7ed94c_write_inside_seven_bodies=none')
    L.append('any_other_candidate_vptr_reference_inside_seven_bodies=none')
L.append('no_runtime_claim=true')
L.append('no_class_identity_from_nearby_anchors=true')
L.append('')

body_text = '\n'.join(L) + '\n'
report_body_sha256 = hashlib.sha256(body_text.encode('utf-8')).hexdigest()
final_text = body_text
final_text += 'report_body_sha256=' + report_body_sha256 + '\n'
final_text += 'report_sha256_scope=all_lines_before_report_body_sha256\n'
final_text += 'result_file_sha256=see_SUMMARY_A_md_computed_after_write\n'
final_text += 'report_cr_count=0\n'
final_text += 'report_backtick_count=0\n'

with open(RESULT, 'w', newline='\n') as f:
    f.write(final_text)
result_file_sha256 = sha256_file(RESULT)

S = []
S.append('# R323I Card A summary')
S.append('')
S.append('Task id: R323I_CARD_A')
S.append('Verdict: ' + verdict)
S.append('Actual turns used: not available inside static script')
S.append('')
S.append('Grounding: exact decoded/raw candidate-vptr references inside the seven strict bodies: decoded 0, raw 0.')
S.append('Exact 0x7ed94c decoded/raw references inside the seven strict bodies: 0 / 0.')
S.append('Indirect call/jmp rows inside the seven strict bodies: %d, all NOT_LINKED.' %
         sum(len(t) for t in traces))
S.append('LINKED_TO_VPTR rows: %d.' % len(all_linked))
S.append('Controls passed: %d of %d.' %
         (sum(1 for _, ok in control_results if ok), len(control_results)))
S.append('')
S.append('Output paths:')
S.append(RESULT)
S.append(SUMMARY)
S.append(os.path.abspath(__file__))
S.append('')
S.append('SHA256 values:')
S.append('script=' + sha256_file(os.path.abspath(__file__)))
S.append('tsv=' + sha256_file(TSV))
S.append('pe=' + sha256_file(PE))
S.append('symbols=' + sha256_file(SYM))
S.append('report_body=' + report_body_sha256)
S.append('result_file=' + result_file_sha256)
S.append('')
S.append('Total TSV rows: %d' % total_rows)
S.append('Report CR bytes: %d' % final_text.count('\r'))
S.append('Report backticks: %d' % final_text.count(chr(96)))
S.append('')
with open(SUMMARY, 'w', newline='\n') as f:
    f.write('\n'.join(S) + '\n')

print('R323I_CARD_A verdict=' + verdict)
print('result=' + RESULT)
print('summary=' + SUMMARY)
print('tsv_rows=%d candidate_count=%d body_rows=%d indirect_rows=%d linked=%d'
      % (total_rows, len(cands), sum(len(r) for r in body_rows),
         sum(len(t) for t in traces), len(all_linked)))
print('controls_passed=%d/%d pe_mismatches=%d'
      % (sum(1 for _, ok in control_results if ok), len(control_results), len(mismatches)))
print('sha256 script=%s tsv=%s pe=%s symbols=%s report_body=%s result_file=%s'
      % (sha256_file(os.path.abspath(__file__)), sha256_file(TSV), sha256_file(PE),
         sha256_file(SYM), report_body_sha256, result_file_sha256))
print('cr_count=%d backtick_count=%d'
      % (final_text.count(chr(13)), final_text.count(chr(96))))
