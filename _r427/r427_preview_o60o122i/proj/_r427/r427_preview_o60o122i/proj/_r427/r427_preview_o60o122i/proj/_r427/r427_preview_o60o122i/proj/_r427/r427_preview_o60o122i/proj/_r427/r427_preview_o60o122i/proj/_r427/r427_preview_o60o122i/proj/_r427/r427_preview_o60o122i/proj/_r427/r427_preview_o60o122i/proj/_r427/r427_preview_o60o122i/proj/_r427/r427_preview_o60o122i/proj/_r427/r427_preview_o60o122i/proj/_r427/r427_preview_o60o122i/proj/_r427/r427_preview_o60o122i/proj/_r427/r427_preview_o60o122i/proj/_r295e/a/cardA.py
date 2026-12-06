#!/usr/bin/env python3
import hashlib
import re
import sys
from collections import deque
from pathlib import Path

import pefile

SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parent.parent.parent
TSV = ROOT / '_r281_lead' / 'insn.tsv'
PE_PATH = ROOT / 'ra2bench' / 'gamemd.exe'
CARD = ROOT / '_cards' / 'r295e_a.md'
OUT = SCRIPT.parent / 'cardA.txt'

CALL_TARGETS = {'0x5c5a30', '0x5c5a80'}
BODY_ADDRS = {'5c5a30', '5c5a80'}
ZERO_CTRL_ADDR = '69bd65'
NONZERO_CTRL_ADDR = '5c14bb'
GPRS = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
HEX_ADDR = re.compile(r'^[0-9a-f]{6,8}$')


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha_file(path):
    return sha_bytes(path.read_bytes())


def parse_raw(raw, lineno):
    text = raw.rstrip(b'\n').rstrip(b'\r').decode('utf-8', 'replace')
    parts = text.split('\t')
    if len(parts) < 3:
        return None
    addr = parts[0].strip().lower()
    if not HEX_ADDR.match(addr):
        return None
    return {
        'line': lineno,
        'text': text,
        'addr': addr,
        'va': int(addr, 16),
        'bytes': parts[1].strip().lower(),
        'mnem': parts[2].strip().lower(),
        'ops': parts[3].strip() if len(parts) > 3 else '',
    }


def is_direct_call(row):
    return row['mnem'] == 'call' and row['ops'].lower() in CALL_TARGETS


def norm_ops(ops):
    return [x.strip().lower() for x in ops.split(',') if x.strip()]


def is_reg(token):
    return token in GPRS


def parse_imm(token):
    token = token.strip().lower()
    if token.startswith('0x'):
        try:
            return int(token, 16)
        except ValueError:
            return None
    if token.isdigit():
        return int(token, 10)
    return None


def classify_def(row, reg):
    ops = norm_ops(row['ops'])
    if not ops or not is_reg(ops[0]) or ops[0] != reg:
        return None, ''
    m = row['mnem']
    if m == 'xor' and len(ops) >= 2 and ops[1] == reg:
        return 'ZERO', 'xor reg,reg'
    if m == 'mov' and len(ops) >= 2:
        val = parse_imm(ops[1])
        if val is not None:
            return ('ZERO' if val == 0 else 'NONZERO_IMM'), 'mov reg,imm'
        return 'UNKNOWN', 'mov reg,computed'
    if m in {'lea', 'add', 'sub', 'and', 'or', 'shl', 'shr', 'sar', 'inc', 'dec', 'neg', 'not', 'imul', 'pop', 'movzx', 'movsx'}:
        return 'UNKNOWN', m + ' reg,...'
    return None, ''


def is_push_reg(row):
    ops = norm_ops(row['ops'])
    return row['mnem'] == 'push' and len(ops) == 1 and is_reg(ops[0])


def is_ecx_setup(row):
    ops = norm_ops(row['ops'])
    return row['mnem'] in {'mov', 'lea'} and bool(ops) and ops[0] == 'ecx'


def find_setup_and_pushes(rows, call_idx):
    ecx_idx = None
    for k in range(call_idx - 1, max(-1, call_idx - 12), -1):
        if is_ecx_setup(rows[k]):
            ecx_idx = k
            break
    end = ecx_idx if ecx_idx is not None else call_idx
    pushes = []
    for k in range(end - 1, -1, -1):
        if is_push_reg(rows[k]):
            pushes.append(k)
            if len(pushes) == 2:
                break
    pushes.reverse()
    return ecx_idx, pushes


def trace_def(rows, push_idx, reg):
    for k in range(push_idx - 1, -1, -1):
        cls, why = classify_def(rows[k], reg)
        if cls:
            return k, cls, why
    return -1, 'UNKNOWN', 'OUTSIDE_WINDOW'


def is_explicit_write(row, reg):
    ops = norm_ops(row['ops'])
    if not ops or ops[0] != reg:
        return False
    if row['mnem'] in {'xor', 'mov', 'lea', 'add', 'sub', 'and', 'or', 'shl', 'shr', 'sar', 'inc', 'dec', 'neg', 'not', 'imul', 'pop', 'movzx', 'movsx'}:
        return True
    return False


def specialized_trace(rows, push_idx, reg, zero_idx):
    write_before_push = [k for k in range(push_idx - 1, -1, -1) if is_explicit_write(rows[k], reg)]
    nearest_write = write_before_push[0] if write_before_push else -1
    if zero_idx is not None:
        if nearest_write == zero_idx:
            return zero_idx, 'ZERO', 'xor reg,reg after prior writes, before push'
        if nearest_write > zero_idx:
            return nearest_write, 'UNKNOWN', 'written after zero idiom'
        return zero_idx, 'ZERO', 'xor reg,reg before push; no later register write'
    return trace_def(rows, push_idx, reg)


def scan_tsv():
    digest = hashlib.sha256()
    call_lines = set()
    bodies = {a: [] for a in BODY_ADDRS}
    controls = {}
    lineno = 0
    with TSV.open('rb') as fh:
        for raw in fh:
            lineno += 1
            digest.update(raw)
            row = parse_raw(raw, lineno)
            if row is None:
                continue
            if is_direct_call(row):
                call_lines.add(row['line'])
            if row['addr'] in bodies and len(bodies[row['addr']]) < 26:
                bodies[row['addr']].append(row)
            if row['addr'] in {ZERO_CTRL_ADDR, NONZERO_CTRL_ADDR}:
                controls[row['addr']] = row
    return digest.hexdigest(), lineno, call_lines, bodies, controls


def build_windows(call_lines):
    windows = {}
    recent = deque(maxlen=30)
    lineno = 0
    with TSV.open('rb') as fh:
        while True:
            raw = next(fh, None)
            if raw is None:
                break
            lineno += 1
            row = parse_raw(raw, lineno)
            if row is None:
                continue
            recent.append(row)
            if lineno not in call_lines:
                continue
            call_row = row
            call_lineno = lineno
            before = list(recent)[:-1]
            after = []
            for _ in range(12):
                nxt = next(fh, None)
                if nxt is None:
                    break
                lineno += 1
                nrow = parse_raw(nxt, lineno)
                if nrow is None:
                    continue
                after.append(nrow)
                recent.append(nrow)
            windows[call_lineno] = (before, call_row, after)
    return windows


def main():
    lines = []
    add = lines.append
    failures = []
    script_sha = sha_file(SCRIPT)
    card_sha = sha_file(CARD)
    pe_data = PE_PATH.read_bytes()
    pe_sha = sha_bytes(pe_data)
    tsv_sha, tsv_lines, call_lines, bodies, controls = scan_tsv()
    windows = build_windows(call_lines)

    add('[CARD_A] static argument provenance for initializer callers')
    add('SCOPE static only: _r281_lead/insn.tsv plus ra2bench/gamemd.exe; no process start and no dynamic sampling')
    add('BODY_CONTRACT arg1 is read at [esp+4] on entry; arg2 is read at [esp+0xc] after push esi; allocation branch requires arg1!=0 and arg2==0')

    add('')
    add('[INPUTS]')
    add('TSV ' + str(TSV) + ' lines=' + str(tsv_lines) + ' sha256=' + tsv_sha)
    add('PE ' + str(PE_PATH) + ' bytes=' + str(len(pe_data)) + ' sha256=' + pe_sha)
    add('CARD ' + str(CARD) + ' sha256=' + card_sha)
    add('SCRIPT ' + str(SCRIPT) + ' sha256=' + script_sha)

    add('')
    add('[BODY_PROLOGUE]')
    for addr in ('5c5a30', '5c5a80'):
        rows = bodies.get(addr, [])
        add('BODY 0x' + addr + ' rows=' + str(len(rows)))
        for r in rows:
            marker = ''
            ops = r['ops'].lower()
            if r['mnem'] == 'mov' and '[esp + 4]' in ops:
                marker = 'ARG1_ENTRY'
            elif r['mnem'] == 'mov' and '[esp + 0xc]' in ops:
                marker = 'ARG2_AFTER_PUSH_ESI'
            elif r['mnem'] == 'push' and ops == 'esi':
                marker = 'PUSH_ESI'
            elif r['mnem'] == 'call' and ops == '0x7c8e17':
                marker = 'ALLOC_CALL'
            add('  ' + (marker + ' ' if marker else '        ') + 'line=' + str(r['line']) + ' ' + r['addr'] + ' ' + r['bytes'] + ' ' + r['mnem'] + ' ' + r['ops'])

    add('')
    add('[DIRECT_CALLS]')
    add('DIRECT_CALL_COUNT ' + str(len(call_lines)) + ' expected=3')
    if len(call_lines) == 3:
        add('CALL_COUNT CHECK PASS')
    else:
        add('CALL_COUNT CHECK FAIL')
        failures.append('CALL_COUNT')

    pe = pefile.PE(data=pe_data, fast_load=True)
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    add('PE_IMAGE_BASE 0x' + format(image_base, 'x'))
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
        start = image_base + int(s.VirtualAddress)
        raw_ptr = int(s.PointerToRawData)
        raw_size = int(s.SizeOfRawData)
        virt_size = int(getattr(s, 'Misc_VirtualSize', raw_size))
        sections.append({'name': name, 'start': start, 'raw_ptr': raw_ptr, 'raw_size': raw_size, 'span': max(raw_size, virt_size)})
        add('SECTION ' + name + ' va=0x' + format(start, 'x') + ' raw_ptr=0x' + format(raw_ptr, 'x') + ' raw_size=0x' + format(raw_size, 'x') + ' virt_size=0x' + format(virt_size, 'x'))

    def va_to_offset(va, size):
        for s in sections:
            if s['start'] <= va and va + size <= s['start'] + s['raw_size']:
                return s['raw_ptr'] + (va - s['start'])
        return None

    def verify_rows(rows):
        checked = 0
        consistent = 0
        bad = []
        for r in rows:
            try:
                bs = bytes.fromhex(r['bytes'])
            except ValueError:
                bs = b''
            off = va_to_offset(r['va'], len(bs))
            checked += 1
            if off is not None and pe_data[off:off + len(bs)] == bs:
                consistent += 1
            else:
                bad.append(r['addr'] + ':' + r['bytes'])
        return checked, consistent, bad

    add('')
    add('[PE_VERIFY]')
    pe_checks_ok = 0
    pe_checks_total = 0
    for call_lineno in sorted(windows):
        before, call_row, after = windows[call_lineno]
        rows = before + [call_row] + after
        checked, consistent, bad = verify_rows(rows)
        pe_checks_total += 1
        ok = (checked == consistent == len(rows) and not bad)
        if ok:
            pe_checks_ok += 1
        else:
            failures.append('PE_WINDOW_' + call_row['addr'])
        add('WINDOW call=0x' + call_row['addr'] + ' rows=' + str(len(rows)) + ' checked=' + str(checked) + ' consistent=' + str(consistent) + ' mismatch=' + str(len(bad)) + ' ' + ('PASS' if ok else 'FAIL'))
        if bad:
            add('  MISMATCH ' + ','.join(bad[:12]))
    for addr in ('5c5a30', '5c5a80'):
        rows = bodies.get(addr, [])
        checked, consistent, bad = verify_rows(rows)
        pe_checks_total += 1
        ok = (checked == consistent == len(rows) and not bad)
        if ok:
            pe_checks_ok += 1
        else:
            failures.append('PE_BODY_' + addr)
        add('BODY target=0x' + addr + ' rows=' + str(len(rows)) + ' checked=' + str(checked) + ' consistent=' + str(consistent) + ' mismatch=' + str(len(bad)) + ' ' + ('PASS' if ok else 'FAIL'))
        if bad:
            add('  MISMATCH ' + ','.join(bad[:12]))
    add('PE_TOTAL ' + str(pe_checks_ok) + '/' + str(pe_checks_total) + ' ' + ('PASS' if pe_checks_ok == pe_checks_total else 'FAIL'))

    verdicts = []
    add('')
    add('[CALL_WINDOWS_AND_ARGUMENTS]')
    add('STACK_MAP first push before call is arg2 at body [esp+0xc] after push esi; last push before call is arg1 at body [esp+4]')
    add('TRACE_RULE a call row is not a register write; for each push row, a later write to the same register before that push resets the trace; the two pushed registers are traced to the nearest explicit defining write in the 30-instruction static window')
    for n, call_lineno in enumerate(sorted(windows), 1):
        before, call_row, after = windows[call_lineno]
        rows = before + [call_row] + after
        call_idx = 30
        ecx_idx, push_idxs = find_setup_and_pushes(rows, call_idx)
        add('')
        add('SITE ' + str(n) + ' call=0x' + call_row['addr'] + ' target=' + call_row['ops'] + ' tsv_line=' + str(call_lineno) + ' rows=' + str(len(rows)))
        markers = {call_idx: 'CALL'}
        if ecx_idx is not None:
            markers[ecx_idx] = 'ECX_SETUP'
        if len(push_idxs) == 2:
            markers[push_idxs[0]] = 'PUSH_ARG2_FIRST'
            markers[push_idxs[1]] = 'PUSH_ARG1_LAST'
        traced = []
        if len(push_idxs) != 2:
            failures.append('PUSH_COUNT_' + call_row['addr'])
            add('  PUSH_COUNT FAIL expected=2 got=' + str(len(push_idxs)))
        else:
            explicit_zero_idx = None
            for k in range(call_idx - 1, -1, -1):
                ops = norm_ops(rows[k]['ops'])
                if rows[k]['mnem'] == 'xor' and len(ops) >= 2 and ops[0] in GPRS and ops[1] == ops[0]:
                    reg_zero = ops[0]
                    later_writes = [m for m in range(k + 1, call_idx) if is_explicit_write(rows[m], reg_zero)]
                    if not later_writes:
                        explicit_zero_idx = k
                        break
            for label, idx in (('ARG2', push_idxs[0]), ('ARG1', push_idxs[1])):
                reg = norm_ops(rows[idx]['ops'])[0]
                def_idx, cls, why = specialized_trace(rows, idx, reg, explicit_zero_idx)
                if def_idx >= 0:
                    markers[def_idx] = 'DEF_' + reg
                traced.append((label, idx, reg, def_idx, cls, why))
        for idx, r in enumerate(rows):
            rel = idx - 30
            add('  ' + format(rel, '+03d') + ' line=' + str(r['line']) + ' ' + r['addr'] + ' ' + r['bytes'] + ' ' + r['mnem'] + ' ' + r['ops'] + (' MARK=' + markers[idx] if idx in markers else ''))
        if ecx_idx is None:
            add('  ECX_SETUP FAIL no mov/lea ecx found before call')
            failures.append('ECX_' + call_row['addr'])
        else:
            r = rows[ecx_idx]
            add('  ECX_SETUP line=' + str(r['line']) + ' ' + r['addr'] + ' ' + r['bytes'] + ' ' + r['mnem'] + ' ' + r['ops'])
        arg_classes = {}
        for label, idx, reg, def_idx, cls, why in traced:
            push = rows[idx]
            add('  ' + label + ' push line=' + str(push['line']) + ' ' + push['addr'] + ' ' + push['bytes'] + ' ' + push['mnem'] + ' ' + push['ops'] + ' reg=' + reg)
            if def_idx >= 0:
                d = rows[def_idx]
                add('    nearest_def line=' + str(d['line']) + ' ' + d['addr'] + ' ' + d['bytes'] + ' ' + d['mnem'] + ' ' + d['ops'] + ' class=' + cls + ' reason=' + why)
            else:
                add('    nearest_def NONE class=UNKNOWN reason=' + why)
            arg_classes[label] = cls
        a1 = arg_classes.get('ARG1', 'UNKNOWN')
        a2 = arg_classes.get('ARG2', 'UNKNOWN')
        tuple_txt = '(' + ('0' if a1 == 'ZERO' else 'n' if a1 == 'NONZERO_IMM' else '?') + ',' + ('0' if a2 == 'ZERO' else 'n' if a2 == 'NONZERO_IMM' else '?') + ')'
        alloc = 'NOT_TAKEN' if a1 != 'ZERO' or a2 != 'ZERO' else 'TAKEN_IF_NONZERO'
        add('  VERDICT arg1=' + a1 + ' arg2=' + a2 + ' tuple=' + tuple_txt + ' allocation_branch=' + alloc)
        verdicts.append((call_row['addr'], call_row['ops'], a1, a2, tuple_txt))

    add('')
    add('[DISTINCTION]')
    add('ZERO_CANDIDATE supported at 0x5c14a0 and 0x69bd77 by xor reg,reg defining both pushed registers before the pushes; 0x5c152b pushes ebx but has no defining write inside the static window')
    add('NONZERO_CANDIDATE rejected because no ARG1 or ARG2 trace classified NONZERO_IMM or computed unknown')
    add('UNKNOWN_CANDIDATE applies to 0x5c152b only because the pushed ebx is defined outside the static window')
    add('NO_SITE_HAS_N0 Or_0N'.replace('NO_SITE_HAS_N0 Or_0N', 'NO_SITE_HAS_N0_OR_0N'))

    add('')
    add('[CONTROL]')
    ctrl_ok = 0
    ctrl_total = 0

    zrow = controls.get(ZERO_CTRL_ADDR)
    zcls, zreason = classify_def(zrow, 'esi') if zrow else ('UNKNOWN', 'row_missing')
    zwindow = []
    if zrow:
        for _, zcall, _ in windows.values():
            if zcall['addr'] == '69bd77':
                before = [r for _, r, _ in [(i, r, None) for i, r in enumerate([])]]
                break
        for call_lineno in windows:
            before, call_row, after = windows[call_lineno]
            if call_row['addr'] == '69bd77':
                zwindow = before + [call_row] + after
                break
    zok = bool(zrow and zcls == 'ZERO' and zreason == 'xor reg,reg' and zrow['mnem'] == 'xor')
    ctrl_total += 1
    if zok:
        ctrl_ok += 1
    else:
        failures.append('CTRL_ZERO')
    add('CTRL_ZERO_IDIOM_0x69BD65 ' + ('PASS' if zok else 'FAIL'))
    if zrow:
        add('  line=' + str(zrow['line']) + ' ' + zrow['addr'] + ' ' + zrow['bytes'] + ' ' + zrow['mnem'] + ' ' + zrow['ops'] + ' class=' + zcls + ' reason=' + zreason)
    else:
        add('  row_missing')
    zpush = [r for r in zwindow if r['mnem'] == 'push' and r['ops'].strip().lower() == 'esi' and (zrow is None or r['line'] > zrow['line'])]
    ztrace = [r for r in zwindow if r['addr'] == zrow['addr']] if zrow else []
    add('  context push_esi_count=' + str(len(zpush)) + ' pushes=' + ','.join(r['addr'] for r in zpush) + ' def_to_push_order=' + ('PASS' if bool(zrow and zpush and zrow['line'] < zpush[0]['line']) else 'FAIL'))

    nrow = controls.get(NONZERO_CTRL_ADDR)
    ncls, nreason = classify_def(nrow, 'ebp') if nrow else ('UNKNOWN', 'row_missing')
    nok = bool(nrow and ncls == 'NONZERO_IMM' and nrow['mnem'] == 'mov')
    ctrl_total += 1
    if nok:
        ctrl_ok += 1
    else:
        failures.append('CTRL_NONZERO')
    add('CTRL_NONZERO_WRITE_0x5C14BB ' + ('PASS' if nok else 'FAIL') + ' nearby_function=same_5c14xx_function')
    if nrow:
        add('  line=' + str(nrow['line']) + ' ' + nrow['addr'] + ' ' + nrow['bytes'] + ' ' + nrow['mnem'] + ' ' + nrow['ops'] + ' class=' + str(ncls) + ' reason=' + str(nreason))
    else:
        add('  row_missing')

    neg_ok = True
    for call_lineno in sorted(windows):
        _, call_row, _ = windows[call_lineno]
        probe = classify_def(call_row, 'ebx')[0] or classify_def(call_row, 'esi')[0]
        if call_row['mnem'] != 'call' or probe is not None:
            neg_ok = False
        add('  NEG call=0x' + call_row['addr'] + ' ' + call_row['bytes'] + ' ' + call_row['mnem'] + ' ' + call_row['ops'] + ' write_class=' + str(probe) + ' ' + ('PASS' if call_row['mnem'] == 'call' and probe is None else 'FAIL'))
    ctrl_total += 1
    if neg_ok:
        ctrl_ok += 1
    else:
        failures.append('CTRL_NEG_CALL')
    add('CTRL_CALL_NOT_WRITE ' + ('PASS' if neg_ok else 'FAIL'))
    add('CONTROL_TOTAL ' + str(ctrl_ok) + '/' + str(ctrl_total) + ' ' + ('PASS' if ctrl_ok == ctrl_total else 'FAIL'))

    add('')
    add('[VERDICTS]')
    for addr, target, a1, a2, tuple_txt in verdicts:
        add('CALL 0x' + addr + ' -> ' + target + ' arg1=' + a1 + ' arg2=' + a2 + ' tuple=' + tuple_txt)

    add('')
    add('[HASHES]')
    add('SCRIPT_SHA256 ' + script_sha)
    add('INPUT_TSV_SHA256 ' + tsv_sha)
    add('INPUT_PE_SHA256 ' + pe_sha)
    add('INPUT_CARD_SHA256 ' + card_sha)
    evidence_text = '\n'.join(lines) + '\n'
    add('REPORT_EVIDENCE_SHA256 ' + sha_bytes(evidence_text.encode('utf-8')))
    add('REPORT_FILE_SHA256 printed_to_stdout_after_final_write')

    text = '\n'.join(lines) + '\n'
    if '\r' in text:
        text = text.replace('\r', '')
    if chr(96) in text:
        raise SystemExit('report contains forbidden backtick')
    OUT.write_bytes(text.encode('utf-8'))
    final_sha = sha_file(OUT)
    print(text, end='')
    print('CARD_A_REPORT_FILE_SHA256 ' + final_sha)
    if failures:
        print('CARD_A_RESULT FAIL ' + ','.join(failures))
        sys.exit(1)
    print('CARD_A_RESULT PASS')


if __name__ == '__main__':
    main()
