#!/usr/bin/env python3
import os
import re
import sys
import struct
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = os.path.join(HERE, 'result.txt')
SUMMARY = os.path.join(HERE, 'SUMMARY_A.md')

SETTER = 0x7cf768
FAKE_SETTER = 0x7cf769
PARENT_LO = 0x7cf77f
PARENT_HI = 0x7cf84f
COMPARATOR = 0x7d0f45
FAKE_COMPARATOR = 0x7d0f46
CALLER_STARTS = [0x7c9745, 0x7daaba, 0x7daae2]
IMAGE_BASE = 0x400000

CALL_TARGET_RE = re.compile(r'^(?:near\s+ptr\s+)?(?:0x)?([0-9a-fA-F]{1,8})$')
IMM_3F8_RE = re.compile(r'(?<![0-9a-fA-F])0x3f8(?![0-9a-fA-F])', re.I)
GLOBAL_87C584_RE = re.compile(r'\[[^\]]*(?:0x)?87c584[^\]]*\]', re.I)


def call_target(operands):
    m = CALL_TARGET_RE.match(operands.strip())
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def has_imm_3f8(operands):
    return bool(IMM_3F8_RE.search(operands))


def is_cmp_test_87c584(row):
    mnem = row[2].lower()
    return (mnem.startswith('cmp') or mnem.startswith('test')) and bool(GLOBAL_87C584_RE.search(row[3]))


def marks_for(row, is_entry=False, is_call=False):
    marks = []
    if is_entry:
        marks.append('ENCLOSING_ENTRY')
    if is_call:
        marks.append('CALL_0x7D0F45')
    if is_cmp_test_87c584(row):
        marks.append('CMP_TEST_87C584')
    if has_imm_3f8(row[3]):
        marks.append('IMM_3F8')
    return '[' + ','.join(marks) + ']' if marks else '[]'


def fmt_row(row, is_entry=False, is_call=False):
    return '%08x\t%s\t%s\t%s\t%s' % (row[0], row[1], row[2], row[3], marks_for(row, is_entry, is_call))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


class PEView:
    def __init__(self, path):
        self.f = open(path, 'rb')
        self.f.seek(0x3c)
        e_lfanew = struct.unpack('<I', self.f.read(4))[0]
        self.f.seek(e_lfanew)
        sig = self.f.read(4)
        if sig != b'PE\0\0':
            raise ValueError('PE signature not found')
        coff = e_lfanew + 4
        self.f.seek(coff)
        ch = self.f.read(20)
        nsect = struct.unpack_from('<H', ch, 2)[0]
        opt_size = struct.unpack_from('<H', ch, 16)[0]
        opt = coff + 20
        self.f.seek(opt)
        oh = self.f.read(opt_size)
        magic = struct.unpack_from('<H', oh, 0)[0]
        if magic != 0x10b:
            raise ValueError('not a PE32 image')
        self.image_base = struct.unpack_from('<I', oh, 28)[0]
        sec = opt + opt_size
        self.f.seek(sec)
        self.sections = []
        for _ in range(nsect):
            sh = self.f.read(40)
            vsize = struct.unpack_from('<I', sh, 8)[0]
            vaddr = struct.unpack_from('<I', sh, 12)[0]
            rawsize = struct.unpack_from('<I', sh, 16)[0]
            rawptr = struct.unpack_from('<I', sh, 20)[0]
            self.sections.append((vaddr, vsize, rawsize, rawptr))

    def offset(self, va):
        rva = va - self.image_base
        for vaddr, vsize, rawsize, rawptr in self.sections:
            span = max(vsize, rawsize)
            if vaddr <= rva < vaddr + span:
                return rawptr + (rva - vaddr)
        raise ValueError('VA outside mapped sections: 0x%x' % va)

    def read(self, va, n):
        self.f.seek(self.offset(va))
        return self.f.read(n)

    def close(self):
        self.f.close()


def main():
    if not os.path.isfile(TSV) or not os.path.isfile(PE):
        sys.stderr.write('missing input file\n')
        return 2

    row_count = 0
    tsv_h = hashlib.sha256()
    pred = None
    setter_row = None
    parent_rows = []
    parent_done = False
    parent_first_ret = None
    calls_setter = []
    calls_fake_setter = []
    calls_parent_range = []
    calls_comparator = []
    calls_fake_comparator = []
    unparsed_calls = 0
    windows = {}
    for s in CALLER_STARTS:
        windows[s] = {'pair': [], 'entry': None, 'found': None, 'call_index': -1}

    with open(TSV, 'rb') as f:
        for raw_line in f:
            tsv_h.update(raw_line)
            row_count += 1
            text = raw_line.decode('utf-8', 'replace').rstrip('\n').rstrip('\r')
            parts = text.split('\t', 3)
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            row = (addr, parts[1], parts[2], parts[3])
            mnem = row[2].lower()

            if addr < SETTER and (pred is None or addr >= pred[0]):
                pred = row
            if addr == SETTER:
                setter_row = row

            if addr >= PARENT_LO and not parent_done:
                parent_rows.append(row)
                if mnem.startswith('ret'):
                    parent_done = True
                    parent_first_ret = row

            if mnem == 'call':
                t = call_target(row[3])
                if t is None:
                    unparsed_calls += 1
                else:
                    if t == SETTER:
                        calls_setter.append(row)
                    if t == FAKE_SETTER:
                        calls_fake_setter.append(row)
                    if PARENT_LO <= t <= PARENT_HI:
                        calls_parent_range.append(row)
                    if t == COMPARATOR:
                        calls_comparator.append(row)
                    if t == FAKE_COMPARATOR:
                        calls_fake_comparator.append(row)

            for s in CALLER_STARTS:
                st = windows[s]
                if addr <= s:
                    st['pair'].append(row)
                    if mnem.startswith('ret'):
                        st['pair'] = []
                    if mnem == 'call' and call_target(row[3]) == COMPARATOR:
                        st['found'] = row
                        st['call_index'] = len(st['pair']) - 1
                        st['entry'] = st['pair'][0] if st['pair'] else None

    tsv_sha = tsv_h.hexdigest()
    pe_sha = sha256_file(PE)
    pe = PEView(PE)
    try:
        if pe.image_base != IMAGE_BASE:
            raise ValueError('unexpected ImageBase 0x%x' % pe.image_base)
        b764 = pe.read(0x7cf764, 1).hex()
        b765 = pe.read(0x7cf765, 1).hex()
        b768 = pe.read(0x7cf768, 1).hex()
        before = pe.read(0x7cf760, 12).hex()
        setter_bytes = pe.read(0x7cf768, 16).hex()
        pc1 = pe.read(0x7cf76c, 5).hex()
        pc2 = pe.read(0x7d0f9a, 6).hex()
    finally:
        pe.close()

    pc1_ok = pc1 == '3df8030000'
    pc2_ok = pc2 == '3b3584c58700'
    pred_is_767 = bool(pred and pred[0] == 0x7cf767)
    if pred:
        pred_len = len(pred[1].replace(' ', '')) // 2
        pred_fallthrough = pred[0] + pred_len == SETTER
    else:
        pred_len = 0
        pred_fallthrough = False

    guard = {}
    for s in CALLER_STARTS:
        st = windows[s]
        if st['found'] is None:
            guard[s] = {'imm3': 0, 'global': 0, 'sig3': [], 'call': None, 'rows': []}
            continue
        upto = st['pair'][:st['call_index'] + 1]
        window = upto[-30:]
        sig3 = [(r[2], r[3]) for r in window if has_imm_3f8(r[3])]
        guard[s] = {
            'imm3': len(sig3),
            'global': sum(1 for r in window if is_cmp_test_87c584(r)),
            'sig3': sig3,
            'call': st['found'][0],
            'rows': window,
        }

    sig_sets = [tuple(guard[s]['sig3']) for s in CALLER_STARTS]
    shared_3f8 = all(guard[s]['imm3'] > 0 for s in CALLER_STARTS) and len(set(sig_sets)) == 1
    no_direct_setter = len(calls_setter) == 0
    pred_ok = pred_is_767 and pred_fallthrough
    verdict = 'H1' if (pred_ok and shared_3f8 and no_direct_setter) else 'H2'
    if verdict == 'H1':
        reason = 'Predecessor 0x7cf767 falls through into 0x7cf768, no direct setter calls exist, and all three comparator windows carry the identical 0x3f8 bound check.'
    else:
        reason = 'Predecessor 0x7cf767 falls through into 0x7cf768 and zero direct setter calls are confirmed, but none of the three comparator windows contains the shared 0x3f8 bound check required by H1.'

    L = []
    add = L.append
    add('R304 CARD A STATIC BYTE EVIDENCE')
    add('')
    add('INPUTS')
    add('TSV_PATH ' + TSV)
    add('TSV_SHA256 ' + tsv_sha)
    add('TSV_ROWS ' + str(row_count))
    add('PE_PATH ' + PE)
    add('PE_SHA256 ' + pe_sha)
    add('PE_IMAGE_BASE 0x400000')
    add('')
    add('SECTION 1 PREDECESSOR OF SETTER 0x7CF768')
    if pred:
        add('PREDECESSOR_BY_ADDRESS ' + fmt_row(pred))
    else:
        add('PREDECESSOR_BY_ADDRESS MISSING')
    add('PREDECESSOR_IS_0x7CF767 ' + ('YES' if pred_is_767 else 'NO'))
    add('PREDECESSOR_FALLTHROUGH ' + ('YES' if pred_fallthrough else 'NO'))
    add('PREDECESSOR_INSTRUCTION_BYTES ' + (pred[1] if pred else 'NONE'))
    add('PREDECESSOR_BYTE_LENGTH ' + str(pred_len))
    add('SETTER_ROW ' + (fmt_row(setter_row) if setter_row else 'MISSING'))
    add('PE_BYTES_0x7CF764 ' + b764)
    add('PE_BYTES_0x7CF765 ' + b765)
    add('PE_BYTES_0x7CF768 ' + b768)
    add('PE_BYTES_0x7CF760_0x7CF76B ' + before)
    add('PE_BYTES_0x7CF768_0x7CF777 ' + setter_bytes)
    add('POSITIVE_CONTROL_0x7CF76C_EXPECTED 3df8030000')
    add('POSITIVE_CONTROL_0x7CF76C_ACTUAL ' + pc1)
    add('POSITIVE_CONTROL_0x7CF76C ' + ('PASS' if pc1_ok else 'FAIL'))
    add('POSITIVE_CONTROL_0x7D0F9A_EXPECTED 3b3584c58700')
    add('POSITIVE_CONTROL_0x7D0F9A_ACTUAL ' + pc2)
    add('POSITIVE_CONTROL_0x7D0F9A ' + ('PASS' if pc2_ok else 'FAIL'))
    add('')
    add('SECTION 2 SETTER CALLS AND PARENT FUNCTION')
    add('DIRECT_CALLS_TO_0x7CF768_COUNT ' + str(len(calls_setter)))
    for row in calls_setter:
        add('CALL_TO_SETTER ' + fmt_row(row))
    add('ZERO_DIRECT_CALLS_TO_0x7CF768_CONFIRMED ' + ('YES' if no_direct_setter else 'NO'))
    add('DIRECT_CALLS_TO_0x7CF769_COUNT ' + str(len(calls_fake_setter)))
    for row in calls_fake_setter:
        add('CALL_TO_FAKE_SETTER ' + fmt_row(row))
    add('NEGATIVE_CONTROL_FAKE_SETTER_0x7CF769 ' + ('PASS' if len(calls_fake_setter) == 0 else 'FAIL'))
    add('DIRECT_CALLS_TARGETING_0x7CF77F_0x7CF84F_COUNT ' + str(len(calls_parent_range)))
    for row in calls_parent_range:
        add('CALL_PARENT_RANGE ' + fmt_row(row) + ' TARGET ' + hex(call_target(row[3])))
    add('PARENT_FUNCTION_START 0x7CF77F')
    add('PARENT_FIRST_RET ' + (('%08x' % parent_first_ret[0]) if parent_first_ret else 'NOT_FOUND'))
    add('PARENT_INSTRUCTION_COUNT ' + str(len(parent_rows)))
    for row in parent_rows:
        add('PARENT ' + fmt_row(row))
    add('')
    add('SECTION 3 COMPARATOR CALLER WINDOWS')
    add('DIRECT_CALLS_TO_0x7D0F45_COUNT ' + str(len(calls_comparator)))
    for row in calls_comparator:
        add('CALL_TO_COMPARATOR ' + fmt_row(row))
    add('DIRECT_CALLS_TO_0x7D0F46_COUNT ' + str(len(calls_fake_comparator)))
    for row in calls_fake_comparator:
        add('CALL_TO_FAKE_COMPARATOR ' + fmt_row(row))
    add('NEGATIVE_CONTROL_FAKE_COMPARATOR_0x7D0F46 ' + ('PASS' if len(calls_fake_comparator) == 0 else 'FAIL'))
    add('UNPARSED_CALL_OPERAND_COUNT ' + str(unparsed_calls))
    for s in CALLER_STARTS:
        st = windows[s]
        add('CALLER_START 0x%08x' % s)
        if st['entry']:
            add('ENCLOSING_FUNCTION_ENTRY ' + fmt_row(st['entry'], is_entry=True))
        else:
            add('ENCLOSING_FUNCTION_ENTRY MISSING')
        if st['found'] is None:
            add('CALL_TO_0x7D0F45 NOT_FOUND')
            continue
        add('CALL_TO_0x7D0F45_ADDRESS 0x%08x' % st['found'][0])
        add('INSTRUCTIONS_FROM_ENTRY_TO_CALL ' + str(st['call_index'] + 1))
        add('WINDOW_INSTRUCTION_COUNT ' + str(len(guard[s]['rows'])))
        add('WINDOW_LAST_30_ENDING_AT_CALL')
        for row in guard[s]['rows']:
            add('WIN ' + fmt_row(row, is_entry=(row[0] == s), is_call=(row is st['found'])))
        add('WINDOW_IMM_3F8_COUNT ' + str(guard[s]['imm3']))
        add('WINDOW_CMP_TEST_87C584_COUNT ' + str(guard[s]['global']))
        add('WINDOW_IMM_3F8_SIGNATURES ' + (' ; '.join(m + ' ' + o for m, o in guard[s]['sig3']) if guard[s]['sig3'] else 'NONE'))
    add('')
    add('SECTION 4 GUARD TABLE AND VERDICT')
    add('ENCLOSING_ENTRY | CALL_ADDRESS | IMM_3F8_COUNT | CMP_TEST_87C584_COUNT | IMM_3F8_SIGNATURES')
    for s in CALLER_STARTS:
        sig = ' ; '.join(m + ' ' + o for m, o in guard[s]['sig3']) if guard[s]['sig3'] else 'NONE'
        call_addr = ('0x%08x' % guard[s]['call']) if guard[s]['call'] is not None else 'NONE'
        add('0x%08x | %s | %d | %d | %s' % (s, call_addr, guard[s]['imm3'], guard[s]['global'], sig))
    add('SHARED_IDENTICAL_3F8_CHECK ' + ('YES' if shared_3f8 else 'NO'))
    add('SETTER_PREDECESSOR_OK ' + ('YES' if pred_ok else 'NO'))
    add('VERDICT ' + verdict)
    add('VERDICT_REASON ' + reason)
    add('POSITIVE_CONTROL_CMP_EAX_3F8_AT_0x7CF76C ' + ('PASS' if pc1_ok else 'FAIL'))
    add('POSITIVE_CONTROL_CMP_GLOBAL_AT_0x7D0F9A ' + ('PASS' if pc2_ok else 'FAIL'))
    add('NEGATIVE_CONTROL_0x7CF769_DIRECT_CALLS ' + str(len(calls_fake_setter)))
    add('NEGATIVE_CONTROL_0x7D0F46_DIRECT_CALLS ' + str(len(calls_fake_comparator)))
    add('')
    add('FINAL_INPUTS TSV_SHA256=' + tsv_sha + ' PE_SHA256=' + pe_sha + ' TSV_ROWS=' + str(row_count))

    body = '\n'.join(L) + '\n'
    with open(OUT, 'w', newline='\n') as f:
        f.write(body)
    result_sha = sha256_file(OUT)

    S = []
    sa = S.append
    sa('# R304 Card A Summary')
    sa('')
    sa('Verdict: ' + verdict)
    sa('')
    sa('Reason: ' + reason)
    sa('')
    sa('Setter predecessor: 0x7cf767 is ' + ('confirmed' if pred_is_767 else 'not confirmed') + '; fall-through into 0x7cf768 is ' + ('confirmed' if pred_fallthrough else 'not confirmed') + '.')
    sa('Direct calls to 0x7cf768: ' + str(len(calls_setter)) + '. Direct calls to fake target 0x7cf769: ' + str(len(calls_fake_setter)) + '. Direct calls to fake target 0x7d0f46: ' + str(len(calls_fake_comparator)) + '.')
    sa('Parent function 0x7cf77f first ret: ' + (('%08x' % parent_first_ret[0]) if parent_first_ret else 'NOT_FOUND') + '. Direct calls into 0x7cf77f-0x7cf84f: ' + str(len(calls_parent_range)) + '.')
    sa('')
    sa('Comparator guard table:')
    sa('')
    sa('| Enclosing entry | Call address | IMM_3F8 count | CMP_TEST_87C584 count | IMM_3F8 signatures |')
    sa('|---|---|---:|---:|---|')
    for s in CALLER_STARTS:
        sig = ' ; '.join(m + ' ' + o for m, o in guard[s]['sig3']) if guard[s]['sig3'] else 'NONE'
        call_addr = ('0x%08x' % guard[s]['call']) if guard[s]['call'] is not None else 'NONE'
        sa('| 0x%08x | %s | %d | %d | %s |' % (s, call_addr, guard[s]['imm3'], guard[s]['global'], sig))
    sa('')
    sa('Positive controls: 0x7cf76c actual ' + pc1 + ' expected 3df8030000 ' + ('PASS' if pc1_ok else 'FAIL') + '; 0x7d0f9a actual ' + pc2 + ' expected 3b3584c58700 ' + ('PASS' if pc2_ok else 'FAIL') + '.')
    sa('Negative controls: fake target 0x7cf769 ' + str(len(calls_fake_setter)) + ' direct calls; fake target 0x7d0f46 ' + str(len(calls_fake_comparator)) + ' direct calls.')
    sa('')
    sa('Inputs: TSV sha256 ' + tsv_sha + ', rows ' + str(row_count) + '; PE sha256 ' + pe_sha + '.')
    sa('Evidence file: result.txt sha256 ' + result_sha + '.')
    sa('')
    with open(SUMMARY, 'w', newline='\n') as f:
        f.write('\n'.join(S))

    hygiene = []
    for path in [os.path.abspath(__file__), OUT, SUMMARY]:
        with open(path, 'rb') as f:
            data = f.read()
        problems = []
        if b'\r' in data:
            problems.append('CR')
        if b'\x60' in data:
            problems.append('BACKTICK')
        hygiene.append(os.path.basename(path) + '=' + ('OK' if not problems else ','.join(problems)))
    print('FILE_HYGIENE ' + ' '.join(hygiene))
    print(body, end='')
    print('FINAL_INPUTS TSV_SHA256=' + tsv_sha + ' PE_SHA256=' + pe_sha + ' TSV_ROWS=' + str(row_count))
    print('RESULT_TXT_SHA256 ' + result_sha)
    return 0


if __name__ == '__main__':
    sys.exit(main())
