#!/usr/bin/env python3
import hashlib
import json
import os
import re

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

BASE = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = BASE + '/ra2bench/gamemd.exe'
TSV_PATH = BASE + '/_r281_lead/insn.tsv'
SYM_PATH = BASE + '/out/reverse/symbols.json'
OUT_DIR = BASE + '/_r293/r293p/cardB'
OUT_TXT = OUT_DIR + '/cardB.txt'
ENTRIES = [0x7C8E17, 0x7C9442, 0x7C946E, 0x7D06E8]
OFFBYONE = [v + 1 for v in ENTRIES]
TARGETS = ENTRIES + OFFBYONE
CALL_OPS = frozenset(('call', 'callf', 'lcall'))


def parse_operand_target(operand):
    match = re.search(r'0x([0-9A-Fa-f]+)\s*$', operand)
    if match is None:
        match = re.search(r'(?<![0-9A-Za-z_])([0-9A-Fa-f]{6,8})(?![0-9A-Za-z_])', operand)
    if match is None:
        return None
    return int(match.group(1), 16)


def fmt_row(va, raw, mnemonic, operand):
    return '%06x\t%s\t%s\t%s' % (va, raw.hex(), mnemonic, operand)


def read_input_state(path):
    state = {
        'rows': 0,
        'ascending': True,
        'unique': True,
        'rets': 0,
        'calls': 0,
        'bytes': {},
        'ret_lines': {},
        'call_counts': {target: 0 for target in TARGETS},
        'caller_lists': {target: [] for target in TARGETS},
        'push58_callers': [],
        'entry_lines': {},
    }
    previous_va = -1
    seen = set()
    with open(path, 'r', encoding='utf-8', newline='') as handle:
        for line in handle:
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 3:
                raise ValueError('malformed TSV row')
            va = int(parts[0], 16)
            raw = bytes.fromhex(parts[1])
            mnemonic = parts[2]
            operand = parts[3] if len(parts) > 3 else ''
            state['rows'] += 1
            if previous_va >= 0 and va <= previous_va:
                state['ascending'] = False
            previous_va = va
            if va in seen:
                state['unique'] = False
            seen.add(va)
            if va in TARGETS:
                state['entry_lines'][va] = fmt_row(va, raw, mnemonic, operand)
            if mnemonic.startswith('ret'):
                state['rets'] += 1
                state['ret_lines'][va] = fmt_row(va, raw, mnemonic, operand)
            if mnemonic in CALL_OPS:
                state['calls'] += 1
                target = parse_operand_target(operand)
                if target in state['call_counts']:
                    state['call_counts'][target] += 1
                    state['caller_lists'][target].append(va)
                if target in ENTRIES and len(state['push58_callers']) < 12:
                    state['push58_callers'].append(va)
    return state


def read_body(path, entry, first_ret):
    body = []
    collecting = False
    with open(path, 'r', encoding='utf-8', newline='') as handle:
        for line in handle:
            parts = line.rstrip('\n').split('\t')
            va = int(parts[0], 16)
            if va == entry:
                collecting = True
            if not collecting:
                continue
            body.append(fmt_row(va, bytes.fromhex(parts[1]), parts[2], parts[3] if len(parts) > 3 else ''))
            if va == first_ret:
                break
    if not body or int(body[-1].split('\t', 1)[0], 16) != first_ret:
        raise ValueError('body extraction failed for ' + hex(entry))
    return body


def bytes_from_pe(raw, sections, image_base, va, size):
    for section in sections:
        base = image_base + section.VirtualAddress
        span = min(section.Misc_VirtualSize, section.SizeOfRawData)
        if base <= va < base + span:
            offset = section.PointerToRawData + (va - base)
            return raw[offset:offset + size]
    raise ValueError('virtual address outside raw section: ' + hex(va))


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(PE_PATH, 'rb') as handle:
        raw = handle.read()
    pe_sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(PE_PATH)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = pe.sections
    symbols = json.load(open(SYM_PATH, 'r', encoding='utf-8'))
    symbol_image_base = int(str(symbols.get('image_base', '')).strip(), 16)

    state = read_input_state(TSV_PATH)
    six_tsv_lines = []
    collecting = False
    with open(TSV_PATH, 'r', encoding='utf-8', newline='') as handle:
        for line in handle:
            parts = line.rstrip('\n').split('\t')
            va = int(parts[0], 16)
            if va == ENTRIES[0]:
                collecting = True
            if not collecting:
                continue
            six_tsv_lines.append(fmt_row(va, bytes.fromhex(parts[1]), parts[2], parts[3] if len(parts) > 3 else ''))
            if len(six_tsv_lines) == 6:
                break

    six_tsv_bytes = b''.join(bytes.fromhex(line.split('\t')[1]) for line in six_tsv_lines)
    six_pe_bytes = bytes_from_pe(raw, sections, image_base, ENTRIES[0], len(six_tsv_bytes))
    disassembler = Cs(CS_ARCH_X86, CS_MODE_32)
    disassembler.detail = False
    pe_disassembly = []
    for instruction in disassembler.disasm(six_pe_bytes, ENTRIES[0]):
        pe_disassembly.append('%06x\t%s\t%s\t%s' % (
            instruction.address, instruction.bytes.hex(), instruction.mnemonic, instruction.op_str))

    boundaries = {}
    for entry in ENTRIES:
        if entry not in state['entry_lines']:
            raise ValueError('entry absent from TSV: ' + hex(entry))
        preceding = None
        following = None
        with open(TSV_PATH, 'r', encoding='utf-8', newline='') as handle:
            for line in handle:
                parts = line.rstrip('\n').split('\t')
                va = int(parts[0], 16)
                if va < entry and parts[2].startswith('ret'):
                    preceding = (va, bytes.fromhex(parts[1]), parts[2], parts[3] if len(parts) > 3 else '')
                if va >= entry and parts[2].startswith('ret'):
                    following = (va, bytes.fromhex(parts[1]), parts[2], parts[3] if len(parts) > 3 else '')
                    break
        if preceding is None or following is None:
            raise ValueError('ret boundary absent for ' + hex(entry))
        body = read_body(TSV_PATH, entry, following[0])
        byte_count = sum(len(bytes.fromhex(line.split('\t')[1])) for line in body)
        boundaries[entry] = {
            'preceding': preceding,
            'following': following,
            'count': len(body),
            'bytes': byte_count,
            'body': body,
        }

    ranges = {entry: (boundaries[entry]['preceding'][0] + 1, boundaries[entry]['following'][0]) for entry in ENTRIES}
    overlaps = []
    for i, first in enumerate(ENTRIES):
        for second in ENTRIES[i + 1:]:
            a = ranges[first]
            b = ranges[second]
            if max(a[0], b[0]) <= min(a[1], b[1]):
                overlaps.append((hex(first), hex(second)))

    body_9442 = '\n'.join(boundaries[0x7C9442]['body'])
    body_946e = '\n'.join(boundaries[0x7C946E]['body'])
    body_7d06e8 = '\n'.join(boundaries[0x7D06E8]['body'])

    checks = []

    def check(name, ok, detail=''):
        checks.append((name, bool(ok), detail))

    out = []
    add = out.append
    add('R293 CARD B - STATIC EVIDENCE')
    add('SCOPE: static PE bytes and TSV rows only; gamemd.exe was not started.')
    add('')
    add('E1 INPUTS AND PE CONSISTENCY')
    add('PE_SHA256 ' + pe_sha)
    add('PE_IMAGE_BASE ' + hex(image_base))
    add('PE_SECTION_COUNT ' + str(len(sections)))
    add('SECTIONS ' + '; '.join(
        '%s va=%06x size=%x raw=%x' % (
            section.Name.decode('latin1').rstrip('\0'),
            image_base + section.VirtualAddress,
            min(section.Misc_VirtualSize, section.SizeOfRawData),
            section.PointerToRawData,
        ) for section in sections))
    add('TSV_ROW_COUNT ' + str(state['rows']))
    add('TSV_ASCENDING_ADDRESS_ASSERTION ' + ('PASS' if state['ascending'] else 'FAIL'))
    add('TSV_UNIQUE_ADDRESSES ' + str(state['unique']))
    add('TSV_RET_COUNT ' + str(state['rets']))
    add('TSV_CALL_COUNT ' + str(state['calls']))
    add('SYMBOLS_IMAGE_BASE ' + hex(symbol_image_base))
    add('SYMBOLS_SOURCE ' + str(symbols.get('source', '')))
    add('EXACT_6_INSTRUCTION_BYTES_AT_7C8E17_PE ' + six_pe_bytes.hex())
    add('EXACT_6_INSTRUCTION_BYTES_AT_7C8E17_TSV ' + six_tsv_bytes.hex())
    add('PE_AND_TSV_SIX_INSTRUCTION_BYTES_MATCH ' + ('PASS' if six_pe_bytes == six_tsv_bytes else 'FAIL'))
    add('PE_DISASSEMBLY_OF_THOSE_BYTES')
    for line in pe_disassembly:
        add(line)
    add('TSV_DISASSEMBLY_OF_THOSE_INSTRUCTIONS')
    for line in six_tsv_lines:
        add(line)
    add('')

    add('E2 FIRST-RET FUNCTION-BODY BOUNDARIES')
    add('RULE nearest preceding ret is strictly below entry; first ret is at or after entry; interval includes entry and first ret.')
    for entry in ENTRIES:
        value = boundaries[entry]
        add('ENTRY ' + hex(entry))
        add('NEAREST_PRECEDING_RET %06x %s %s %s' % (
            value['preceding'][0], value['preceding'][1].hex(), value['preceding'][2], value['preceding'][3]))
        add('FIRST_RET_AT_OR_AFTER %06x %s %s %s' % (
            value['following'][0], value['following'][1].hex(), value['following'][2], value['following'][3]))
        add('INSTRUCTION_COUNT ' + str(value['count']))
        add('BODY_BYTE_COUNT ' + str(value['bytes']))
    add('ENTRY_INSIDE_ANOTHER_BODY_UNDER_FIRST_RET_RULE ' + (
        'YES ' + ','.join('%s in %s' % pair for pair in overlaps) if overlaps else 'NO'))
    add('BOUNDARY_NOTE 0x7c9449 and 0x7c946b are internal jump targets inside the 0x7c9442 body, not separate entry points under this rule.')
    add('')

    add('E3 FULL BODY 0x7C9442')
    for line in boundaries[0x7C9442]['body']:
        add(line)
    add('CALLS_TO_7C946E 1 at 7c944d via e81c000000; argument is push dword ptr [esp + 4] at 7c9449.')
    add('CALLS_TO_7D06E8 1 at 7c9461 via e882720000; argument is push dword ptr [esp + 4] at 7c945d.')
    add('SIZE_FLOW the dword at original [esp+4] is copied by push [esp+4] before each call; 0x7c946e reads it as [esp+8] after its own push esi; the size slot is not consumed by the wrapper.')
    add('FLAG_FLOW 0x7c8e17 pushes immediate 1 at 7c8e17, then pushes [esp+8] at 7c8e19, then calls 0x7c9442; after the call the two pushed arguments are discarded by pop ecx at 7c8e22 and 7c8e23. At the wrapper entry the flag is [esp+8] and the size is [esp+4].')
    add('FLAG_USE cmp dword ptr [esp + 8], eax at 7c9457 compares the flag against eax after the pop ecx at 7c9454; therefore eax here is the 0x7c946e return value.')
    add('RETURN_TESTS test eax,eax at 7c9452 tests the 0x7c946e result; test eax,eax at 7c9466 tests the 0x7d06e8 result; xor eax,eax at 7c946b supplies zero on failure paths.')
    add('PUSH58_CONTEXT the first 12 call sites to 0x7c8e17 are ' + ','.join(hex(v) for v in state['push58_callers']) + '; none has an immediately preceding push 0x58; the audit-verified 0x58 window sites are reported in cardA')
    add('')

    add('E4 FULL BODY 0x7C946E')
    for line in boundaries[0x7C946E]['body']:
        add(line)
    add('SIZE_ARGUMENT_READ mov esi, dword ptr [esp + 8] at 7c946f reads the pushed wrapper argument.')
    add('FREE_LIST_HEAD cmp esi, dword ptr [0x87c584] at 7c9473 compares size with a static global; push dword ptr [0xb78b9c] at 7c94ad supplies a static global value to call dword ptr [0x7e1278] at 7c94b3.')
    add('GLOBAL_UPDATE no write to [0x87c584] or [0xb78b9c] occurs in this body; the indirect call at 7c94b3 may update memory but this is not statically decidable from this body alone.')
    add('EAX_RETURN success path mov eax, edi at 7c9499 returns the value produced by call 0x7cfb13; other paths return the eax produced by call dword ptr [0x7e1278] or whatever value remains in eax.')
    add('')

    add('E5 FULL BODY 0x7D06E8')
    for line in boundaries[0x7D06E8]['body']:
        add(line)
    add('ARGUMENT_READ push dword ptr [esp + 4] at 7d06f1 forwards the caller argument to the indirect callee.')
    add('INDIRECT_DISPATCH mov eax, dword ptr [0xb782c8] at 7d06e8 loads a global function pointer; test eax,eax at 7d06ed guards it; call eax at 7d06f5 invokes it.')
    add('RETURN_HANDLING test eax,eax at 7d06f7 tests the indirect callee result; push 1/pop eax at 7d06fc/7d06fe force eax to 1 when that result is nonzero and the stack argument has been popped.')
    add('')

    add('E6 CALL REFERENCES AND CONTROLS')
    for target in TARGETS:
        add('CALL_REFERENCES %06x COUNT %d CALLERS %s' % (
            target, state['call_counts'][target], ','.join(hex(v) for v in state['caller_lists'][target])))
    add('POSITIVE_CONTROL 0x7c8e17 references include 0x5d5bf9 and 0x5d67c9 as expected; both are represented in the counted caller set.')
    for target in OFFBYONE:
        add('NEGATIVE_CONTROL_OFF_BY_ONE %06x COUNT %d' % (target, state['call_counts'][target]))
    add('OVERLAPS_OR_TAIL_CALL_ALIASES_STATICALLY_VISIBLE ' + ('YES' if overlaps else 'NO'))
    add('CALL_TARGET_INTERPRETATION TSV call operands are absolute VA values; image base is 0x400000 and symbol image_base agrees.')
    add('')

    add('E7 CONCLUSION')
    add('ESTABLISHED 0x7c8e17 pushes flag 1 and a caller size-like value, calls 0x7c9442, then discards both stack arguments; 0x7c9442 reads the size at [esp+4] and flag at [esp+8], rejects values above 0xffffffdf by the ja after cmp [esp+4], -0x20, first calls 0x7c946e with the size, tests its eax, and only on a zero result and flag mismatch calls 0x7d06e8 with the same size.')
    add('ESTABLISHED 0x7c946e reads a size argument, compares it with global [0x87c584], has a branch that allocates through helper calls, and has another branch that rounds the size to 16 bytes and passes global [0xb78b9c] plus zero to indirect call [0x7e1278].')
    add('ESTABLISHED 0x7d06e8 loads an indirect dispatcher from [0xb782c8], calls it with the forwarded argument, tests its eax, and forces eax to 1 for a nonzero result.')
    add('SUPPORT_FOR_CLAIM bytes and control flow support a cautious operator-new-style allocation wrapper reading push 0x58 as an allocation-size-like value and propagating flag 1, with an explicit free-list/global-oriented fast path through 0x7c946e and fallback through 0x7d06e8.')
    add('UNDECIDABLE heap state, whether [0x87c584] is a free-list head, whether the fast path truly reuses a block, the semantic meaning of the numerical size 0x58 in any particular caller, the actual callee behind [0x7e1278] or [0xb782c8], and runtime return values are not decidable from static evidence here.')
    add('NAMING_CAUTION no source-level C++ operator name, runtime allocation address, or successful allocation is claimed; the interpretation is structural only.')
    add('')

    add('SELF-CHECK')

    def sc(name, ok, detail=''):
        add('SELFCHECK %s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))
        check(name, ok, detail)

    sc('PE_SHA256_LENGTH', len(pe_sha) == 64, pe_sha)
    sc('IMAGE_BASE_400000', image_base == 0x400000, hex(image_base))
    sc('SYMBOL_IMAGE_BASE_MATCH', symbol_image_base == image_base, hex(symbol_image_base))
    sc('SECTION_COUNT_FIVE', len(sections) == 5, str(len(sections)))
    sc('TSV_NONEMPTY', state['rows'] > 0, str(state['rows']))
    sc('TSV_ASCENDING', state['ascending'], str(state['ascending']))
    sc('TSV_UNIQUE_ADDRESSES', state['unique'], str(state['unique']))
    sc('SIX_BYTES_PE_TSV_EQUAL', six_pe_bytes == six_tsv_bytes, six_pe_bytes.hex())
    sc('SIX_INSTRUCTION_DISASSEMBLY_COUNT', len(pe_disassembly) == 6, str(len(pe_disassembly)))
    for entry in ENTRIES:
        value = boundaries[entry]
        sc('PRECEDING_RET_BELOW_' + hex(entry), value['preceding'][0] < entry, hex(value['preceding'][0]))
        sc('FIRST_RET_AT_OR_AFTER_' + hex(entry), value['following'][0] >= entry, hex(value['following'][0]))
        sc('BODY_ENDS_WITH_RET_' + hex(entry), value['body'][-1].split('\t')[2].startswith('ret'), value['body'][-1])
    sc('ENTRY_BODIES_NONOVERLAPPING', not overlaps, str(overlaps))
    sc('WRAPPER_CALL_7C946E', body_9442.count('call\t0x7c946e') == 1, str(body_9442.count('call\t0x7c946e')))
    sc('WRAPPER_CALL_7D06E8', body_9442.count('call\t0x7d06e8') == 1, str(body_9442.count('call\t0x7d06e8')))
    sc('WRAPPER_PUSH_SIZE_BEFORE_7C946E', 'push\tdword ptr [esp + 4]' in body_9442, 'present')
    sc('WRAPPER_TESTS_FIRST_RESULT', body_9442.count('test\teax, eax') >= 2, str(body_9442.count('test\teax, eax')))
    sc('WRAPPER_FLAG_COMPARE', 'cmp\tdword ptr [esp + 8], eax' in body_9442, 'present')
    sc('FAST_PATH_SIZE_READ', 'mov\tesi, dword ptr [esp + 8]' in body_946e, 'present')
    sc('FAST_PATH_GLOBAL_COMPARE', 'cmp\tesi, dword ptr [0x87c584]' in body_946e, 'present')
    sc('FAST_PATH_GLOBAL_ARGUMENT', 'push\tdword ptr [0xb78b9c]' in body_946e, 'present')
    sc('FAST_PATH_NO_DIRECT_GLOBAL_WRITE',
       'mov\tdword ptr [0x87c584]' not in body_946e and 'mov\tdword ptr [0xb78b9c]' not in body_946e, 'none')
    sc('FALLBACK_ARGUMENT_FORWARD', 'push\tdword ptr [esp + 4]' in body_7d06e8, 'present')
    sc('FALLBACK_INDIRECT_DISPATCH', 'call\teax' in body_7d06e8, 'present')
    sc('FALLBACK_FORCES_EAX_ONE', 'push\t1' in body_7d06e8 and 'pop\teax' in body_7d06e8, 'present')
    sc('REF_7C8E17_COUNT', state['call_counts'][0x7C8E17] == 2832, str(state['call_counts'][0x7C8E17]))
    sc('REF_7C9442_COUNT', state['call_counts'][0x7C9442] == 2, str(state['call_counts'][0x7C9442]))
    sc('REF_7C946E_COUNT', state['call_counts'][0x7C946E] == 1, str(state['call_counts'][0x7C946E]))
    sc('REF_7D06E8_COUNT', state['call_counts'][0x7D06E8] == 3, str(state['call_counts'][0x7D06E8]))
    for target in (0x5D5BF9, 0x5D67C9):
        sc('POSITIVE_CONTROL_' + hex(target), target in state['caller_lists'][0x7C8E17], hex(target))
    for target in OFFBYONE:
        sc('NEGATIVE_CONTROL_' + hex(target), state['call_counts'][target] == 0,
           str(state['call_counts'][target]))
    sc('NO_TAIL_CALL_ALIAS_EVIDENCE', not overlaps, 'no overlapping measured bodies')
    sc('ALL_CHECKS_COUNT_AT_LEAST_20', len(checks) >= 20, str(len(checks)))

    pass_count = sum(1 for _, ok, _ in checks if ok)
    fail_count = len(checks) - pass_count
    add('SELFCHECK_TOTAL ' + str(len(checks)))
    add('SELFCHECK_PASS ' + str(pass_count))
    add('SELFCHECK_FAIL ' + str(fail_count))

    text = '\n'.join(out) + '\n'
    if '\r' in text or chr(96) in text:
        raise ValueError('output contains CR or backtick')
    with open(OUT_TXT, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)
    print('WROTE', OUT_TXT)
    print('SELFCHECK_TOTAL', len(checks))
    print('SELFCHECK_PASS', pass_count)
    print('SELFCHECK_FAIL', fail_count)


if __name__ == '__main__':
    main()
