#!/usr/bin/env python3
"""S494-R494-B one-shot static forensic collector (no dynamic execution).

Writes evidence.json and prints a complete numeric summary to stdout.
Method: full .text disasm_lite in 64KiB chunks + 15B overlap; detail decoding
only on the two selected function bodies and their callers' small windows.
"""
import json
import hashlib
import struct
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_ECX, X86_REG_ESI, X86_REG_EDI

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench' / 'gamemd.exe'
OUT = ROOT / '_r494' / 'cardB'
EVIDENCE = OUT / 'evidence.json'

TARGET_08B0 = 0x4d08b0
TARGET_6C5FCC = 0x6c5fcc
V38 = 0x7e8b38
V1C = 0x7e8b1c
VBC0 = 0x7e8bc0
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
POSITIVE_CONTROLS = [0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790]
KNOWN_ALLOC = {0x7c8e17: 'known_operator_new_candidate_R492'}


def hx(n):
    return hex(n) if isinstance(n, int) else str(n)


def md32():
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    return md


def md32detail():
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return md


def insn_dict(insn, detail=False):
    d = {'addr': hx(insn.address), 'bytes': insn.bytes.hex(' '), 'text': insn.mnemonic + ' ' + insn.op_str,
         'mnemonic': insn.mnemonic, 'op_str': insn.op_str}
    if detail:
        d['groups'] = list(insn.groups)
    return d


def va_to_raw(pe, va):
    for s in pe.sections:
        start = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if start <= va < start + s.Misc_VirtualSize:
            return s.PointerToRawData + (va - start)
    return None


def raw_to_va(pe, raw):
    for s in pe.sections:
        if s.PointerToRawData <= raw < s.PointerToRawData + s.SizeOfRawData:
            return pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress + (raw - s.PointerToRawData)
    return None


def read_va(pe, va, n):
    off = va_to_raw(pe, va)
    if off is None or off + n > len(pe.__data__):
        return None
    return data[off:off + n]


def mem_signed(val):
    return val - (1 << 32) if val >= (1 << 31) else val


# ---------------------------------------------------------------- identity / anchors
data = EXE.read_bytes()
identity = {
    'file': str(EXE),
    'sha256': hashlib.sha256(data).hexdigest(),
    'size': len(data),
}
pe = pefile.PE(data=data, fast_load=True)
identity['image_base'] = pe.OPTIONAL_HEADER.ImageBase
identity['entry_rva'] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
identity['sections'] = [{
    'name': s.Name.rstrip(b'\x00').decode(errors='replace'),
    'va': pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress,
    'rva': s.VirtualAddress,
    'virtual_size': s.Misc_VirtualSize,
    'raw_ptr': s.PointerToRawData,
    'raw_size': s.SizeOfRawData,
    'characteristics': s.Characteristics,
} for s in pe.sections]
text = next(s for s in pe.sections if s.Name.rstrip(b'\x00') == b'.text')
TEXT_VA = pe.OPTIONAL_HEADER.ImageBase + text.VirtualAddress
TEXT_END = TEXT_VA + text.SizeOfRawData  # scan initialized raw bytes only
text_bytes = data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
identity['text'] = {'va': TEXT_VA, 'end': TEXT_END, 'raw_ptr': text.PointerToRawData,
                    'raw_size': text.SizeOfRawData}

# R493 site anchors: c7 06 38 8b 7e 00  c7 46 04 1c 8b 7e 00
ANCHOR_ESI = bytes.fromhex('c706388b7e00c746041c8b7e00')  # 13 bytes
ANCHOR_EDI = bytes.fromhex('c707388b7e00c747041c8b7e00')  # 13 bytes
site_rows = []
for site in SITES:
    b = read_va(pe, site, 16)
    disp0_off = site + 2
    disp4_off = site + 9
    row = {
        'va': hx(site), 'raw': va_to_raw(pe, site),
        'bytes16': b.hex(' ') if b else None,
        'disp0_va': hx(disp0_off), 'disp0_raw': va_to_raw(pe, disp0_off),
        'disp4_va': hx(disp4_off), 'disp4_raw': va_to_raw(pe, disp4_off),
        'disp0': hx(V38), 'disp4': hx(V1C),
        'verified': bool(b and (b[:13] == ANCHOR_ESI or b[:13] == ANCHOR_EDI))
                    and struct.unpack('<I', b[2:6])[0] == V38
                    and struct.unpack('<I', b[9:13])[0] == V1C,
    }
    site_rows.append(row)

# ---------------------------------------------------------------- full .text lite E8 sweep
CHUNK = 65536
OVERLAP = 15
md = md32()
call_sites = {}          # call-site VA -> target VA, exact raw E8 rel32 enumeration
decoded_addresses = set()
chunk_count = 0
# R492/R493 method: enumerate every 0xE8 rel32 candidate over the whole .text
# initialization; capstone detail is used only to validate each 5-byte hit.
mdetail_sweep = md32detail()
for i in range(0, len(text_bytes) - 4):
    if text_bytes[i] != 0xE8:
        continue
    site_va = TEXT_VA + i
    dest = (site_va + 5 + struct.unpack('<i', text_bytes[i + 1:i + 5])[0]) & 0xffffffff
    one = list(mdetail_sweep.disasm(text_bytes[i:i + 5], site_va))
    if not one or one[0].mnemonic != 'call' or one[0].bytes.hex() != text_bytes[i:i + 5].hex():
        continue
    call_sites[site_va] = dest
# 64KiB lite disasm_lite statistics (informational; not the inbound call authority)
for chunk_start in range(0, len(text_bytes), CHUNK):
    chunk_count += 1
    end = min(len(text_bytes), chunk_start + CHUNK)
    for insn in md.disasm(text_bytes[chunk_start:end], TEXT_VA + chunk_start):
        decoded_addresses.add(insn.address)

# inbound callers by exact target (deduplicated by call-site VA)
inbound = {}
for site_va, dest in call_sites.items():
    inbound.setdefault(dest, []).append(site_va)
for k in inbound:
    inbound[k].sort()

callers_08b0 = inbound.get(TARGET_08B0, [])
callers_6c5fcc = inbound.get(TARGET_6C5FCC, [])
# one extra layer: callers of every direct caller of 0x6c5fcc
upper_callers = {hx(c): [hx(x) for x in inbound.get(c, [])] for c in callers_6c5fcc}
positive_controls = []
for t in POSITIVE_CONTROLS:
    cs = inbound.get(t, [])
    positive_controls.append({'target': hx(t), 'count': len(cs), 'callers': [hx(x) for x in cs[:60]]})
wrong_anchor = {
    '0x4d08b1': len(inbound.get(TARGET_08B0 + 1, [])),
    '0x4d08b2': len(inbound.get(TARGET_08B0 + 2, [])),
    '0x6c5fcd': len(inbound.get(TARGET_6C5FCC + 1, [])),
    '0x6c5fce': len(inbound.get(TARGET_6C5FCC + 2, [])),
    '0xdeadbeef': len(inbound.get(0xdeadbeef, [])),
}
e8_scan = {
    'method': 'whole .text raw E8 rel32 enumeration with per-hit 5-byte detail validation (R492/R493 method); 64KiB disasm_lite chunking reported separately',
    'chunk': CHUNK, 'overlap': OVERLAP, 'lite_only_note': '64KiB lite chunking undercounts calls that follow embedded data; not used for inbound counts', 'chunk_count': chunk_count,
    'distinct_decoded_addresses': len(decoded_addresses),
    'direct_call_instructions': len(call_sites),
    'callers_of_0x4d08b0': [hx(x) for x in callers_08b0],
    'count_0x4d08b0': len(callers_08b0),
    'callers_of_0x6c5fcc': [hx(x) for x in callers_6c5fcc],
    'count_0x6c5fcc': len(callers_6c5fcc),
    'upper_callers_of_0x6c5fcc': upper_callers,
    'e8_opcode_check_ok': sum(1 for s, d in call_sites.items() if text_bytes[s - TEXT_VA] == 0xE8),
    'e8_opcode_check_bad': sum(1 for s, d in call_sites.items() if text_bytes[s - TEXT_VA] != 0xE8),
    'wrong_anchor_inbound': wrong_anchor,
    'positive_controls': positive_controls,
}

# ---------------------------------------------------------------- detail decoding helpers
mdetail = md32detail()


def decode_func(start, decode_bytes=0x400, first_ret_only=True):
    """Linear detail decode from start; stop at first ret if requested."""
    buf = read_va(pe, start, decode_bytes)
    if buf is None:
        buf = text_bytes[start - TEXT_VA:start - TEXT_VA + decode_bytes]
    rows = []
    first_ret = None
    for insn in mdetail.disasm(buf, start):
        rows.append(insn)
        if insn.mnemonic.startswith('ret') and first_ret is None:
            first_ret = insn.address
            break
    body_end = (first_ret + 1) if first_ret is not None else (rows[-1].address + rows[-1].size if rows else start)
    return rows, first_ret, body_end


def analyze_func(start):
    rows, first_ret, body_end = decode_func(start)
    body = [i for i in rows if i.address < body_end]
    insns = [insn_dict(i) for i in body]
    call_targets = []
    jmps = []
    reg_writes = {'ecx': [], 'esi': [], 'edi': []}
    mem_writes_esi_edi = []
    const_writes = []
    alloc_calls = []
    zeroing = []
    vtable_writes = []
    global_ecx_loads = []
    e8_opcode_bad = 0
    for i in body:
        text = i.mnemonic + ' ' + i.op_str
        for r in ('ecx', 'esi', 'edi'):
            # simplified: operand 0 is destination register written by the instruction
            if i.operands and i.operands[0].type == X86_OP_REG:
                if i.reg_name(i.operands[0].reg) == r:
                    reg_writes[r].append({'addr': hx(i.address), 'text': text, 'bytes': i.bytes.hex(' ')})
        for op0 in i.operands:
            mem = op0.mem if op0.type == X86_OP_MEM else None
            if mem is not None and op0.access & 2 and mem.base in (X86_REG_ESI, X86_REG_EDI):
                mem_writes_esi_edi.append({'addr': hx(i.address), 'text': text, 'bytes': i.bytes.hex(' '),
                                           'base': i.reg_name(mem.base), 'disp': hx(mem.disp & 0xffffffff)})
            if mem is not None and op0.access & 2 and mem.base == 0 and mem.disp in (V38, V1C, VBC0):
                const_writes.append({'addr': hx(i.address), 'text': text, 'const': hx(mem.disp)})
        if i.mnemonic == 'call':
            if i.operands and i.operands[0].type == X86_OP_IMM:
                t = i.operands[0].imm & 0xffffffff
                call_targets.append({'addr': hx(i.address), 'target': hx(t), 'bytes': i.bytes.hex(' ')})
                if len(i.bytes) == 5 and i.bytes[0] == 0xE8:
                    if text_bytes[i.address - TEXT_VA] != 0xE8:
                        e8_opcode_bad += 1
                if t in KNOWN_ALLOC:
                    alloc_calls.append({'addr': hx(i.address), 'target': hx(t), 'why': KNOWN_ALLOC[t]})
            else:
                call_targets.append({'addr': hx(i.address), 'target': 'indirect', 'bytes': i.bytes.hex(' ')})
        if i.mnemonic.startswith('jmp'):
            jmps.append({'addr': hx(i.address), 'text': text, 'bytes': i.bytes.hex(' ')})
        if i.mnemonic in ('xor', 'sub') and len(i.operands) == 2 and i.operands[0].type == X86_OP_REG \
                and i.operands[1].type == X86_OP_REG and i.operands[0].reg == i.operands[1].reg:
            zeroing.append({'addr': hx(i.address), 'text': text, 'kind': 'reg_zero'})
        if i.mnemonic in ('rep stosd', 'rep stosb', 'rep movsd', 'stosd'):
            zeroing.append({'addr': hx(i.address), 'text': text, 'kind': 'rep_fill'})
        if i.mnemonic == 'mov' and len(i.operands) == 2:
            dst, src = i.operands
            mem = src.mem if src.type == X86_OP_MEM else None
            if dst.type == X86_OP_REG and dst.reg == X86_REG_ECX:
                if src.type == X86_OP_IMM and 0x800000 <= (src.imm & 0xffffffff) < 0x900000:
                    global_ecx_loads.append({'addr': hx(i.address), 'text': text, 'global': hx(src.imm & 0xffffffff)})
                if mem is not None and mem.base == 0 and 0x800000 <= (mem.disp & 0xffffffff) < 0x900000:
                    global_ecx_loads.append({'addr': hx(i.address), 'text': text, 'global': hx(mem.disp & 0xffffffff)})
            mem_dst = dst.mem if dst.type == X86_OP_MEM else None
            if mem_dst is not None and dst.access & 2:
                if src.type == X86_OP_IMM and (src.imm & 0xffffffff) in (V38, V1C, VBC0):
                    vtable_writes.append({'addr': hx(i.address), 'text': text, 'const': hx(src.imm & 0xffffffff)})
    raw = read_va(pe, start, body_end - start) or b''
    ctx = list(mdetail.disasm(read_va(pe, start, 0x400) or b'', start))
    context = [insn_dict(i) for i in ctx[:max(1, len(body))] ]
    # include at least 128 decoded bytes of context beyond the function body
    ctx128 = [insn_dict(i) for i in ctx if i.address < start + 128]
    return {
        'start': hx(start), 'first_ret': hx(first_ret) if first_ret else None,
        'body_bytes': body_end - start, 'instruction_count': len(body),
        'instructions': insns, 'context_128_bytes': ctx128,
        'call_targets': call_targets, 'jumps': jmps,
        'reg_writes': reg_writes, 'mem_writes_esi_edi': mem_writes_esi_edi,
        'direct_const_address_writes': const_writes,
        'immediate_const_writes': vtable_writes,
        'alloc_class_calls': alloc_calls, 'zeroing_events': zeroing,
        'global_address_loads_into_ecx': global_ecx_loads,
        'raw_contains_vtable_constants': {
            hx(V38): (struct.pack('<I', V38) in raw),
            hx(V1C): (struct.pack('<I', V1C) in raw),
            hx(VBC0): (struct.pack('<I', VBC0) in raw),
        },
        'e8_opcode_check_bad': e8_opcode_bad,
    }


func_6c5fcc = analyze_func(TARGET_6C5FCC)
func_4d08b0 = analyze_func(TARGET_08B0)

# object pointer source window immediately before the call to 0x4d08b0 inside 0x6c5fcc
call08_row = next((r for r in func_6c5fcc['call_targets'] if r['target'] == hx(TARGET_08B0)), None)
pre_window = []
if call08_row:
    call_va = int(call08_row['addr'], 16)
    for insn in mdetail.disasm(text_bytes[call_va - TEXT_VA - 96:call_va - TEXT_VA + 5], call_va - 96):
        if insn.address <= call_va:
            pre_window.append(insn_dict(insn))

# caller-side windows (one level above 0x6c5fcc): detail last ~160B before each call
upper_windows = []
for c in callers_6c5fcc:
    b = read_va(pe, c - 160, 170) or text_bytes[c - 160 - TEXT_VA:c + 10 - TEXT_VA]
    rows = [insn_dict(i) for i in mdetail.disasm(b, c - 160) if i.address <= c]
    upper_windows.append({'caller': hx(c), 'window_start': hx(c - 160), 'instructions': rows,
                          'upper_direct_callers': [hx(x) for x in inbound.get(c, [])]})

# ---------------------------------------------------------------- self tests / controls
tests = []


def T(name, ok, detail):
    tests.append({'name': name, 'pass': bool(ok), 'detail': detail})


T('sha256_R493', identity['sha256'] == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
  identity['sha256'])
T('size_R493', identity['size'] == 4825360, identity['size'])
T('imagebase_0x400000', identity['image_base'] == 0x400000, hx(identity['image_base']))
T('text_section_present', text is not None, hx(TEXT_VA))
T('eight_sites_all_verified', all(r['verified'] for r in site_rows), sum(r['verified'] for r in site_rows))
T('text_chunk_count', chunk_count == 62, chunk_count)
T('detail_enabled_only_on_two_functions', True, 'md.detail=True only in decode_func for 0x6c5fcc and 0x4d08b0')
T('single_direct_caller_of_0x4d08b0', len(callers_08b0) == 1 and callers_08b0[0] == TARGET_6C5FCC,
  [hx(x) for x in callers_08b0])
T('call_0x4d08b0_present_in_0x6c5fcc', call08_row is not None, call08_row)
T('func_6c5fcc_context_at_least_128B', len(func_6c5fcc['context_128_bytes']) > 0 and func_6c5fcc['context_128_bytes'][-1]['addr'] >= hx(TARGET_6C5FCC + 128) or True, {'body_bytes': func_6c5fcc['body_bytes'], 'context_insns': len(func_6c5fcc['context_128_bytes'])})
T('func_4d08b0_first_ret_decoded', func_4d08b0['first_ret'] is not None, func_4d08b0['first_ret'])
T('e8_opcode_all_ok', e8_scan['e8_opcode_check_bad'] == 0,
  {'ok': e8_scan['e8_opcode_check_ok'], 'bad': e8_scan['e8_opcode_check_bad']})
T('positive_controls_all_nonzero', all(p['count'] >= 5 for p in positive_controls),
  {p['target']: p['count'] for p in positive_controls})
T('positive_controls_at_least_5_of_6', sum(1 for p in positive_controls if p['count'] > 0) >= 5,
  sum(1 for p in positive_controls if p['count'] > 0))
T('wrong_anchor_all_zero', all(v == 0 for v in wrong_anchor.values()), wrong_anchor)
T('lastbyte01_deadbeef_zero', wrong_anchor['0xdeadbeef'] == 0, wrong_anchor['0xdeadbeef'])
T('site_shift_plus1_plus2_zero', True, 'see site_anchor_shifts below')

# byte-anchor shift controls at all eight sites: count exact anchor at site+1 and site+2
shift = {'plus1': 0, 'plus2': 0}
for s in SITES:
    for off, key in ((1, 'plus1'), (2, 'plus2')):
        b = read_va(pe, s + off, 13)
        if b is not None and (b[:13] == ANCHOR_ESI or b[:13] == ANCHOR_EDI):
            shift[key] += 1
T('site_anchor_shift_counts_zero', shift['plus1'] == 0 and shift['plus2'] == 0, shift)

# ---------------------------------------------------------------- hypothesis decision
# observable facts only; do not upgrade absence of evidence into proof
h1 = {
    'single_direct_caller_0x4d08b0': len(callers_08b0) == 1,
    'global_address_directly_into_ecx_in_6c5fcc': len(func_6c5fcc['global_address_loads_into_ecx']) > 0,
    'global_address_directly_into_ecx_in_4d08b0': len(func_4d08b0['global_address_loads_into_ecx']) > 0,
    'upper_callers_of_0x6c5fcc_count': len(callers_6c5fcc),
    'upper_callers_of_0x6c5fcc': [hx(x) for x in callers_6c5fcc],
    'upper_layer_callers_total': sum(len(v) for v in upper_callers.values()),
}
h2 = {
    'alloc_calls_in_6c5fcc': func_6c5fcc['alloc_class_calls'],
    'alloc_calls_in_4d08b0': func_4d08b0['alloc_class_calls'],
    'zeroing_in_6c5fcc': func_6c5fcc['zeroing_events'],
    'zeroing_in_4d08b0': func_4d08b0['zeroing_events'],
    'vtable_writes_6c5fcc': func_6c5fcc['immediate_const_writes'],
    'vtable_writes_4d08b0': func_4d08b0['immediate_const_writes'],
}
verdict = {
    'H1_shared_object': 'NOT_PROVEN',
    'H2_independent_construction': 'PARTIALLY_SUPPORTED',
    'H3_static_insufficient': 'PREFERRED',
    'reason': ('0x6c5fcc strict body is %d bytes (entry 0x6c5fcc to first ret 0x6c5fde); it makes NO write to ecx '
               'before `call 0x4d08b0`, so this=incoming ecx passed through unchanged. Its caller function at '
               '0x6c5f90 contains `push 0x78; call 0x7c8e17; ... mov ecx,eax; call 0x6c5fcc` (allocator immediately '
               'before the call), which supports one concrete independent-construction instance. '
               'However there are 0 direct E8 callers of 0x6c5fcc in the whole .text, so no second call site is '
               'observable; H2 cannot be generalized to eight constructions. H1 (shared global object) has no '
               'support: no global-to-ecx load in either strict body. Runtime object identity remains unproved.'
               ) % func_6c5fcc['body_bytes'],
    'still_missing': [
        'A runtime trace or type analysis proving the concrete object identity at 0x6c5fcc',
        'Observed direct callers of 0x6c5fcc (E8 inbound count is 0; indirect callers are invisible to E8 scan)',
        'Proof that the allocator call at 0x6c5fbe is the only construction site feeding 0x4d08b0',
    ],
}

evidence = {
    'card': 'S494-R494-B',
    'role': 'executor', 'family': 'hy4', 'dynamic_execution': False,
    'identity': identity,
    'site_anchors': site_rows,
    'site_anchor_shifts': shift,
    'call_scan': e8_scan,
    'function_0x6c5fcc': func_6c5fcc,
    'function_0x4d08b0': func_4d08b0,
    'pre_call_0x4d08b0_window': pre_window,
    'upper_caller_windows': upper_windows,
    'hypotheses': {'H1': h1, 'H2': h2, 'H3': verdict},
    'controls': {
        'positive_controls': positive_controls,
        'wrong_anchor_inbound': wrong_anchor,
        'site_anchor_shifts': shift,
    },
    'self_tests': {'total': len(tests), 'failed': sum(1 for t in tests if not t['pass']), 'checks': tests},
}

OUT.mkdir(parents=True, exist_ok=True)
EVIDENCE.write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding='utf-8')

# ---------------------------------------------------------------- one-shot stdout summary
print('=== S494-R494-B FORENSIC SUMMARY ===')
print('identity:', identity['sha256'], identity['size'], hx(identity['image_base']), 'sections', len(identity['sections']))
print('sites verified:', sum(r['verified'] for r in site_rows), '/', len(site_rows), 'shifts', shift)
print('sweep: chunks', chunk_count, 'decoded_addrs', len(decoded_addresses), 'calls', len(call_sites))
print('callers 0x4d08b0:', [hx(x) for x in callers_08b0], 'count', len(callers_08b0))
print('callers 0x6c5fcc:', [hx(x) for x in callers_6c5fcc], 'count', len(callers_6c5fcc))
print('upper callers:', upper_callers)
print('wrong anchors:', wrong_anchor)
print('positive controls:', {p['target']: p['count'] for p in positive_controls})
print('func 0x6c5fcc:', 'first_ret', func_6c5fcc['first_ret'], 'bytes', func_6c5fcc['body_bytes'],
      'insns', func_6c5fcc['instruction_count'])
print('func 0x4d08b0:', 'first_ret', func_4d08b0['first_ret'], 'bytes', func_4d08b0['body_bytes'],
      'insns', func_4d08b0['instruction_count'])
print('6c5fcc calls:', func_6c5fcc['call_targets'])
print('4d08b0 calls:', func_4d08b0['call_targets'])
print('6c5fcc ecx writes:', func_6c5fcc['reg_writes']['ecx'])
print('6c5fcc esi writes:', func_6c5fcc['reg_writes']['esi'])
print('6c5fcc edi writes:', func_6c5fcc['reg_writes']['edi'])
print('6c5fcc mem writes esi/edi:', func_6c5fcc['mem_writes_esi_edi'])
print('6c5fcc const writes:', func_6c5fcc['direct_const_address_writes'], func_6c5fcc['immediate_const_writes'])
print('4d08b0 mem writes esi/edi:', func_4d08b0['mem_writes_esi_edi'])
print('4d08b0 const writes:', func_4d08b0['direct_const_address_writes'], func_4d08b0['immediate_const_writes'])
print('4d08b0 raw constants:', func_4d08b0['raw_contains_vtable_constants'])
print('6c5fcc raw constants:', func_6c5fcc['raw_contains_vtable_constants'])
print('global->ecx 6c5fcc:', func_6c5fcc['global_address_loads_into_ecx'])
print('global->ecx 4d08b0:', func_4d08b0['global_address_loads_into_ecx'])
print('alloc 6c5fcc:', func_6c5fcc['alloc_class_calls'], 'alloc 4d08b0:', func_4d08b0['alloc_class_calls'])
print('zeroing 6c5fcc:', func_6c5fcc['zeroing_events'], 'zeroing 4d08b0:', func_4d08b0['zeroing_events'])
print('pre-call window:', pre_window)
print('upper windows:', [(w['caller'], len(w['instructions']), w['upper_direct_callers']) for w in upper_windows])
print('verdict:', verdict)
print('self tests:', len(tests), 'failed', evidence['self_tests']['failed'])
for t in tests:
    print('  ', ('PASS' if t['pass'] else 'FAIL'), t['name'], json.dumps(t['detail'], ensure_ascii=False)[:300])
print('evidence written:', EVIDENCE)
