#!/usr/bin/env python3
# S515-R515-B forensic: static evidence collection for 0x887314 write points and vtable chain
import os, sys, json, hashlib, binascii, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

BASE = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(BASE, 'ra2bench/gamemd.exe')
OUT = os.path.join(BASE, '_r515/cardB')

TARGET = 0x887314
ANCHORS = {
    '0x6d4556': 0x6d4556,
    '0x6d455c': 0x6d455c,
    '0x6d455e': 0x6d455e,
    '0x6d456c': 0x6d456c,
    '0x6d4146': 0x6d4146,
}

data = open(EXE, 'rb').read()
file_sha256 = hashlib.sha256(data).hexdigest()
file_size = len(data)
pe = pefile.PE(EXE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\x00').decode('latin1')
    sections.append({
        'name': nm,
        'virtual_address': s.VirtualAddress,
        'virtual_size': s.Misc_VirtualSize,
        'pointer_to_raw_data': s.PointerToRawData,
        'size_of_raw_data': s.SizeOfRawData,
        'characteristics': s.Characteristics,
    })

sec_by_name = {s['name']: s for s in sections}

def rva_to_off(rva):
    for s in sections:
        vsz = max(s['virtual_size'], s['size_of_raw_data'])
        if s['virtual_address'] <= rva < s['virtual_address'] + vsz:
            delta = rva - s['virtual_address']
            off = s['pointer_to_raw_data'] + delta
            if off < len(data):
                return off
    return None

def off_is_virtual_only(va):
    rva = va - image_base
    for s in sections:
        vsz = max(s['virtual_size'], s['size_of_raw_data'])
        if s['virtual_address'] <= rva < s['virtual_address'] + vsz:
            delta = rva - s['virtual_address']
            return delta >= s['size_of_raw_data']
    return True

def va_to_off(va):
    return rva_to_off(va - image_base)

def va_section(va):
    rva = va - image_base
    for s in sections:
        vsz = max(s['virtual_size'], s['size_of_raw_data'])
        if s['virtual_address'] <= rva < s['virtual_address'] + vsz:
            return s['name']
    return None

text = sec_by_name['.text']
TEXT_VA = image_base + text['virtual_address']
TEXT_OFF = text['pointer_to_raw_data']
TEXT_LEN = text['size_of_raw_data']

md = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md.detail = True

# ---------------------------------------------------------------------------
# Work item 1: identity, mapping, anchor bytes, negative controls
# ---------------------------------------------------------------------------
target_off = va_to_off(TARGET)
target_bytes = data[target_off:target_off+8]
target_dword = struct.unpack('<I', data[target_off:target_off+4])[0]

anchor_info = {}
for name, va in ANCHORS.items():
    off = va_to_off(va)
    anchor_info[name] = {
        'va': hex(va), 'file_offset': hex(off),
        'bytes16': binascii.hexlify(data[off:off+16]).decode(),
    }

neg_anchor = {}
for label, va in [('target_plus1', TARGET+1), ('target_plus2', TARGET+2), ('deadbeef', 0xdeadbeef)]:
    off = va_to_off(va)
    neg_anchor[label] = {
        'va': hex(va), 'file_offset': hex(off) if off is not None else None,
        'exists_in_image': off is not None,
        'bytes': binascii.hexlify(data[off:off+8]).decode() if off is not None else None,
        'matches_expected': (off is not None and data[off:off+8] == b'\x8c\x00\x0e\x00\x0f\x05\x00\x00'),
    }

# ---------------------------------------------------------------------------
# Linear disasm_lite scan of .text in 64KB chunks; collect all hits to TARGET
# and all call [reg+0x60] candidates (and negative disp 0x5c/0x64).
# ---------------------------------------------------------------------------
CHUNK = 64 * 1024
hits = []
call60 = []
call5c = []
call64 = []
scan_insn_count = 0
chunk_count = 0

for start in range(0, TEXT_LEN, CHUNK):
    chunk = data[TEXT_OFF+start: TEXT_OFF+start+CHUNK]
    base_va = TEXT_VA + start
    chunk_count += 1
    for insn in md_lite.disasm(chunk, base_va):
        scan_insn_count += 1
        ops = insn.op_str
        # Exact reference to target address in operand string.
        if ('0x%x' % TARGET) in ops.lower() and insn.address != TARGET:
            hits.append({'va': insn.address, 'mnemonic': insn.mnemonic, 'op_str': ops,
                         'bytes': binascii.hexlify(insn.bytes).decode(), 'size': insn.size})
        if insn.mnemonic == 'call' and ops.startswith('dword ptr ['):
            # find disp: pattern [reg + 0xNN] or [reg - 0xNN]
            inner = ops[len('dword ptr ['):-1] if ops.endswith(']') else ops[len('dword ptr ['):]
            for disp, bucket in [(0x60, call60), (0x5c, call5c), (0x64, call64)]:
                if ('+ 0x%x' % disp) in inner:
                    bucket.append({'va': insn.address, 'op_str': ops,
                                   'bytes': binascii.hexlify(insn.bytes).decode(), 'size': insn.size})
                    break

# ---------------------------------------------------------------------------
# Detail decode each hit; classify read vs write by mnemonic and operand position.
# ---------------------------------------------------------------------------
WRITE_MNEMONICS = {'mov', 'movq', 'movd', 'movzx', 'movsx', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor', 'xchg'}

def classify_access(insn):
    m = insn.mnemonic
    ops = insn.operands
    # destination operand is ops[0] for Intel syntax
    if not ops:
        return 'unknown'
    dst = ops[0]
    if dst.type == X86_OP_MEM and dst.mem.base == 0 and dst.mem.index == 0 and dst.mem.disp == TARGET:
        if m in ('mov', 'movq', 'movd', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor', 'xchg'):
            return 'write'
        return 'other'
    for op in ops:
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp == TARGET:
            return 'read'
    return 'unknown'

# Need a full detail decoder at a specific VA (small window around each hit)
def detail_at(va, back=0, fwd=0):
    off = va_to_off(va)
    if off is None:
        return []
    start = max(0, off - back)
    end = min(len(data), off + fwd)
    out = []
    for i in md.disasm(data[start:end], va - (off - start)):
        out.append(i)
    return out

hits_detail = []
read_count = 0
write_count = 0
other_count = 0
for h in hits:
    va = h['va']
    insns = detail_at(va, back=0, fwd=16)
    insn = None
    for i in insns:
        if i.address == va:
            insn = i
            break
    if insn is None:
        # fallback: lite-only hit
        acc = 'unknown'
        operands = []
        bytes_hex = h['bytes']
        text_repr = h['mnemonic'] + ' ' + h['op_str']
    else:
        acc = classify_access(insn)
        operands = []
        for op in insn.operands:
            d = {'type': op.type, 'size': op.size}
            if op.type == X86_OP_REG:
                d['reg'] = insn.reg_name(op.reg)
            elif op.type == X86_OP_IMM:
                d['imm'] = hex(op.imm)
            elif op.type == X86_OP_MEM:
                d['mem'] = {
                    'base': insn.reg_name(op.mem.base) if op.mem.base else None,
                    'index': insn.reg_name(op.mem.index) if op.mem.index else None,
                    'scale': op.mem.scale,
                    'disp': hex(op.mem.disp & 0xffffffffffffffff),
                }
            operands.append(d)
        bytes_hex = binascii.hexlify(insn.bytes).decode()
        text_repr = insn.mnemonic + ' ' + insn.op_str
    if acc == 'read':
        read_count += 1
    elif acc == 'write':
        write_count += 1
    else:
        other_count += 1
    hits_detail.append({
        'va': hex(va), 'bytes': bytes_hex, 'instruction': text_repr,
        'access': acc, 'operands': operands,
    })

# ---------------------------------------------------------------------------
# Function entry discovery: scan for common prologues in .text, build sorted list
# of candidate function starts, map each address to the greatest <= entry.
# Prologues: push ebp/mov ebp,esp ; push ebx ; push esi ; push edi ; sub esp,imm
#            ret; and int3/aligned padding after ret.
# ---------------------------------------------------------------------------
prologue_patterns = [
    b'\x55\x8b\xec',            # push ebp; mov ebp,esp
    b'\x55\x89\xe5',
    b'\x53',                    # push ebx (many compilers)
    b'\x56',                    # push esi
    b'\x57',                    # push edi
    b'\x83\xec',                # sub esp, imm8
    b'\x81\xec',                # sub esp, imm32
]
entries = set()
# a function-start heuristic: byte after a ret (c3) or after padding int3/cc,
# OR a recognized prologue preceded by a ret/int3/nop within a few bytes.
prev_ret = set()
for i in range(TEXT_LEN):
    b = data[TEXT_OFF+i]
    if b == 0xc3 or b == 0xc2:
        prev_ret.add(i+1)
    elif b in (0xcc, 0x90):
        prev_ret.add(i+1)
# candidate entries: positions where prologue begins AND preceded by ret/pad (near)
for pat in prologue_patterns:
    idx = 0
    while True:
        idx = data.find(pat, TEXT_OFF+idx, TEXT_OFF+TEXT_LEN)
        if idx < 0:
            break
        rel = idx - TEXT_OFF
        if rel in prev_ret or (rel >= 1 and (rel-1) in prev_ret) or (rel >= 2 and (rel-2) in prev_ret):
            entries.add(rel)
        idx += 1

# Also explicit cad知锚点 from card: 0x6d4146 is a function entry.
entries.add(0x6d4146 - TEXT_VA)
entry_list = sorted(entries)

import bisect
def func_entry(va):
    rel = va - TEXT_VA
    pos = bisect.bisect_right(entry_list, rel)
    if pos == 0:
        return None
    return TEXT_VA + entry_list[pos-1]

# ---------------------------------------------------------------------------
# For each write hit: backward scan up to 24 instructions to find last def of
# the source register/value, classify source category.
# ---------------------------------------------------------------------------
def decode_window(va, back_bytes=256, fwd_bytes=32):
    off = va_to_off(va)
    if off is None:
        return []
    start = max(TEXT_OFF, off - back_bytes)
    end = min(TEXT_OFF + TEXT_LEN, off + fwd_bytes)
    return list(md.disasm(data[start:end], TEXT_VA + (start - TEXT_OFF)))

def find_def(win, target_va, regname, max_insns=24):
    # walk backwards from target_va-1
    prior = [i for i in win if i.address < target_va]
    prior.sort(key=lambda x: x.address, reverse=True)
    for i in prior[:max_insns]:
        # check if this instruction writes regname (dst operand == reg)
        if not i.operands:
            continue
        dst = i.operands[0]
        if dst.type == X86_OP_REG and i.reg_name(dst.reg) == regname:
            return i
    return None

def categorize_def(insn):
    if insn is None:
        return 'unknown', None
    m = insn.mnemonic
    ops = insn.operands
    if m == 'call':
        return 'call_return', None
    if m in ('mov', 'lea') and ops:
        src = ops[-1]
        if src.type == X86_OP_IMM:
            return 'immediate', hex(src.imm)
        if src.type == X86_OP_MEM:
            disp = src.mem.disp & 0xffffffffffffffff
            return 'global_or_memory', hex(disp)
        if src.type == X86_OP_REG:
            return 'register', insn.reg_name(src.reg)
    if m in ('add', 'sub', 'and', 'or', 'xor', 'shl', 'shr', 'imul'):
        return 'arithmetic', None
    return 'unknown', None

writes = []
for h in hits_detail:
    if h['access'] != 'write':
        continue
    va = int(h['va'], 16)
    win = decode_window(va)
    insn = next((i for i in win if i.address == va), None)
    src_reg = None
    src_info = None
    if insn and insn.operands:
        src = insn.operands[-1]
        if src.type == X86_OP_REG:
            src_reg = insn.reg_name(src.reg)
        elif src.type == X86_OP_IMM:
            src_info = ('immediate', hex(src.imm))
        elif src.type == X86_OP_MEM:
            src_info = ('global_or_memory', hex(src.mem.disp & 0xffffffffffffffff))
    if src_reg:
        d = find_def(win, va, src_reg)
        cat, val = categorize_def(d)
        def_info = {
            'va': hex(d.address), 'bytes': binascii.hexlify(d.bytes).decode(),
            'instruction': d.mnemonic + ' ' + d.op_str, 'category': cat, 'value': val,
        } if d else None
    else:
        cat, val = (src_info[0], src_info[1]) if src_info else ('unknown', None)
        def_info = None
    writes.append({
        'va': h['va'], 'bytes': h['bytes'], 'instruction': h['instruction'],
        'function_entry': hex(func_entry(va)) if func_entry(va) else None,
        'source_operand': src_reg if src_reg else (src_info[1] if src_info else None),
        'source_category': cat,
        'source_def': def_info,
    })

func_groups = {}
for w in writes:
    k = w['function_entry']
    func_groups[k] = func_groups.get(k, 0) + 1

source_categories = {}
for w in writes:
    c = w['source_category']
    source_categories[c] = source_categories.get(c, 0) + 1

# ---------------------------------------------------------------------------
# Work item 3: function 0x6d4146 body, 32 instructions before 0x6d4556,
# eax definition chain; edx at 0x6d455c and call at 0x6d455e.
# ---------------------------------------------------------------------------
func_start = 0x6d4146
func_off = va_to_off(func_start)
# Find function end: first ret after start (bounded)
func_end = func_start
for i in md.disasm(data[func_off:func_off+0x2000], func_start):
    func_end = i.address
    if i.mnemonic == 'ret':
        break
func_body = list(md.disasm(data[func_off:va_to_off(func_end)+16 if va_to_off(func_end) else func_off+0x2000], func_start))

pre_32 = []
idx_4556 = None
for i, insn in enumerate(func_body):
    if insn.address == 0x6d4556:
        idx_4556 = i
        break
if idx_4556 is not None:
    lo = max(0, idx_4556 - 32)
    pre_32 = [{'va': hex(i.address), 'bytes': binascii.hexlify(i.bytes).decode(),
               'instruction': i.mnemonic + ' ' + i.op_str} for i in func_body[lo:idx_4556]]

# eax definition chain: walk backwards from 0x6d4556 finding eax defs
eax_chain = []
if idx_4556 is not None:
    for insn in reversed(func_body[:idx_4556]):
        if not insn.operands:
            continue
        dst = insn.operands[0]
        if dst.type == X86_OP_REG and insn.reg_name(dst.reg) == 'eax':
            eax_chain.append({'va': hex(insn.address), 'bytes': binascii.hexlify(insn.bytes).decode(),
                              'instruction': insn.mnemonic + ' ' + insn.op_str})
            if len(eax_chain) >= 8:
                break

def insn_at(va):
    off = va_to_off(va)
    insns = list(md.disasm(data[off:off+16], va))
    return insns[0] if insns else None

i455c = insn_at(0x6d455c)
i455e = insn_at(0x6d455e)
i456c = insn_at(0x6d456c)

op_455c = {'bytes': binascii.hexlify(i455c.bytes).decode(), 'instruction': i455c.mnemonic + ' ' + i455c.op_str} if i455c else None
op_455e = {'bytes': binascii.hexlify(i455e.bytes).decode(), 'instruction': i455e.mnemonic + ' ' + i455e.op_str} if i455e else None
op_456c = {'bytes': binascii.hexlify(i456c.bytes).decode(), 'instruction': i456c.mnemonic + ' ' + i456c.op_str} if i456c else None

# ---------------------------------------------------------------------------
# Work item 4: detail for call [reg+0x60] candidates, preceding object load.
# ---------------------------------------------------------------------------
call60_detail = []
for c in call60:
    va = c['va']
    win = decode_window(va, back_bytes=128, fwd_bytes=16)
    prior = [i for i in win if i.address < va]
    prior.sort(key=lambda x: x.address, reverse=True)
    pre = []
    for i in prior[:8]:
        pre.append({'va': hex(i.address), 'bytes': binascii.hexlify(i.bytes).decode(),
                    'instruction': i.mnemonic + ' ' + i.op_str})
    # object from 0x887314 if any prior instruction references it
    obj_from_target = any(('0x%x' % TARGET) in p['instruction'].lower() for p in pre)
    # find base register in call operand
    insn = next((i for i in win if i.address == va), None)
    basereg = None
    if insn and insn.operands:
        op = insn.operands[0]
        if op.type == X86_OP_MEM and op.mem.base:
            basereg = insn.reg_name(op.mem.base)
    # find last def of basereg
    def_of_base = None
    if basereg:
        for i in prior[:24]:
            if i.operands and i.operands[0].type == X86_OP_REG and insn.reg_name(i.operands[0].reg) == basereg:
                def_of_base = {'va': hex(i.address), 'instruction': i.mnemonic + ' ' + i.op_str}
                break
    call60_detail.append({
        'va': hex(va), 'bytes': c['bytes'], 'op_str': c['op_str'],
        'function_entry': hex(func_entry(va)) if func_entry(va) else None,
        'base_register': basereg,
        'last_def_of_base': def_of_base,
        'preceding': pre,
        'object_from_0x887314': obj_from_target,
    })

# ---------------------------------------------------------------------------
# Work items 5-6: statistics, conservation, positive/negative controls
# ---------------------------------------------------------------------------
positive_controls = {
    'write_points_empirical': len(writes),
    'write_points_card_expected': 10,
    'write_points_match_card': len(writes) == 10,
    'anchor_hits': sum(1 for v in ANCHORS.values() if va_to_off(v) is not None),
    'call_60_total': len(call60),
    'source_categories_total': sum(source_categories.values()),
    'function_groups_total': sum(func_groups.values()),
}
negative_controls = {
    'neg_anchor_plus1_matches': neg_anchor['target_plus1']['matches_expected'],
    'neg_anchor_plus2_matches': neg_anchor['target_plus2']['matches_expected'],
    'neg_anchor_deadbeef_matches': neg_anchor['deadbeef']['matches_expected'],
    'call_60_disp_5c_count': len(call5c),
    'call_60_disp_64_count': len(call64),
}

# Verify anchor bytes against card expectation
expected_anchors = {
    '0x6d4556': '8b0d14738800',
    '0x6d455c': '8b11',
    '0x6d455e': 'ff5260',
    '0x6d456c': 'a314738800',
}
anchor_verify = {}
for k, exp in expected_anchors.items():
    got = anchor_info[k]['bytes16'][:len(exp)]
    anchor_verify[k] = {'expected': exp, 'got': got, 'match': got == exp}

result = {
    'identity': {
        'path': EXE, 'sha256': file_sha256, 'size': file_size,
        'image_base': hex(image_base), 'sections': sections,
    },
    'target': {
        'va': hex(TARGET), 'section': va_section(TARGET), 'file_offset': hex(target_off),
        'static_bytes8': binascii.hexlify(target_bytes).decode(),
        'static_dword': hex(target_dword),
        'virtual_only_tail': off_is_virtual_only(TARGET),
    },
    'anchors': anchor_info, 'anchor_verify': anchor_verify, 'negative_anchors': neg_anchor,
    'scan': {
        'method': 'disasm_lite 64KB chunk linear over .text',
        'chunk_count': chunk_count, 'instruction_count': scan_insn_count,
        'text_va': hex(TEXT_VA), 'text_off': hex(TEXT_OFF), 'text_len': hex(TEXT_LEN),
    },
    'access_totals': {'hits': len(hits), 'read': read_count, 'write': write_count, 'other': other_count},
    'write_points': writes,
    'function_groups': func_groups,
    'source_categories': source_categories,
    'func_0x6d4146': {
        'func_start': hex(func_start), 'func_end': hex(func_end),
        'body_insn_count': len(func_body),
        'pre_32_before_0x6d4556': pre_32,
        'eax_def_chain': eax_chain,
        'at_0x6d455c': op_455c, 'at_0x6d455e': op_455e, 'at_0x6d456c': op_456c,
    },
    'call_60': {
        'total': len(call60), 'details': call60_detail,
        'shared_via_target': sum(1 for d in call60_detail if d['object_from_0x887314']),
    },
    'negative_controls_calls': {'disp_0x5c': len(call5c), 'disp_0x64': len(call64)},
    'positive_controls': positive_controls,
    'negative_controls': negative_controls,
}

with open(os.path.join(OUT, 'raw_results.json'), 'w') as f:
    json.dump(result, f, indent=2)

# Print full summary for the single-run requirement.
print('=== IDENTITY ===')
print('sha256', file_sha256, 'size', file_size, 'imagebase', hex(image_base))
for s in sections:
    print('SEC', s['name'], hex(image_base+s['virtual_address']), 'raw', hex(s['pointer_to_raw_data']), hex(s['size_of_raw_data']))
print('=== TARGET ===')
print(hex(TARGET), va_section(TARGET), hex(target_off), binascii.hexlify(target_bytes).decode(), hex(target_dword))
print('=== ANCHORS ===')
for k, v in anchor_info.items():
    exp = expected_anchors.get(k)
    print(k, v['file_offset'], v['bytes16'], 'verify', anchor_verify.get(k))
print('=== NEG ANCHORS ===', json.dumps(neg_anchor))
print('=== SCAN ===', chunk_count, 'chunks', scan_insn_count, 'insns')
print('=== ACCESS ===', json.dumps(result['access_totals']))
print('=== WRITES ===', len(writes))
for w in writes:
    print(json.dumps(w))
print('=== FUNC GROUPS ===', json.dumps(func_groups))
print('=== SOURCE CATS ===', json.dumps(source_categories))
print('=== FUNC 0x6d4146 ===', 'body', len(func_body), 'end', hex(func_end))
print('eax_chain:', json.dumps(eax_chain))
print('455c:', json.dumps(op_455c))
print('455e:', json.dumps(op_455e))
print('456c:', json.dumps(op_456c))
print('pre32 count', len(pre_32))
for p in pre_32:
    print('PRE', p['va'], p['instruction'])
print('=== CALL 0x60 ===', len(call60), 'shared', result['call_60']['shared_via_target'])
for d in call60_detail:
    print('CALL60', json.dumps(d))
print('=== NEG CALLS ===', len(call5c), len(call64))
print('=== POS CTRL ===', json.dumps(positive_controls))
print('=== NEG CTRL ===', json.dumps(negative_controls))
print('DONE')
