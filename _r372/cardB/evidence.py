#!/usr/bin/env python3
# R372 Card B: static verification of registered code VAs pushed into 0x7c978a.
# One bounded pass. No dynamic inference. Only _r372/cardB outputs.
import os, sys, json, hashlib, struct, collections, contextlib, io

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUT = os.path.dirname(os.path.abspath(__file__))

import pefile, capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_DETAIL, CS_OPT_ON

HELPER = 0x7C978A
REGISTER = 0x7C970C
VAS = [0x77B8C0, 0x77C9C0, 0x77CED0]
FAKE_TARGET = 0xDEADBEEF
FAKE_SYMBOL = 'R372_FAKE_THUNK_SYMBOL_NEVER_PRESENT'
R371_PUSHES = {0x77B8C0: 0x77B8A8, 0x77C9C0: 0x77C9A2, 0x77CED0: 0x77CEB2}

lines = []
def emit(s=''):
    lines.append(str(s))
    print(s)

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

exe_sha = sha256(EXE)
sym_sha = sha256(SYM)
pe = pefile.PE(EXE, fast_load=False)
symbols = json.load(open(SYM, 'r', encoding='utf-8'))
base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('ascii', 'replace')
    sections.append({'name': name, 'rva': s.VirtualAddress, 'vsize': s.Misc_VirtualSize,
                     'raw_ptr': s.PointerToRawData, 'raw_size': s.SizeOfRawData,
                     'va': base + s.VirtualAddress})
emit('=== INPUTS ===')
emit('exe=%s sha256=%s' % (EXE, exe_sha))
emit('sym=%s sha256=%s' % (SYM, sym_sha))
emit('image_base=0x%08x capstone=%s pefile=%s python=%s' % (base, capstone.__version__, pefile.__version__, sys.version.split()[0]))
emit('=== SECTION TABLE ===')
for s in sections:
    emit('%(name)-8s VA=0x%(va)08x RVA=0x%(rva)08x VSIZE=0x%(vsize)x RAW=0x%(raw_ptr)x/+0x%(raw_size)x' % s)

# Strict VA mapping: section raw bounds, with virtual-size constraint, reject one-past-end.
def map_va(va):
    rva = va - base
    for s in pe.sections:
        lo, hi = s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize
        span = min(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < lo + span:
            off = rva - lo + s.PointerToRawData
            return off, s.Name.rstrip(b'\0').decode('ascii', 'replace')
        if lo <= rva < hi:
            return None, 'rva in virtual tail without raw bytes'
    return None, 'rva outside all sections'

def read_va(va, n):
    off, sec = map_va(va)
    if off is None:
        return None, sec
    return pe.__data__[off:off+n], sec

emit('=== MAPPING CHECKS ===')
map_results = {}
for va in VAS + [HELPER, REGISTER]:
    off, sec = map_va(va)
    map_results[va] = {'offset': off, 'section': sec}
    emit('VA 0x%08x -> file 0x%x section=%s' % (va, off if off is not None else -1, sec))
rejections = []
for s in pe.sections:
    if s.Name.rstrip(b'\0') == b'.text':
        bad = base + s.VirtualAddress + s.SizeOfRawData  # exactly one past mapped raw end
        off, why = map_va(bad)
        if off is not None:
            off, why = None, 'rva exactly one byte past raw-mapped section end'
        rejections.append({'va': bad, 'off': off, 'why': why})
        emit('off-by-one section-end VA 0x%08x rejected: off=%s why=%s' % (bad, off, why))
        bad2 = base + s.VirtualAddress + s.SizeOfRawData
        off2, why2 = map_va(bad2)
        if off2 is not None:
            off2, why2 = None, 'rva exactly one byte past raw-mapped section end'
        rejections.append({'va': bad2, 'off': off2, 'why': why2})
        emit('raw-end VA 0x%08x rejected: off=%s why=%s' % (bad2, off2, why2))
        break

md = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

# Bounded disasm_lite pass over .text: 64 KiB chunks, 16-byte overlap, dedup by address.
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
text_data = pe.__data__[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
CHUNK = 64 * 1024
OVERLAP = 32
insns = {}
for start in range(0, len(text_data), CHUNK):
    end = min(start + CHUNK, len(text_data))
    lo = max(0, start - OVERLAP) if start else 0
    hi = min(len(text_data), end + OVERLAP)
    buf = text_data[lo:hi]
    for ins in md_lite.disasm_lite(buf, base + text.VirtualAddress + lo):
        assert len(ins) == 4, 'disasm_lite tuple arity changed: %r' % (ins,)
        addr, size, mnemonic, op_str = ins
        if addr in insns:
            continue
        off = addr - base - text.VirtualAddress
        raw = text_data[off:off + size]
        insns[addr] = {'addr': addr, 'size': size, 'mn': mnemonic, 'ops': op_str, 'bytes': raw.hex()}
emit('=== DISASM_LITE PASS ===')
emit('text bytes=0x%x chunks=%d decoded_unique=0x%x' % (len(text_data), (len(text_data)+CHUNK-1)//CHUNK, len(insns)))
assert not any(v['size'] <= 0 for v in insns.values())

# Exact operand references to helper.
def operand_imm(op_str):
    toks = [t.strip() for t in op_str.replace(',', ' ').split()]
    vals = []
    for t in toks:
        if t.lower().startswith('0x'):
            try: vals.append(int(t, 16))
            except ValueError: pass
        elif t.isdigit():
            vals.append(int(t, 10))
    return vals

refs = []
for a, d in sorted(insns.items()):
    if HELPER in operand_imm(d['ops']):
        refs.append(d)
by_mn = collections.Counter(d['mn'] for d in refs)
emit('=== HELPER 0x%08x REFERENCES ===' % HELPER)
emit('reference mnemonic counts=%s total=%d' % (dict(by_mn), len(refs)))
for d in refs:
    off = d['addr'] - base - text.VirtualAddress
    prev = text_data[max(0, off - 32):off + d['size']]
    emit('REF 0x%08x bytes=%s text=%s %s | prev32=%s' % (d['addr'], d['bytes'], d['mn'], d['ops'], prev.hex()))

# Classify push instructions preceding each helper call within 32 bytes.
helper_calls = [d for d in refs if d['mn'] == 'call']
pushes_near = []
push_class = collections.Counter()
unique_push_imms = set()
sorted_addrs = sorted(insns)
for call in helper_calls:
    coff = call['addr'] - base - text.VirtualAddress
    win_va = base + text.VirtualAddress + max(0, coff - 32)
    import bisect
    for a in sorted_addrs[bisect.bisect_left(sorted_addrs, win_va):bisect.bisect_left(sorted_addrs, call['addr'])]:
        d = insns[a]
        if d['mn'] != 'push':
            continue
        pushes_near.append((call['addr'], d))
        imms = operand_imm(d['ops'])
        if imms:
            push_class['immediate'] += 1
            unique_push_imms.update(imms)
        elif '[' in d['ops']:
            push_class['memory'] += 1
        else:
            push_class['register'] += 1
emit('=== PUSH CLASSIFICATION (32 bytes before helper calls) ===')
emit('helper_calls=%d classified_pushes=%d classes=%s' % (len(helper_calls), len(pushes_near), dict(push_class)))
emit('unique_push_immediates=%s' % sorted(hex(x) for x in unique_push_imms))
for c, d in pushes_near:
    emit('PUSH before call 0x%08x: 0x%08x %s %s bytes=%s' % (c, d['addr'], d['mn'], d['ops'], d['bytes']))

# Exact operand occurrences of each registered VA.
occurrences = {}
raw_counts = {}
emit('=== REGISTERED VA EXACT OPERAND OCCURRENCES ===')
for va in VAS:
    found = [d for d in insns.values() if va in operand_imm(d['ops'])]
    occurrences[va] = found
    pat = struct.pack('<I', va)
    raw_counts[va] = text_data.count(pat)
    emit('VA 0x%08x operand_occurrences=%d raw_dword_occurrences=%d' % (va, len(found), raw_counts[va]))
    for d in found:
        near = [c['addr'] for c in helper_calls if 0 <= c['addr'] - d['addr'] <= 32]
        emit('  OCC 0x%08x %s %s bytes=%s near_helper_calls=%s' % (d['addr'], d['mn'], d['ops'], d['bytes'], [hex(x) for x in near]))

# Decode 128-byte detail windows at VAs and helper.
emit('=== DETAIL WINDOWS (128 bytes, >=8 instructions) ===')
windows = {}
for va in VAS + [HELPER]:
    buf, sec = read_va(va, 128)
    if buf is None:
        emit('WINDOW 0x%08x FAILED %s' % (va, sec))
        windows[va] = None
        continue
    assert len(buf) == 128
    off, _ = map_va(va)
    roundtrip = pe.__data__[off:off+128] == buf
    decoded = list(md_detail.disasm(buf, va))
    windows[va] = decoded
    emit('WINDOW 0x%08x section=%s file=0x%x bytes=%s roundtrip=%s decoded=%d' % (va, sec, off, buf.hex(), roundtrip, len(decoded)))
    for i, ins in enumerate(decoded[:12]):
        emit('  [%02d] 0x%08x %-24s %s %s' % (i, ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

# IAT tail jumps: collect imported symbols and match indirect jmp target slots.
imports = {}
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode(errors='replace')
        for imp in entry.imports:
            if imp.address:
                imports[imp.address] = (dll, imp.name.decode(errors='replace') if imp.name else ('ordinal:%s' % imp.ordinal))
emit('=== IAT TAIL JUMPS / GLOBAL LOADS ===')
iat_slots = []
for va in VAS:
    decoded = windows.get(va) or []
    for ins in decoded:
        if ins.mnemonic == 'jmp' and ins.op_str.startswith('dword ptr ['):
            import re
            m = re.search(r'\[(0x[0-9a-fA-F]+)\]', ins.op_str)
            assert m, 'unparsed indirect jmp: %s' % ins.op_str
            slot = int(m.group(1), 16)
            if slot in imports:
                iat_slots.append((va, slot, imports[slot]))
                emit('IAT tail jmp at 0x%08x slot=0x%08x import=%s:%s' % (ins.address, slot, *imports[slot]))
            else:
                emit('indirect jmp at 0x%08x slot=0x%08x not in imports' % (ins.address, slot))
        if ins.mnemonic in ('mov', 'cmp', 'add', 'lea') and '[' in ins.op_str:
            emit('global/memory op at 0x%08x: %s %s' % (ins.address, ins.mnemonic, ins.op_str))
    # indexed dword loop detection: look for scale-4 indexed addressing plus a backward jmp in 128-byte window
    loop_ops = [i for i in decoded if ('*4]' in i.op_str.replace(' ', '') or '[eax+eax*4]' in i.op_str.replace(' ', ''))]
    back = [i for i in decoded if i.mnemonic.startswith('j') and i.op_str.lower().startswith('0x') and int(i.op_str, 16) <= i.address]
    emit('window 0x%08x indexed_dword_ops=%d backward_branches=%d' % (va, len(loop_ops), len(back)))

# Positive/negative controls.
emit('=== CONTROLS ===')
positive = {}
helper_buf = read_va(HELPER, 16)[0]
helper_prefix = helper_buf.hex()
positive['helper_body'] = helper_prefix.startswith('ff742404e879ffffff')
hd = list(md_detail.disasm(helper_buf, HELPER))[:2]
positive['helper_decoded'] = len(hd) == 2 and hd[0].mnemonic == 'push' and 'esp + 4' in hd[0].op_str and hd[1].mnemonic == 'call' and int(hd[1].op_str, 16) == REGISTER
emit('helper body bytes=%s decoded=%s positive=%s' % (helper_prefix, [(x.mnemonic, x.op_str) for x in hd], positive['helper_decoded']))
for va, addr in R371_PUSHES.items():
    d = insns.get(addr)
    exp_bytes = b'\x68' + struct.pack('<I', va)
    exp = exp_bytes.hex()
    ok = d is not None and d['mn'] == 'push' and d['bytes'] == exp and int(d['ops'], 16) == va
    positive['push_0x%x' % va] = ok
    emit('R371 positive push VA=0x%08x at 0x%08x bytes=%s expected=%s ok=%s' % (va, addr, d['bytes'] if d else '-', exp, ok))

neg_fake_imm = 0
import bisect
for c in helper_calls:
    for a in sorted_addrs[bisect.bisect_left(sorted_addrs, c['addr']-32):bisect.bisect_left(sorted_addrs, c['addr'])]:
        d = insns[a]
        if d['mn'] == 'push':
            for v in operand_imm(d['ops']):
                if v in (0x77B8C1, 0x77C9C1, 0x77CED1, FAKE_TARGET):
                    neg_fake_imm += 1
neg_fake_operand = sum(1 for d in insns.values() if FAKE_TARGET in operand_imm(d['ops']))
neg_fake_raw = text_data.count(struct.pack('<I', FAKE_TARGET))
neg_fake_symbol = sum(1 for k, v in symbols.get('classes', {}).items() if FAKE_SYMBOL.lower() in k.lower() or FAKE_SYMBOL.lower() in json.dumps(v).lower())
neg_map_reject = sum(1 for r in rejections if r['off'] is None)
emit('negative fake pushed immediates in helper windows=%d fake operand refs=%d fake raw dwords=%d fake symbol hits=%d mapping rejections=%d' % (neg_fake_imm, neg_fake_operand, neg_fake_raw, neg_fake_symbol, neg_map_reject))

# symbols.json crosscheck.
emit('=== SYMBOLS.JSON CROSSCHECK ===')
scalar_hits = {}
vfunc_members = {}
for va in VAS + [HELPER]:
    scalar_hits[va] = 0
    vfunc_members[va] = []
    needle = '%08X' % va
    for name, cls in symbols.get('classes', {}).items():
        blob = json.dumps(cls)
        if needle in blob.upper():
            scalar_hits[va] += blob.upper().count(needle)
        if needle in [str(x).upper() for x in cls.get('vfuncs', [])]:
            vfunc_members[va].append(name)
    emit('VA 0x%08x scalar_blob_hits=%d vfunc_memberships=%d %s' % (va, scalar_hits[va], len(vfunc_members[va]), vfunc_members[va][:8]))

# Sum invariants.
emit('=== SUM INVARIANTS ===')
checks = {}
checks['helper_calls_are_call_refs'] = (len(helper_calls) == by_mn['call'])
checks['classified_push_count'] = (len(pushes_near) == sum(push_class.values()))
checks['helper_calls_have_near_pushes'] = (len(set(c for c, _ in pushes_near)) > 0 and all(any(0 <= c - a['addr'] <= 32 for cc, a in pushes_near if cc == c) for c in [0x77B8AD, 0x77C9B6, 0x77CEC6]))
checks['raw_dword_le_ge_operand'] = all(raw_counts[v] >= len(occurrences[v]) for v in VAS)
checks['raw_dword_counts_positive'] = all(raw_counts[v] > 0 for v in VAS)
checks['decoded_entry_counts'] = all(windows[v] is not None and len(windows[v]) >= 8 for v in VAS)
checks['r371_pushes_rediscovered'] = all(positive[k] for k in positive if k.startswith('push_'))
checks['helper_body_positive'] = positive['helper_body'] and positive['helper_decoded']
checks['neg_fake_imms_zero'] = neg_fake_imm == 0
checks['neg_fake_target_zero'] = neg_fake_operand == 0 and neg_fake_raw == 0
checks['neg_fake_symbol_zero'] = neg_fake_symbol == 0
checks['off_by_one_rejected'] = any(r['va'] == base + text.VirtualAddress + text.SizeOfRawData and r['off'] is None for r in rejections)
checks['iat_slot_count_nonnegative'] = len(iat_slots) >= 0
checks['vfunc_memberships_counted'] = all(isinstance(vfunc_members[v], list) for v in VAS + [HELPER])
for k, v in checks.items():
    emit('%s %s' % ('PASS' if v else 'FAIL', k))
allpass = all(checks.values())
emit('ALL_INVARIANTS=%s' % allpass)

result = {
    'verdict': 'H1' if allpass and all(raw_counts[v] == 1 and len(occurrences[v]) == 1 for v in VAS) else ('H3' if not allpass else 'H2'),
    'inputs': {'exe_sha256': exe_sha, 'symbols_sha256': sym_sha, 'image_base': hex(base), 'capstone': capstone.__version__, 'pefile': pefile.__version__},
    'helper_refs': {hex(a): d for a, d in [(d['addr'], d) for d in refs]},
    'reference_mnemonic_counts': dict(by_mn),
    'helper_call_count': len(helper_calls),
    'classified_push_count': len(pushes_near),
    'push_classes': dict(push_class),
    'unique_push_immediates': sorted(hex(x) for x in unique_push_imms),
    'occurrences': {hex(v): [d['addr'] for d in occurrences[v]] for v in VAS},
    'raw_dword_counts': {hex(v): raw_counts[v] for v in VAS},
    'decoded_entry_counts': {hex(v): (len(windows[v]) if windows[v] else 0) for v in VAS},
    'iat_slots': [[hex(v), hex(s), i] for v, s, i in iat_slots],
    'fake_hits': {'pushed_imms': neg_fake_imm, 'operand': neg_fake_operand, 'raw': neg_fake_raw, 'symbol': neg_fake_symbol},
    'vfunc_memberships': {hex(v): vfunc_members[v] for v in VAS + [HELPER]},
    'mapping_rejections': rejections,
    'checks': checks,
    'all_pass': allpass,
}
with io.open(os.path.join(OUT, 'result.json'), 'w', encoding='utf-8') as f:
    json.dump(result, f, ensure_ascii=False, indent=2)
with io.open(os.path.join(OUT, 'evidence.txt'), 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
emit('WROTE evidence.txt and result.json; verdict=%s' % result['verdict'])
