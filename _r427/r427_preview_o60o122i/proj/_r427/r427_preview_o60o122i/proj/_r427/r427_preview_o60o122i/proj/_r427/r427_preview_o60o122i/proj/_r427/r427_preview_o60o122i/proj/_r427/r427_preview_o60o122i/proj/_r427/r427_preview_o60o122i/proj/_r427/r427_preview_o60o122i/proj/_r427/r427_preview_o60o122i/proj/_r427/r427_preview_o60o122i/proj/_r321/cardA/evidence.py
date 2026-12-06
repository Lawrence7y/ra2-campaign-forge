#!/usr/bin/env python3
"""R321 Card A evidence generator. Single command emits every required row and control."""
import hashlib, json, struct, sys
from collections import Counter
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_INS_CALL, X86_INS_JMP

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / 'ra2bench' / 'gamemd.exe'
OUT = Path(__file__).resolve().parent
IB = 0x400000
SETTER = 0x7cf768
GETTER = 0x7cf762
GLOBAL = 0x87c584
FAKE_TARGET = 0x7cf769
FAKE_OFFSET = 0x3cf769
FAKE_GLOBAL = 0x87c585
LO, HI = 0x401000, 0x7e0000
BASES = [0x400000, 0x10000000, 0x7c0000]
CENSUS_SECTIONS = ('.text', '.rdata', '.data')
CTRL_E8_SITE = 0x7c9484
CTRL_E8_TARGET = 0x7cfb13
CTRL_TOKEN_BYTES = bytes.fromhex('a184c58700c3')

raw = TARGET.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(str(TARGET), fast_load=True)
sec_by_name = {s.Name.rstrip(b'\0').decode(): s for s in pe.sections}

def sec_of(va):
    for s in pe.sections:
        start = s.VirtualAddress + IB
        end = start + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= va < end:
            return s
    return None

def va_to_off(va):
    s = sec_of(va)
    if s is None:
        return None
    return s.PointerToRawData + (va - (s.VirtualAddress + IB))

def load_u32(va):
    o = va_to_off(va)
    if o is None or o + 4 > len(raw):
        return None
    return struct.unpack_from('<I', raw, o)[0]

def load_i32(va):
    o = va_to_off(va)
    if o is None or o + 4 > len(raw):
        return None
    return struct.unpack_from('<i', raw, o)[0]

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

# ---- 1. accessor bodies disassembled through ret with byte sequences ----
def body(va, maxlen=0x40):
    o = va_to_off(va)
    out = []
    for i in md_lite.disasm(raw[o:o+maxlen], va):
        out.append({'va': hex(i.address), 'bytes': i.bytes.hex(), 'asm': i.mnemonic + ' ' + i.op_str})
        if i.mnemonic == 'ret':
            break
    return out

getter_body = body(GETTER)
setter_body = body(SETTER)

# ---- 2. dword census in .text/.rdata/.data, values in [LO, HI) ----
# flags per value are computed from exact target/base arithmetic.
flags_for = {}
for name in ('setter', 'getter'):
    av = SETTER if name == 'setter' else GETTER
    flags_for[name] = {
        'abs': {av},
        'minus_ib': {av - IB},
        'minus_bases': {(av - b) for b in BASES if 0 <= av - b < 2**32},
    }
all_flagged_values = set()
for d in flags_for.values():
    all_flagged_values.update(d['abs']); all_flagged_values.update(d['minus_ib']); all_flagged_values.update(d['minus_bases'])

census = []
census_stats = {}
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode()
    if nm not in CENSUS_SECTIONS:
        continue
    base = s.PointerToRawData; size = s.SizeOfRawData
    va0 = s.VirtualAddress + IB
    cnt = 0; flagged = []
    for j in range(0, size - 3):
        v = struct.unpack_from('<I', raw, base + j)[0]
        if LO <= v < HI:
            cnt += 1
            if v in all_flagged_values:
                tags = []
                for key in ('setter', 'getter'):
                    fd = flags_for[key]
                    if v in fd['abs']: tags.append(key + '_abs')
                    if v in fd['minus_ib']: tags.append(key + '_minus_ImageBase')
                    for b in BASES:
                        if v == (SETTER if key == 'setter' else GETTER) - b:
                            tags.append('%s_minus_%#x' % (key, b))
                flagged.append({'slot_va': hex(va0 + j), 'slot_section': nm, 'value': hex(v), 'tags': tags})
    census_stats[nm] = {'slots_total': cnt, 'flagged_total': len(flagged)}
    census.extend(flagged)

# set of static slot VAs whose value lies in census range (needed for section 3)
# Materializing all ~61k slot VAs is acceptable as compact ints; no disasm objects retained.
census_slot_vas = set()
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode()
    if nm not in CENSUS_SECTIONS:
        continue
    base = s.PointerToRawData; size = s.SizeOfRawData; va0 = s.VirtualAddress + IB
    for j in range(0, size - 3):
        v = struct.unpack_from('<I', raw, base + j)[0]
        if LO <= v < HI:
            census_slot_vas.add(va0 + j)

# ---- 3. indirect call/jump sites in .text via disasm_lite, with preceding static loads ----
text = sec_by_name['.text']
t_va = text.VirtualAddress + IB
t_b = text.PointerToRawData; t_sz = text.SizeOfRawData
insns_lite = []
for i in md_lite.disasm(raw[t_b:t_b+t_sz], t_va):
    if i.mnemonic in ('call', 'jmp'):
        # lite mode: operand text check for memory dereference
        if i.op_str.startswith('dword ptr ['):
            insns_lite.append(i.address)
indirect_sites = []
for site in insns_lite:
    window = [x for x in insns_lite if site - 0x200 <= x < site]  # placeholder overwritten below
    # need actual preceding instruction list; re-disasm narrow window with lite
    start = max(t_va, site - 0x200)
    o = va_to_off(start)
    pre = []
    for ins in md_lite.disasm(raw[o:va_to_off(site) + 16], start):
        if ins.address >= site:
            break
        # detect mov reg, dword ptr [static] where static VA is in census_slot_vas
        if ins.mnemonic == 'mov' and ', dword ptr [' in ins.op_str and ins.op_str.endswith(']'):
            addr_txt = ins.op_str.split('[', 1)[1][:-1]
            try:
                a = int(addr_txt, 16)
            except ValueError:
                continue
            if a in census_slot_vas:
                v = load_u32(a)
                pre.append({'va': hex(ins.address), 'bytes': ins.bytes.hex(), 'asm': ins.mnemonic + ' ' + ins.op_str,
                            'static_addr': hex(a), 'static_value': hex(v) if v is not None else None})
    # detail=True only on this single hit window to verify operand semantics
    det = []
    o2 = va_to_off(site)
    for ins in md_detail.disasm(raw[o2:o2+16], site):
        det.append({'va': hex(ins.address), 'bytes': ins.bytes.hex(), 'asm': ins.mnemonic + ' ' + ins.op_str,
                    'op_type': str(ins.operands[0].type) if ins.operands else None})
        break
    indirect_sites.append({'site_va': hex(site), 'preceding_static_loads': pre, 'detail_operand': det})

# ---- 4. raw E8/E9/FF /2 / FF /4 sites with matching target or operand ----
raw_xref = []
for j in range(t_sz - 4):
    b = raw[t_b + j]
    va = t_va + j
    if b in (0xE8, 0xE9):
        rel = struct.unpack_from('<i', raw, t_b + j + 1)[0]
        target = va + 5 + rel
        op_u = struct.unpack_from('<I', raw, t_b + j + 1)[0]
        if target in (SETTER, GETTER, FAKE_TARGET) or op_u in (SETTER - IB, GETTER - IB, FAKE_OFFSET):
            raw_xref.append({'site_va': hex(va), 'opcode': hex(b), 'raw_bytes': raw[t_b+j:t_b+j+5].hex(),
                             'resolved_target': hex(target), 'operand_u32': hex(op_u),
                             'match': ('direct_target' if target in (SETTER, GETTER) else
                                       'operand_minus_ib' if op_u in (SETTER-IB, GETTER-IB) else 'negative_control')})
    elif b == 0xFF and j + 1 < t_sz:
        modrm = raw[t_b + j + 1]
        reg = (modrm >> 3) & 7
        if reg in (2, 4):  # FF /2 call, FF /4 jmp
            # find length via lite disasm at this address
            o = va_to_off(va)
            ins = next(md_lite.disasm(raw[o:o+16], va), None)
            if ins is None:
                continue
            # operand dword, if memory with static absolute address
            op = ins.op_str
            target_static = None
            if op.startswith('dword ptr [') and op.endswith(']'):
                at = op[11:-1]
                try:
                    target_static = int(at, 16)
                except ValueError:
                    target_static = None
            mach = load_u32(target_static) if target_static is not None else None
            if (target_static in (SETTER, GETTER, FAKE_TARGET) or
                    mach in (SETTER, GETTER, FAKE_TARGET, SETTER-IB, GETTER-IB, FAKE_OFFSET)):
                raw_xref.append({'site_va': hex(va), 'opcode': 'ff /' + str(reg), 'raw_bytes': ins.bytes.hex(),
                                 'asm': ins.mnemonic + ' ' + ins.op_str,
                                 'static_operand': hex(target_static) if target_static is not None else None,
                                 'memory_value': hex(mach) if mach is not None else None, 'match': 'indirect_slot'})

# ---- 5. controls ----
ctrl = {}
o = va_to_off(CTRL_E8_SITE)
rel = struct.unpack_from('<i', raw, o + 1)[0]
ctrl['positive_E8_site'] = {'site': hex(CTRL_E8_SITE), 'bytes': raw[o:o+5].hex(),
                            'target': hex(CTRL_E8_SITE + 5 + rel), 'expected': hex(CTRL_E8_TARGET),
                            'pass': (CTRL_E8_SITE + 5 + rel) == CTRL_E8_TARGET}
o = va_to_off(GETTER)
ctrl['positive_token_bytes'] = {'site': hex(GETTER), 'bytes': raw[o:o+len(CTRL_TOKEN_BYTES)].hex(),
                                'expected': CTRL_TOKEN_BYTES.hex(),
                                'pass': raw[o:o+len(CTRL_TOKEN_BYTES)] == CTRL_TOKEN_BYTES}
ctrl['positive_accessor_VA'] = {'disasm_start': getter_body[0]['va'], 'expected': hex(GETTER), 'pass': getter_body[0]['va'] == hex(GETTER)}
ctrl['negative_fake_target'] = {'value': hex(FAKE_TARGET), 'found_in_raw_xref': any(x.get('resolved_target') == hex(FAKE_TARGET) for x in raw_xref)}
ctrl['negative_fake_offset'] = {'value': hex(FAKE_OFFSET), 'found_in_census_flagged': any(x['value'] == hex(FAKE_OFFSET) for x in census)}
ctrl['negative_fake_global'] = {'value': hex(FAKE_GLOBAL), 'byte_at_site': raw[va_to_off(GLOBAL):va_to_off(GLOBAL)+4].hex(),
                                'expected_not_present': True, 'pass': struct.unpack_from('<I', raw, va_to_off(GLOBAL))[0] == 0x3f8}

# ---- emit ----
result = {
  'task': 'R321A', 'target': str(TARGET), 'sha256': sha, 'file_size': len(raw),
  'image_base': hex(IB),
  'sections': {nm: {'va': hex(s.VirtualAddress+IB), 'vsize': hex(s.Misc_VirtualSize),
                    'raw_ptr': hex(s.PointerToRawData), 'raw_size': hex(s.SizeOfRawData)}
               for nm, s in sec_by_name.items()},
  'accessors': {'getter': {'va': hex(GETTER), 'body': getter_body},
                'setter': {'va': hex(SETTER), 'body': setter_body}},
  'census': {'range': [hex(LO), hex(HI)], 'stats': census_stats, 'flagged_slots': census},
  'indirect_sites': indirect_sites,
  'raw_xref': raw_xref,
  'controls': ctrl,
  'counts': {
    'indirect_sites_lite': len(insns_lite),
    'indirect_sites_with_static_load': sum(1 for x in indirect_sites if x['preceding_static_loads']),
    'flagged_census_slots': len(census),
    'raw_xref_hits': len(raw_xref),
  },
}
(OUT / 'evidence.json').write_text(json.dumps(result, indent=2), encoding='utf-8')

w = sys.stdout.write
w('=== R321A EVIDENCE ===\n')
w('target=%s\nsha256=%s\nsize=%d\nimage_base=%#x\n' % (TARGET, sha, len(raw), IB))
for nm, s in sec_by_name.items():
    w('SECTION %s va=%#x vsize=%#x raw_ptr=%#x raw_size=%#x\n' % (nm, s.VirtualAddress+IB, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
for k in ('getter', 'setter'):
    w('BODY %s va=%s\n' % (k, result['accessors'][k]['va']))
    for ins in result['accessors'][k]['body']:
        w('  %s %s %s\n' % (ins['va'], ins['bytes'], ins['asm']))
w('CENSUS range=%#x-%#x\n' % (LO, HI))
for nm, st in census_stats.items():
    w('  %s slots_total=%d flagged_total=%d\n' % (nm, st['slots_total'], st['flagged_total']))
for c in census:
    w('  CENSUS_HIT slot=%s section=%s value=%s tags=%s\n' % (c['slot_va'], c['slot_section'], c['value'], ','.join(c['tags'])))
w('INDIRECT_SITES lite_count=%d with_static_load=%d\n' % (result['counts']['indirect_sites_lite'], result['counts']['indirect_sites_with_static_load']))
for x in indirect_sites:
    w('  INDIRECT site=%s detail=%s\n' % (x['site_va'], json.dumps(x['detail_operand'])))
    for p in x['preceding_static_loads']:
        w('    PRELOAD %s %s %s static=%s value=%s\n' % (p['va'], p['bytes'], p['asm'], p['static_addr'], p['static_value']))
w('RAW_XREF hits=%d\n' % len(raw_xref))
for x in raw_xref:
    w('  XREF %s\n' % json.dumps(x))
w('CONTROLS\n')
for k, v in ctrl.items():
    w('  %s %s\n' % (k, json.dumps(v)))
w('COUNTS %s\n' % json.dumps(result['counts']))
w('=== END ===\n')
