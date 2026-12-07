#!/usr/bin/env python3
"""R494 main-session independent recompute (rule D). One consolidated run.
Verifies cardA and cardB key numbers from raw bytes and capstone, with
positive/negative controls. No whole-.text detail=True.
"""
import hashlib, json, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
FAIL = []
CHECKS = []

def check(name, cond, detail=''):
    CHECKS.append((name, bool(cond), detail))
    if not cond:
        FAIL.append(name)

def u32(b, off):
    return struct.unpack_from('<I', b, off)[0]

def va_to_raw(sections, va):
    for s in sections:
        if s['va'] <= va < s['va'] + s['raw_size']:
            return s['raw_ptr'] + (va - s['va'])
    return None

raw = EXE.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
check('exe_sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
check('exe_size', len(raw) == 4825360, str(len(raw)))
# Minimal PE parse
pe = u32(raw, 0x3c)
check('pe_offset', raw[pe:pe+4] == b'PE\0\0', hex(pe))
machine, nsec = struct.unpack_from('<HH', raw, pe+4)
imagebase = u32(raw, pe+24+28)
check('imagebase', imagebase == 0x400000, hex(imagebase))
opt_size = struct.unpack_from('<H', raw, pe+4+16)[0]
sec_off = pe + 24 + opt_size
sections = []
for i in range(nsec):
    o = sec_off + 40*i
    name = raw[o:o+8].rstrip(b'\0').decode('latin1')
    vsize, va_rva, rsize, rptr = struct.unpack_from('<IIII', raw, o+8)
    chars = u32(raw, o+36)
    sections.append(dict(name=name, va=imagebase + va_rva, va_rva=va_rva, vsize=vsize, raw_size=rsize, raw_ptr=rptr, chars=chars))
text = next(s for s in sections if s['name'] == '.text')
check('text_section', text['va'] == 0x401000 and text['raw_ptr'] == 0x1000 and text['raw_size'] == 0x3e0000, str(text))
check('nsec_5', len(sections) == 5, str(len(sections)))

# Eight installer anchors, raw-byte check
sites = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
def anchor_ok(va, disp0, disp4):
    r = va_to_raw(sections, va)
    if r is None: return False
    b = raw[r:r+13]
    # esi form: c7 06 d0 d1 d2 d3 c7 46 04 d4 d5 d6 d7
    # edi form: c7 07 d0 d1 d2 d3 c7 47 04 d4 d5 d6 d7
    return b[0] == 0xc7 and b[1] in (0x06, 0x07) and b[7] in (0x46, 0x47) and b[8] == 0x04 and u32(b, 2) == disp0 and u32(b, 9) == disp4
check('eight_anchors', all(anchor_ok(v, 0x7e8b38, 0x7e8b1c) for v in sites),
      ' '.join(hex(v) for v in sites))
for shift in (1, 2):
    check(f'anchor_shift_plus{shift}_zero', sum(anchor_ok(v+shift, 0x7e8b38, 0x7e8b1c) for v in sites) == 0)
check('anchor_deadbeef_zero', sum(anchor_ok(v, 0xdeadbeef, 0xdeadbeef) for v in sites) == 0)

# Raw E8 rel32 enumeration over .text bytes (no disasm), with single-hit detail validation.
tstart, tend = text['raw_ptr'], text['raw_ptr'] + text['raw_size']
callers = {}
e8_count = 0
bad_e8 = 0
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
for r in range(tstart, tend - 5):
    if raw[r] != 0xe8:
        continue
    src = text['va'] + (r - tstart)
    dst = (src + 5 + struct.unpack_from('<i', raw, r+1)[0]) & 0xffffffff
    callers.setdefault(dst, []).append(src)
    e8_count += 1
# validate E8 opcode for all inbound of key targets via detail on the 5 bytes
for tgt in [0x4d2db0, 0x4d08b0, 0x6c5fcc, 0x7e8bc0, 0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790]:
    for src in callers.get(tgt, []):
        rr = va_to_raw(sections, src)
        if rr is None:
            bad_e8 += 1
            continue
        ins = next(md.disasm(raw[rr:rr+5], src), None)
        if ins is None or ins.mnemonic != 'call' or ins.bytes[0] != 0xe8:
            bad_e8 += 1
check('raw_e8_enumeration_nonempty', e8_count > 50000, str(e8_count))
check('e8_opcode_validation', bad_e8 == 0, f'ok={e8_count} bad={bad_e8}')
check('callers_0x4d2db0', sorted(callers.get(0x4d2db0, [])) == [0x4d09e7, 0x4d0c92, 0x4d0f81, 0x4d13f1, 0x4d2547], str([hex(x) for x in callers.get(0x4d2db0, [])]))
check('callers_0x4d08b0', callers.get(0x4d08b0, []) == [0x6c5fcc], str([hex(x) for x in callers.get(0x4d08b0, [])]))
check('callers_0x6c5fcc_zero', len(callers.get(0x6c5fcc, [])) == 0, str(callers.get(0x6c5fcc, [])))
check('callers_0x7e8bc0_zero', len(callers.get(0x7e8bc0, [])) == 0, str(callers.get(0x7e8bc0, [])))
for tgt in [0x4d08b1, 0x4d08b2, 0x6c5fcd, 0x6c5fce, 0x7e8bc1, 0x7e8bc2, 0xdeadbeef]:
    check(f'wrong_anchor_{hex(tgt)}_zero', len(callers.get(tgt, [])) == 0, str(callers.get(tgt, [])))
pos = {'0x410170': 48, '0x4101c0': 44, '0x410320': 54, '0x410380': 42, '0x565730': 435, '0x6d2790': 58}
pos_got = {k: len(callers.get(int(k, 16), [])) for k in pos}
check('positive_controls_exact', pos_got == pos, str(pos_got))
check('positive_controls_at_least5', sum(v > 0 for v in pos_got.values()) >= 5, str(pos_got))

# Absolute dword references to 0x7e8bc0 in .text raw bytes
refs_c0 = []
for r in range(tstart, tend - 4):
    if u32(raw, r) == 0x7e8bc0:
        refs_c0.append(text['va'] + (r - tstart))
check('abs_refs_0x7e8bc0', refs_c0 == [0x4d1858, 0x4d2d18, 0x4d2d68, 0x4d2dcc], str([hex(x) for x in refs_c0]))

# CardA key write: 0x4d1855 mov [edi+0x5c], 0x7e8bc0 = c7 47 5c c0 8b 7e 00
r = va_to_raw(sections, 0x4d1855)
write_bytes = raw[r:r+7]
check('cardA_write_0x7e8bc0_at_0x4d1855', write_bytes == bytes.fromhex('c7475cc08b7e00'), write_bytes.hex())

# 0x7e8bc0 16 slots and union-39 intersection with the two tables
r_c0 = va_to_raw(sections, 0x7e8bc0)
slots_c0 = [u32(raw, r_c0 + 4*i) for i in range(16)]
r_a = va_to_raw(sections, 0x7e8b38)
r_b = va_to_raw(sections, 0x7e8b1c)
tbl_a = [u32(raw, r_a + 4*i) for i in range(32)]
tbl_b = [u32(raw, r_b + 4*i) for i in range(32)]
union39 = set(tbl_a) | set(tbl_b)
check('two_table_union_39', len(union39) == 39 and sum(1 for i in range(25) if tbl_b[7+i] == tbl_a[i]) == 25, str(len(union39)))
check('c0_slots_first16', slots_c0 == [0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2980, 0, 0, 0x404e0000, 0xa2529d39, 0x3f91df46, 0, 0, 0, 5], str([hex(x) for x in slots_c0]))
inter = [x for x in slots_c0 if x in union39]
check('c0_union39_intersection_1', inter == [0x4d29b0], str([hex(x) for x in inter]))
check('c0_range_after_two_tables', min(0x7e8bc0, 0x7e8b38, 0x7e8b1c) == 0x7e8b1c and 0x7e8bc0 > max(0x7e8b38, 0x7e8b1c), 'range check')

# CardB detailed decode: 0x6c5fcc first ret 0x6c5fde; call bytes; upstream 0x6c5f90 alloc chain
md.detail = True
def decode_window(va, nbytes):
    rr = va_to_raw(sections, va)
    return list(md.disasm(raw[rr:rr+nbytes], va))

ins6 = decode_window(0x6c5fcc, 32)
first_ret6 = next(i for i in ins6 if i.mnemonic == 'ret')
check('func_6c5fcc_first_ret', first_ret6.address == 0x6c5fde and len([i for i in ins6 if i.address <= first_ret6.address]) == 8,
      f'{hex(first_ret6.address)} n=8')
call6 = [i for i in ins6[:8] if i.mnemonic == 'call']
check('func_6c5fcc_call_target', len(call6) == 1 and call6[0].op_str == '0x4d08b0' and call6[0].bytes == b'\xe8\xdf\xa8\xe0\xff', str([(i.address, i.op_str, i.bytes.hex()) for i in call6]))
check('func_6c5fcc_no_ecx_write_before_call', not any('ecx' in i.op_str for i in ins6[:8]), str([(hex(i.address), i.mnemonic, i.op_str) for i in ins6[:8]]))

ins4 = decode_window(0x4d08b0, 201)
check('func_4d08b0_first_ret', ins4[-1].address == 0x4d0978 and ins4[-1].mnemonic == 'ret' and len(ins4) == 59,
      f'{hex(ins4[-1].address)} n={len(ins4)}')
writes_38 = [i for i in ins4 if i.mnemonic == 'mov' and '0x7e8b38' in i.op_str]
writes_1c = [i for i in ins4 if i.mnemonic == 'mov' and '0x7e8b1c' in i.op_str]
check('func_4d08b0_table_writes', [i.address for i in writes_38] == [0x4d0909] and [i.address for i in writes_1c] == [0x4d090f], str([(hex(i.address), i.op_str) for i in writes_38+writes_1c]))
body4 = raw[va_to_raw(sections, 0x4d08b0):va_to_raw(sections, 0x4d08b0)+201]
check('func_4d08b0_no_c0', struct.pack('<I', 0x7e8bc0) not in body4, 'raw c0 absent')

# Upstream chain at 0x6c5fbc..0x6c5fcc
chain = decode_window(0x6c5fbc, 0x6c5fcc + 5 - 0x6c5fbc)
texts = [(hex(i.address), i.mnemonic, i.op_str, i.bytes.hex()) for i in chain]
has_alloc = any(i.mnemonic == 'call' and i.op_str == '0x7c8e17' for i in chain)
has_mov_ecx = any(i.mnemonic == 'mov' and i.op_str == 'ecx, eax' and i.address == 0x6c5fca for i in chain)
has_call_up = any(i.address == 0x6c5fcc and i.mnemonic == 'call' and i.op_str == '0x4d08b0' for i in chain)
check('upstream_alloc_chain', has_alloc and has_mov_ecx and has_call_up, str(texts))

# Verdict consistency with cards
check('verdict_cardA_verdict_str', 'H1_STATIC_REACHABLE' in (ROOT/'_r494/cardA/summary.md').read_text())
check('verdict_cardB_verdict_str', 'H3_static_insufficient' in (ROOT/'_r494/cardB/evidence.json').read_text())

print(f'=== R494 MAIN RECOMPUTE: {len(CHECKS)-len(FAIL)}/{len(CHECKS)} PASS ===')
for name, ok, detail in CHECKS:
    print(('PASS' if ok else 'FAIL'), name, detail)
out = dict(checks=[dict(name=n, ok=o, detail=d) for n, o, d in CHECKS], pass_count=len(CHECKS)-len(FAIL), total=len(CHECKS), fail=FAIL)
(ROOT/'_r494/main_recompute.json').write_text(json.dumps(out, indent=2, ensure_ascii=False))
sys.exit(1 if FAIL else 0)
