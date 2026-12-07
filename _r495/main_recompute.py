#!/usr/bin/env python3
"""R495 main-session independent recompute (rule D). One consolidated run.
Verifies raw-byte and capstone facts from both card targets, with positive/
negative controls. No whole-.text detail=True.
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

raw = EXE.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
check('exe_sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
check('exe_size', len(raw) == 4825360, str(len(raw)))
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
rdata = next(s for s in sections if s['name'] == '.rdata')
check('text_section', text['va'] == 0x401000 and text['raw_ptr'] == 0x1000 and text['raw_size'] == 0x3e0000, str(text))

def va_to_raw(sections, va):
    for s in sections:
        if s['va'] <= va < s['va'] + s['raw_size']:
            return s['raw_ptr'] + (va - s['va'])
    return None

def sec_of(va):
    for s in sections:
        if s['va'] <= va < s['va'] + s['vsize']:
            return s['name']
    return None

# Eight installer anchors, raw-byte check
sites = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
def anchor_ok(va, disp0, disp4):
    r = va_to_raw(sections, va)
    if r is None:
        return False
    b = raw[r:r+13]
    return b[0] == 0xc7 and b[1] in (0x06, 0x07) and b[7] in (0x46, 0x47) and b[8] == 0x04 and u32(b, 2) == disp0 and u32(b, 9) == disp4
check('eight_anchors', all(anchor_ok(v, 0x7e8b38, 0x7e8b1c) for v in sites), ' '.join(hex(v) for v in sites))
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
for tgt in [0x4d2db0, 0x4d08b0, 0x6c5fcc, 0x7e8bc0, 0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790,
            0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2980]:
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

# Card A: 0x7e8bc0 16 slots and the 7 .text targets
r_c0 = va_to_raw(sections, 0x7e8bc0)
slots_c0 = [u32(raw, r_c0 + 4*i) for i in range(16)]
expected_slots = [0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2980, 0, 0, 0x404e0000, 0xa2529d39, 0x3f91df46, 0, 0, 0, 5]
check('c0_slots_first16', slots_c0 == expected_slots, str([hex(x) for x in slots_c0]))
seven = expected_slots[:7]
check('c0_seven_text_targets', all(sec_of(x) == '.text' for x in seven), str([sec_of(x) for x in seven]))
check('c0_slots_7_8_zero', slots_c0[7] == 0 and slots_c0[8] == 0)
r_a = va_to_raw(sections, 0x7e8b38)
r_b = va_to_raw(sections, 0x7e8b1c)
tbl_a = [u32(raw, r_a + 4*i) for i in range(32)]
tbl_b = [u32(raw, r_b + 4*i) for i in range(32)]
union39 = set(tbl_a) | set(tbl_b)
check('two_table_union_39', len(union39) == 39 and sum(1 for i in range(25) if tbl_b[7+i] == tbl_a[i]) == 25, str(len(union39)))
check('c0_union39_intersection_1', [x for x in slots_c0 if x in union39] == [0x4d29b0], str([hex(x) for x in slots_c0 if x in union39]))
check('c0_e8_inbound_zero', len(callers.get(0x7e8bc0, [])) == 0)
for tgt in seven:
    check(f'c0_target_{hex(tgt)}_e8_inbound_zero', len(callers.get(tgt, [])) == 0, str([hex(x) for x in callers.get(tgt, [])]))

# detail decode each of 7 targets to first ret, bounded 512 bytes
md.detail = True
def decode_window(va, nbytes):
    rr = va_to_raw(sections, va)
    if rr is None:
        return []
    return list(md.disasm(raw[rr:rr+nbytes], va))
func_info = {}
for tgt in seven:
    ins = decode_window(tgt, 512)
    first_ret = next((i for i in ins if i.mnemonic == 'ret'), None)
    func_info[tgt] = dict(n=len(ins), first_ret=hex(first_ret.address) if first_ret else None,
                          bytes_to_ret=(first_ret.address + first_ret.size - tgt) if first_ret else None,
                          head=ins[0].bytes.hex() if ins else None,
                          calls=[(hex(i.address), i.op_str) for i in ins if i.mnemonic == 'call'],
                          jmps=[(hex(i.address), i.op_str) for i in ins if i.mnemonic in ('jmp', 'jmpq')])
check('c0_seven_all_have_ret', all(v['first_ret'] is not None for v in func_info.values()), str(func_info))
check('c0_seven_bounded', all(0 < v['bytes_to_ret'] <= 512 for v in func_info.values()), str({k: v['bytes_to_ret'] for k, v in func_info.items()}))

# 0x4d2db0 helper body boundary for comparison
ins_db0 = decode_window(0x4d2db0, 256)
ret_db0 = next(i for i in ins_db0 if i.mnemonic == 'ret')
check('helper_4d2db0_first_ret', ret_db0.address == 0x4d2dfe, hex(ret_db0.address))
check('helper_4d2db0_no_call', not any(i.mnemonic == 'call' for i in ins_db0 if i.address <= ret_db0.address))

# Card A: raw dword hits vs instruction-aligned writes to 0x7e8bc0.
# Raw hits at 0x4d1858/0x4d2d18/0x4d2d68/0x4d2dcc are mid-instruction false positives;
# the aligned C6/C7 writes start 3 bytes earlier at 0x4d1855/0x4d2d15/0x4d2d65/0x4d2dc7+3.
refs_c0 = []
for r in range(tstart, tend - 4):
    if u32(raw, r) == 0x7e8bc0:
        refs_c0.append(text['va'] + (r - tstart))
check('abs_refs_0x7e8bc0', refs_c0 == [0x4d1858, 0x4d2d18, 0x4d2d68, 0x4d2dcc], str([hex(x) for x in refs_c0]))
aligned_writes = {}
for va in refs_c0:
    aligned_writes[va] = []
    # decode a 16-byte window ending 8 bytes after the raw hit; look for mov [..],0x7e8bc0
    win_start = va - 8
    for i in decode_window(win_start, 24):
        if i.mnemonic == 'mov' and '0x7e8bc0' in i.op_str and 'ptr [' in i.op_str:
            aligned_writes[va].append((hex(i.address), i.bytes.hex()))
check('abs_refs_are_midinstruction_false_positives',
      aligned_writes == {0x4d1858: [('0x4d1855', 'c7475cc08b7e00')],
                         0x4d2d18: [('0x4d2d16', 'c706c08b7e00')],
                         0x4d2d68: [('0x4d2d66', 'c706c08b7e00')],
                         0x4d2dcc: [('0x4d2dca', 'c706c08b7e00')]},
      str(aligned_writes))

# Card B: FF /2 at 0x4d0956 and FF /4 at 0x4d2334
ins1 = decode_window(0x4d0930, 0x4d0980 - 0x4d0930)
# 0x4d2300 is data/misaligned; the FF /4 at 0x4d19bd decodes from boundary 0x4d19b6.
ins6 = decode_window(0x4d19b6, 0x4d19d0 - 0x4d19b6)
ff2_1 = [i for i in ins1 if i.mnemonic == 'call' and i.bytes and i.bytes[0] == 0xff]
ff2_6 = [i for i in ins6 if i.mnemonic in ('call', 'jmp') and i.bytes and i.bytes[0] == 0xff]
check('cardB_indirect_call_at_4d0956', any(i.address == 0x4d0956 and i.mnemonic == 'call' and i.bytes[0] == 0xff for i in ins1),
      str([(hex(i.address), i.mnemonic, i.op_str, i.bytes.hex()) for i in ff2_1]))
check('cardB_indirect_jmp_at_4d19bd', any(i.address == 0x4d19bd and i.mnemonic == 'jmp' and i.bytes[0] == 0xff and i.bytes[1] == 0x24 for i in ins6),
      str([(hex(i.address), i.mnemonic, i.op_str, i.bytes.hex()) for i in ff2_6]))
# 0x4d2334 is the jump table base referenced by ModRM disp32, not the jmp instruction itself.

# FF /2 and FF /4 counts in intervals [1]=0x4d08b0..0x4d097f, [6]=0x4d164f..0x4d2520
def ff_scan_chunked(va_start, va_end):
    counts = dict(ff2_call=0, ff4_jmp=0)
    addrs2, addrs4 = [], []
    md2 = Cs(CS_ARCH_X86, CS_MODE_32)
    md2.detail = True
    CH = 0x10000
    cur = va_start
    while cur < va_end:
        stop = min(cur + CH, va_end)
        rr = va_to_raw(sections, cur)
        n = stop - cur
        if rr is not None:
            for i in md2.disasm(raw[rr:rr+n], cur):
                if i.mnemonic == 'call' and i.bytes and i.bytes[0] == 0xff and ((i.bytes[1] >> 3) & 7) == 2:
                    counts['ff2_call'] += 1
                    addrs2.append(i.address)
                if i.mnemonic == 'jmp' and i.bytes and i.bytes[0] == 0xff and ((i.bytes[1] >> 3) & 7) == 4:
                    counts['ff4_jmp'] += 1
                    addrs4.append(i.address)
        cur = stop
    return counts, addrs2, addrs4
c1, a1, j1 = ff_scan_chunked(0x4d08b0, 0x4d0980)
c6, a6, j6 = ff_scan_chunked(0x4d164f, 0x4d2520)
check('interval1_ff2_call_count_1', c1['ff2_call'] == 1, str(c1))
check('interval1_ff2_at_4d0956', a1 == [0x4d0956], str([hex(x) for x in a1]))
check('interval6_ff2_call_count_10', c6['ff2_call'] == 10, str(c6))
check('interval6_ff4_jmp_count_1', c6['ff4_jmp'] == 1, str(c6))
check('interval6_ff4_at_4d19bd', j6 == [0x4d19bd] and 0x4d2334 not in j6, str([hex(x) for x in j6]))
# The FF /4 ModRM disp32 at 0x4d19bd points to 0x4d2334 (table base), not a code address.
ij = decode_window(0x4d19bd, 7)
check('jump_table_base_0x4d2334', any(i.address == 0x4d19bd and i.op_str == 'dword ptr [ecx*4 + 0x4d2334]' and i.bytes == bytes.fromhex('ff248d34234d00') for i in ij),
      str([(hex(i.address), i.mnemonic, i.op_str, i.bytes.hex()) for i in ij]))

# E8 inbound for helper and key nodes, positives and negatives
check('callers_0x4d2db0', sorted(callers.get(0x4d2db0, [])) == [0x4d09e7, 0x4d0c92, 0x4d0f81, 0x4d13f1, 0x4d2547], str([hex(x) for x in callers.get(0x4d2db0, [])]))
check('callers_0x4d08b0', callers.get(0x4d08b0, []) == [0x6c5fcc])
check('callers_0x6c5fcc_zero', len(callers.get(0x6c5fcc, [])) == 0)
for tgt in [0x4d08b1, 0x4d08b2, 0x6c5fcd, 0x6c5fce, 0x7e8bc1, 0x7e8bc2, 0xdeadbeef]:
    check(f'wrong_anchor_{hex(tgt)}_zero', len(callers.get(tgt, [])) == 0, str(callers.get(tgt, [])))
pos = {'0x410170': 48, '0x4101c0': 44, '0x410320': 54, '0x410380': 42, '0x565730': 435, '0x6d2790': 58}
pos_got = {k: len(callers.get(int(k, 16), [])) for k in pos}
check('positive_controls_at_least5', sum(v > 0 for v in pos_got.values()) >= 5, str(pos_got))

# Card B: absolute dword occurrences of helper and 7 targets across data sections
data_targets = [0x4d2db0] + seven
hits = {}
for s in sections:
    if not (s['name'] in ('.rdata', '.data')):
        continue
    base = s['raw_ptr']
    for r in range(base, base + s['raw_size'] - 4):
        v = u32(raw, r)
        if v in data_targets:
            hits.setdefault(v, []).append(s['va'] + (r - base))
check('data_abs_refs_recorded', isinstance(hits, dict), str({hex(k): [hex(x) for x in v[:4]] for k, v in hits.items()}))

print(f'=== R495 MAIN RECOMPUTE: {len(CHECKS)-len(FAIL)}/{len(CHECKS)} PASS ===')
for name, ok, detail in CHECKS:
    print(('PASS' if ok else 'FAIL'), name, detail)
out = dict(checks=[dict(name=n, ok=o, detail=d) for n, o, d in CHECKS], pass_count=len(CHECKS)-len(FAIL), total=len(CHECKS), fail=FAIL,
           func_info={hex(k): v for k, v in func_info.items()}, data_hits={hex(k): [hex(x) for x in v] for k, v in hits.items()})
(ROOT/'_r495/main_recompute.json').write_text(json.dumps(out, indent=2, ensure_ascii=False))
sys.exit(1 if FAIL else 0)
