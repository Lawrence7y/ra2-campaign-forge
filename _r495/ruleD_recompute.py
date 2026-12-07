#!/usr/bin/env python3
"""R495 rule-D recompute of card conclusions. Independently verifies
cardA prologue/body facts and cardB jump-table/global-slot claims.
"""
import hashlib, json, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
FAIL, CHECKS = [], []
def check(name, cond, detail=''):
    CHECKS.append((name, bool(cond), detail))
    if not cond: FAIL.append(name)
def u32(b, o): return struct.unpack_from('<I', b, o)[0]

raw = EXE.read_bytes()
pe = u32(raw, 0x3c); ib = u32(raw, pe+24+28)
osz = struct.unpack_from('<H', raw, pe+4+16)[0]; so = pe+24+osz
secs = []
for i in range(struct.unpack_from('<H', raw, pe+6)[0]):
    o = so+40*i; n = raw[o:o+8].rstrip(b'\0').decode('latin1')
    vs, va, rs, rp = struct.unpack_from('<IIII', raw, o+8)
    secs.append(dict(n=n, va=ib+va, vs=vs, rs=rs, rp=rp))
def v2r(va):
    for s in secs:
        if s['va'] <= va < s['va']+s['rs']: return s['rp']+va-s['va']
    return None
def sec_of(va):
    for s in secs:
        if s['va'] <= va < s['va']+s['vs']: return s['n']
    return None
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
def dec(va, n):
    r = v2r(va)
    return list(md.disasm(raw[r:r+n], va)) if r is not None else []

# Card A: 7 target bodies, prologues, body lengths, ret boundaries
seven = [0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2980]
body_lens = {}
heads = {}
for t in seven:
    ins = dec(t, 512)
    ret = next(i for i in ins if i.mnemonic == 'ret')
    body_lens[t] = ret.address + ret.size - t
    heads[t] = b''.join(i.bytes for i in ins[:4]).hex()
check('cardA_body_lengths', [body_lens[t] for t in seven] == [73,73,130,39,20,12,41], str([body_lens[t] for t in seven]))
check('cardA_seven_distinct_4byte_heads', len(set(heads.values())) == 7, str(heads))
helper_head = b''.join(i.bytes for i in dec(0x4d2db0, 16)[:4]).hex()
check('cardA_helper_head_differs_all', all(heads[t] != helper_head for t in seven), helper_head+' '+str(set(heads.values())))
# card A summary claims 0 shared 4-byte prologue prefixes with helper 53 56 57 8b
check('cardA_no_5356578b_prefix', all(not heads[t].startswith('5356578b') for t in seven), str(heads))
# Card A: 4 aligned writes at exact instruction starts
aligned = []
for a in [0x4d1855, 0x4d2d16, 0x4d2d66, 0x4d2dca]:
    ins = dec(a, 8)
    aligned.append(ins[0].bytes.hex() if ins and ins[0].address == a and '0x7e8bc0' in ins[0].op_str else None)
check('cardA_aligned_writes', aligned == ['c7475cc08b7e00','c706c08b7e00','c706c08b7e00','c706c08b7e00'], str(aligned))

# Card B: jump table jmp at 0x4d19bd, ecx index from byte table 0x4d2348
ins_j = dec(0x4d19b6, 0x4d19c4-0x4d19b6)
check('cardB_jmp_ff248d_at_4d19bd', any(i.address == 0x4d19bd and i.bytes == bytes.fromhex('ff248d34234d00') for i in ins_j), str([(hex(i.address),i.bytes.hex()) for i in ins_j]))
check('cardB_index_byte_table', any(i.address == 0x4d19b7 and i.bytes == bytes.fromhex('8a8848234d00') for i in ins_j))
# table base 0x4d2334 in .text; byte table 0x4d2348 in .text
check('cardB_table_bases_in_text', sec_of(0x4d2334) == '.text' and sec_of(0x4d2348) == '.text', sec_of(0x4d2334)+' '+sec_of(0x4d2348))
# enumerate 31 bytes at 0x4d2348
rt = v2r(0x4d2348)
idx_bytes = raw[rt:rt+31]
check('cardB_index_byte_values', sorted(set(idx_bytes)) == [0,1,2,3,4], str(sorted(set(idx_bytes))))
# enumerate 5 dword targets at 0x4d2334
rtab = v2r(0x4d2334)
targets = [u32(raw, rtab+4*i) for i in range(5)]
check('cardB_5_jump_targets', targets == [0x4d1c4a, 0x4d19c4, 0x4d2208, 0x4d1ad9, 0x4d2311], str([hex(x) for x in targets]))
check('cardB_targets_all_text', all(sec_of(x) == '.text' for x in targets))
check('cardB_targets_no_overlap_vtables', all(x not in seven and x != 0x4d2db0 for x in targets))
# Card B: extra FF /4 at 0x4d1c04 via raw enumeration, verify detail
raw_ff4 = []
text = next(s for s in secs if s['n'] == '.text')
# raw pattern ff 24 8d disp32 (jmp [ecx*4+disp32])
for r in range(text['rp'], text['rp']+text['rs']-7):
    if raw[r] == 0xff and raw[r+1] == 0x24 and raw[r+2] == 0x8d:
        va = text['va'] + (r - text['rp'])
        raw_ff4.append(va)
check('cardB_raw_ff24_8d_count', len(raw_ff4) >= 2, str([hex(x) for x in raw_ff4]))
# Card B: extra FF /4 at 0x4d1c04 uses opcode FF /4 with ModRM 0xa0 (jmp [eax+disp32]),
# not the ff 24 8d SIB form. Verify via bounded detail decode from a known boundary.
found_1c04 = False
for start in range(0x4d1bf0, 0x4d1c05):
    for i in dec(start, 0x4d1c0c-start):
        if i.address == 0x4d1c04 and i.mnemonic == 'jmp' and i.bytes[0] == 0xff:
            found_1c04 = True
            check('cardB_1c04_opstr', i.bytes == bytes.fromhex('ffa0f12c8200'), i.op_str+' '+i.bytes.hex())
            break
    if found_1c04: break
check('cardB_1c04_is_jmp', found_1c04)
# raw ff a0 hits in .text, confirm 0x4d1c04 is one of them
raw_ffa0 = []
for r in range(text['rp'], text['rp']+text['rs']-5):
    if raw[r] == 0xff and raw[r+1] == 0xa0:
        raw_ffa0.append(text['va'] + (r - text['rp']))
check('cardB_1c04_raw_ffa0', 0x4d1c04 in raw_ffa0, str([hex(x) for x in raw_ffa0[:8]]))
# Card B: global slot 0x8b3d10 in .data, zero initialized in file
check('cardB_global_8b3d10_in_data', sec_of(0x8b3d10) == '.data', str(sec_of(0x8b3d10)))
rg = v2r(0x8b3d10)
check('cardB_global_8b3d10_bss_no_file_bytes', rg is None, str(rg))
# BSS range: inside .data VA but beyond its raw_size; file has no initialized value.
data_sec = next(s for s in secs if s['n'] == '.data')
check('cardB_global_8b3d10_in_data_bss', data_sec['va']+data_sec['rs'] <= 0x8b3d10 < data_sec['va']+data_sec['vs'],
      hex(data_sec['va']+data_sec['rs'])+'..'+hex(data_sec['va']+data_sec['vs']))
# eax load from 0x8b3d10 before 0x4d0956
ins_c = dec(0x4d0930, 0x4d0956-0x4d0930)
check('cardB_eax_load_global', any(i.mnemonic == 'mov' and i.op_str == 'eax, dword ptr [0x8b3d10]' for i in ins_c),
      str([(hex(i.address), i.mnemonic, i.op_str) for i in ins_c[-5:]]))
# verify call [eax+8] at 0x4d0956
ic = dec(0x4d0956, 3)
check('cardB_call_eax8', ic and ic[0].bytes == bytes.fromhex('ff5008'), ic[0].op_str if ic else '')

print(f'=== R495 RULE-D RECOMPUTE: {len(CHECKS)-len(FAIL)}/{len(CHECKS)} PASS ===')
for n, ok, d in CHECKS: print(('PASS' if ok else 'FAIL'), n, d)
out = dict(checks=[dict(name=n, ok=o, detail=d) for n,o,d in CHECKS], pass_count=len(CHECKS)-len(FAIL), total=len(CHECKS), fail=FAIL,
           cardA_body_lengths={hex(k): v for k,v in body_lens.items()}, cardA_heads={hex(k): v for k,v in heads.items()},
           cardB_jump_targets=[hex(x) for x in targets], cardB_raw_ff4=[hex(x) for x in raw_ff4])
(ROOT/'_r495/ruleD_recompute.json').write_text(json.dumps(out, indent=2, ensure_ascii=False))
sys.exit(1 if FAIL else 0)
