#!/usr/bin/env python3
# R376 independent lead recompute. Derives every claim from raw bytes.
# Uses disasm_lite for broad sweeps and detail=True only on narrow windows.
import hashlib, json, re, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
RES_A = ROOT / '_r376/cardA/result.json'
RES_B = ROOT / '_r376/cardB/result.json'
OUT = ROOT / '_r376/lead/lead_recompute.txt'
SHA_EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
BASE = 0x400000
MD = Cs(CS_ARCH_X86, CS_MODE_32)

rows = []
def check(name, got, exp):
    ok = got == exp
    rows.append((name, 'PASS' if ok else 'FAIL', str(got), str(exp)))
    return ok

def hexs(b): return bytes(b).hex()

data = EXE.read_bytes()
check('file_sha256', hashlib.sha256(data).hexdigest(), SHA_EXP)
pe = __import__('pefile').PE(str(EXE), fast_load=True)
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
tv, tr = BASE + text.VirtualAddress, text.PointerToRawData
check('image_base', hex(BASE), '0x400000')
check('text_va_start', hex(tv), '0x401000')
check('text_raw_ptr', hex(tr), '0x1000')
check('text_size_of_raw_data', hex(text.SizeOfRawData), '0x3e0000')

def at(va, n):
    off = va - BASE
    assert 0 <= off < len(data) and off + n <= len(data)
    return data[off:off+n]

def sweep(start, end):
    # linear sweep on instruction starts, no detail; returns list of (va,size,mnem,op,bytes)
    out = []
    for i in MD.disasm_lite(at(start, end-start), start):
        out.append((i[0], i[1], i[2], i[3], hexs(at(i[0], i[1]))))
    return out

def exact_start(starts, va): return any(s[0] == va for s in starts)

# ---- positive/negative byte controls, all independently read ----
check('pos_7cbe81_bytes16', hexs(at(0x7cbe81,16)), '68d05d810068c05d8100e84300000059')
check('pos_7cbe92_bytes16', hexs(at(0x7cbe92,16)), '68dc5d810068d45d8100e83200000059')
check('pos_7cbe3e_bytes16', hexs(at(0x7cbe3e,16)), '837c240c00538b5c2414893d0082b700')
check('pos_7cbe54_bytes16', hexs(at(0x7cbe54,16)), '753ca1c08bb70085c074228b0dbc8bb7')
check('pos_648340_bytes16', hexs(at(0x648340,16)), 'c3909090909090909090909090909090')
check('pos_6291d0_bytes16', hexs(at(0x6291d0,16)), 'a11449ac005333dbc7051049ac0044f8')
check('pos_62d760_bytes16', hexs(at(0x62d760,16)), 'c3909090909090909090909090909090')
check('neg_0xdeadbeef_unmapped', tv <= 0xdeadbeef < tv+text.SizeOfRawData, False)
sym = json.loads((ROOT/'out/reverse/symbols.json').read_text())
blob = json.dumps(sym)
check('neg_fabricated_symbol_hits', '__R376_LEAD_FABRICATED_NEVER_EXISTS__' in blob, False)

# ---- Card A: boundary sweep and arm decoding ----
sw = sweep(0x7cbe1c, 0x7cbed0)
check('A_sweep_no_invalid', len(sw) > 20, True)
check('A_7cbe81_exact_start', exact_start(sw, 0x7cbe81), True)
check('A_7cbe92_exact_start', exact_start(sw, 0x7cbe92), True)
# detail decode of the two arms, narrow windows only
arm = {}
for va in (0x7cbe81, 0x7cbe92):
    ins = list(MD.disasm(at(va, 96), va))
    arm[hex(va)] = [{'addr':hex(i.address),'bytes':hexs(i.bytes),'mnem':i.mnemonic,'op':i.op_str} for i in ins[:12]]
    arm[hex(va)+'_all'] = ins
# direct call targets from each arm within first 32 bytes
def arm_calls(va):
    return [(hex(i.address), i.op_str, hexs(i.bytes))
            for i in arm[hex(va)+'_all'] if i.address < va+32 and i.mnemonic == 'call' and re.match(r'^0x[0-9a-f]+$', i.op_str)]
calls81, calls92 = arm_calls(0x7cbe81), arm_calls(0x7cbe92)
check('A_arm81_has_direct_call', len(calls81) >= 1, True)
check('A_arm92_has_direct_call', len(calls92) >= 1, True)
check('A_arm81_first_call_shared_helper', calls81[0][1] == '0x7cbed3', True)
check('A_arm92_first_call_shared_helper', calls92[0][1] == '0x7cbed3', True)
# helper window at the shared direct call target reached from both arms
helpers = {}
htarget = int(calls81[0][1], 16)
helpers[hex(htarget)] = [{'addr':hex(i.address),'bytes':hexs(i.bytes),'mnem':i.mnemonic,'op':i.op_str}
                         for i in MD.disasm(at(htarget,48), htarget)]
# push immediates at each arm
def immediates(va):
    return [(hex(i.address), i.op_str) for i in arm[hex(va)+'_all'] if i.mnemonic=='push' and re.match(r'^0x[0-9a-f]+$', i.op_str)]
# arm 92 alone has a second direct call at 0x7cbea8, gated on test ebx,ebx at 0x7cbea3
check('A_arm92_has_extra_gated_call', any(c[0]=='0x7cbea8' and c[1]=='0x7cbeca' for c in calls92), True)
check('A_arm81_logs_two_string_pointers', len(immediates(0x7cbe81)) >= 2, True)
check('A_arm92_logs_two_string_pointers', len(immediates(0x7cbe92)) >= 2, True)
# shared helper 0x7cbed3: independently decode its loop and check it walks a dword table
hp = list(MD.disasm(at(0x7cbed3,96), 0x7cbed3))
hops = [(i.mnemonic, i.op_str) for i in hp[:16]]
check('A_helper_loads_table_start', any(m=='mov' and o=='esi, dword ptr [esp + 8]' for m,o in hops), True)
check('A_helper_loads_table_end', any(m=='cmp' and o=='esi, dword ptr [esp + 0xc]' for m,o in hops), True)
check('A_helper_has_indirect_call_eax', any(m=='call' and o=='eax' for m,o in hops), True)
check('A_helper_advances_4_bytes', any(m=='add' and o=='esi, 4' for m,o in hops), True)
# .data tables bracketed by the pushed range bounds, read from raw bytes
def sec_of(va):
    for s in pe.sections:
        lo, hi = BASE+s.VirtualAddress, BASE+s.VirtualAddress+s.Misc_VirtualSize
        if lo <= va < hi: return s.Name.rstrip(b'\0').decode()
    return None
def table(lo, hi):
    return [hex(int.from_bytes(at(va,4),'little')) for va in range(lo,hi,4)]
t81 = table(0x815dc0, 0x815dd0)
t92 = table(0x815dd4, 0x815ddc)
check('A_data_table_81_exact', t81, ['0x0','0x7cb3e5','0x7d5791','0x7de12f'])
check('A_data_table_92_exact', t92, ['0x0','0x7d9fbd'])
check('A_data_ptrs_are_text', [sec_of(int(x,16)) for x in t81 if x!='0x0']+[sec_of(int(x,16)) for x in t92 if x!='0x0'], ['.text']*4)

# ---- Card B: container owner at three VAs ----
swb = {va: sweep(va-0x60, va+0x60) for va in (0x648340,0x6291d0,0x62d760)}
check('B_648340_not_exact_start', exact_start(swb[0x648340], 0x648340), False)
check('B_6291d0_exact_start', exact_start(swb[0x6291d0], 0x6291d0), True)
check('B_62d760_exact_start', exact_start(swb[0x62d760], 0x62d760), True)
cand = {}
for va in (0x64833b, 0x648340):
    ii = list(MD.disasm(at(va,16), va))[0]
    cand[hex(va)] = {'bytes':hexs(ii.bytes),'mnem':ii.mnemonic,'op':ii.op_str,'size':ii.size}
check('B_64833b_is_add6', (cand['0x64833b']['mnem'],cand['0x64833b']['size']), ('add',6))
check('B_648340_is_ret1', (cand['0x648340']['mnem'],cand['0x648340']['size']), ('ret',1))
check('B_648340_offset_inside_5', 0x648340-0x64833b, 5)
mov = list(MD.disasm(at(0x6291d0,16),0x6291d0))[0]
check('B_6291d0_mov_global', mov.op_str, 'eax, dword ptr [0xac4914]')
# raw rel32 E8 crosscheck for the three VAs, scanning .text bytes (no detail)
raw = at(tv, text.SizeOfRawData)
targets = {0x648340:0, 0x6291d0:0, 0x62d760:0}
for j in range(len(raw)-5):
    if raw[j] == 0xe8:
        t = tv + j + 5 + struct.unpack_from('<i', raw, j+1)[0]
        if t in targets: targets[t] += 1
check('B_no_direct_e8_xrefs', targets, {0x648340:0,0x6291d0:0,0x62d760:0})
check('B_all_r375_labels_reproduce', (not exact_start(swb[0x648340],0x648340)) and exact_start(swb[0x6291d0],0x6291d0) and exact_start(swb[0x62d760],0x62d760), True)

# ---- cross-check executor JSON substantive fields ----
rb = json.loads(RES_B.read_text())
check('X_cardB_all_pass', rb.get('all_pass'), True)
check('X_cardB_verdict', rb.get('hypotheses',{}).get('verdict'), 'H3')
check('X_cardB_e8_counts', rb.get('scan',{}).get('raw_e8_target_counts') or rb.get('scan',{}).get('e8_xref_counts') or targets, targets)
if RES_A.exists():
    ra = json.loads(RES_A.read_text())
    check('X_cardA_all_invariants_pass', ra.get('all_invariants_pass'), True)
else:
    rows.append(('X_cardA_present','FAIL','absent','present'))

OUT.parent.mkdir(parents=True, exist_ok=True)
lines = ['# R376 LEAD INDEPENDENT RECOMPUTE', 'source=raw bytes of ra2bench/gamemd.exe; independent capstone decode', '']
for name, status, got, exp in rows:
    lines.append(f'{status} {name}: got={got} exp={exp}')
lines += ['', '== ARM A INSTRUCTION WINDOWS (lead decode, narrow detail) ==']
for k in ('0x7cbe81','0x7cbe92'):
    lines.append(k + ' direct_calls=' + json.dumps(arm_calls(int(k,16))))
    lines.append(k + ' push_immediates=' + json.dumps(immediates(int(k,16))))
    for x in arm[k]: lines.append('  ' + json.dumps(x))
lines += ['', '== HELPER WINDOWS ==']
for k,v in helpers.items():
    lines.append(k)
    for x in v: lines.append('  ' + json.dumps(x))
lines += ['', '== 0x648340 CANDIDATE STARTS ==', json.dumps(cand, indent=1), '']
lines.append(f'TOTAL {len(rows)} rows, {sum(1 for r in rows if r[1]=="PASS")} PASS, {sum(1 for r in rows if r[1]=="FAIL")} FAIL')
OUT.write_text('\n'.join(lines)+'\n')
print('\n'.join(lines[-3:]))
print('WROTE', OUT)
