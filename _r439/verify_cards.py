#!/usr/bin/env python3
# R439 主会话独立复算：任务2453/2454 核心数字（规则 D）
# 只读取 EXE 与两卡 EVIDENCE；不修改任何业务文件。
import hashlib, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = 0x400000
EXE = Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
data = EXE.read_bytes()
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
checks = []
def ck(name, got, exp): checks.append((name, got, exp, got == exp))

def raw(va): return va - BASE

# 文件身份
ck('sha256', hashlib.sha256(data).hexdigest(),
   '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# ---- 任务2453 / 卡A：0x7CD9F5 ----
b = data[raw(0x7CD9F5):raw(0x7CD9F5) + 0xC0]
ins = list(md.disasm(b, 0x7CD9F5))
ck('A_entry16', b[:16].hex(), '558bec8b450856833c85a8c28700008d')
r = next(i for i in ins if i.mnemonic in ('ret', 'retf'))
body = [i for i in ins if i.address <= r.address]
ck('A_first_ret_va', hex(r.address), '0x7cda55')
ck('A_first_ret_bytes', r.bytes.hex(), 'c3')
ck('A_body_insn_count', len(body), 37)
ck('A_body_size', r.address + 1 - 0x7CD9F5, 97)
ck('A_next_prefix', hex(b[r.address + 1 - 0x7CD9F5]), '0x55')
ck('A_no_ret_imm', all(i.mnemonic != 'ret' or i.bytes.hex() == 'c3' for i in body), True)
ck('A_entry_seq', [(i.mnemonic, i.op_str) for i in body[:3]],
   [('push', 'ebp'), ('mov', 'ebp, esp'), ('mov', 'eax, dword ptr [ebp + 8]')])
sites = []
for i in range(len(data) - 4):
    if data[i] == 0xE8:
        rel = struct.unpack_from('<i', data, i + 1)[0]
        if i + BASE + 5 + rel == 0x7CD9F5:   # E8 字节偏移 i，VA=i+BASE
            sites.append(i + BASE)
ck('A_e8_count', len(sites), 55)
ck('A_site_0x7C93F3', 0x7C93F3 in sites, True)
ck('A_first5_sites', [hex(x) for x in sites[:5]],
   ['0x7c8a99', '0x7c8d90', '0x7c93f3', '0x7c947e', '0x7c9812'])
nb = next(md.disasm(data[raw(0x7CD9F6):raw(0x7CD9F6) + 5], 0x7CD9F6))
ck('A_neg_control', (nb.mnemonic, nb.op_str), ('mov', 'ebp, esp'))

# ---- 任务2454 / 卡B：0x7CF6F7 ----
b2 = data[raw(0x7CF6F7):raw(0x7CF6F7) + 0x100]
ins2 = list(md.disasm(b2, 0x7CF6F7))
ck('B_actual_bytes', b2[:6].hex(), '8b2d7c127e00')
ck('B_A1_claim_refuted', b2[:5].hex() != 'a17c127e00', True)
f = next(i for i in ins2 if i.address == 0x7CF6F7)
ck('B_first_insn', (f.mnemonic, f.op_str.lower()), ('mov', 'ebp, dword ptr [0x7e127c]'))
r2 = next(i for i in ins2 if i.mnemonic == 'ret')
body2 = [i for i in ins2 if i.address <= r2.address]
ck('B_first_ret_va', hex(r2.address), '0x7cf761')
ck('B_call_ebp_vas', [hex(i.address) for i in body2 if i.mnemonic == 'call' and i.op_str == 'ebp'],
   ['0x7cf733', '0x7cf751'])
ck('B_call_ebp_bytes', [i.bytes.hex() for i in body2 if i.mnemonic == 'call' and i.op_str == 'ebp'],
   ['ffd5', 'ffd5'])
ck('B_no_ebp_base_in_body', [hex(i.address) for i in body2 if '[ebp' in i.op_str.lower()], [])
ck('B_ebp_base_after_ret', [hex(i.address) for i in ins2 if i.address > r2.address and '[ebp' in i.op_str.lower()],
   ['0x7cf7ee', '0x7cf7f1'])
ck('B_pop_ebp_before_ret',
   any(i.mnemonic == 'pop' and i.op_str == 'ebp' for i in body2), True)
ck('B_FFD5_count', sum(1 for i in range(len(data)-1) if data[i] == 0xFF and data[i+1] == 0xD5), 616)
ck('B_FFE5_count', sum(1 for i in range(len(data)-1) if data[i] == 0xFF and data[i+1] == 0xE5), 16)
n2 = next(md.disasm(data[raw(0x7CF6F8):raw(0x7CF6F8) + 5], 0x7CF6F8))
ck('B_neg_control', (n2.mnemonic, n2.op_str.lower()), ('sub', 'eax, 0x7e127c'))

ok = sum(1 for c in checks if c[3])
print(f'RECOMPUTE {ok}/{len(checks)} PASS; FAIL={len(checks)-ok}')
for n, g, e, p in checks:
    if not p: print(f'FAIL {n}: got={g!r} expected={e!r}')
print('POSCTRL: sha/entry16/A1-refuted/call-ebp/FFD5 all checked above')
print('NEGCTRL: A_neg_control and B_neg_control checked above')
sys.exit(0 if ok == len(checks) else 1)
