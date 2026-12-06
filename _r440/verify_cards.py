#!/usr/bin/env python3
# R440 主会话独立复算（规则 D）：任务2456/2457 核心数字。
# 只读 EXE + 两卡 EVIDENCE，自行用 capstone/struct 复算，不复用子代理脚本。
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
ck('size', len(data), 4825360)

# ---- Card A / 2456: 0x7C9430 cdecl 单参 ----
ca = data[raw(0x7C9430):raw(0x7C9430) + 0x30]
ck('A_callee_entry16', ca[:16].hex(), 'ff35c482b700ff742408e80300000059')
ck('A_caller_push18', data[raw(0x7CDA0E):raw(0x7CDA0E)+2].hex(), '6a18')
ck('A_caller_e8_bytes', data[raw(0x7CDA10):raw(0x7CDA10)+5].hex(), 'e81bbaffff')
rel = struct.unpack_from('<i', data, raw(0x7CDA10)+1)[0]
ck('A_caller_rel32', rel, -17893)
ck('A_caller_target', 0x7CDA10 + 5 + rel, 0x7C9430)
ck('A_caller_mov_eax', data[raw(0x7CDA15):raw(0x7CDA17)].hex(), '8bf8')
ck('A_caller_popecx', data[raw(0x7CDA17):raw(0x7CDA18)].hex(), '59')
ins = list(md.disasm(ca, 0x7C9430))
r = next(i for i in ins if i.mnemonic == 'ret')
ck('A_first_ret_va', hex(r.address), '0x7c9441')
ck('A_first_ret_bytes', r.bytes.hex(), 'c3')
body = [i for i in ins if i.address <= r.address]
ck('A_body_size', r.address + 1 - 0x7C9430, 0x12)
ck('A_body_insn_count', len(body), 6)
ck('A_body_mnemonics', [i.mnemonic for i in body],
   ['push', 'push', 'call', 'pop', 'pop', 'ret'])
# 唯一栈参数：[esp+8] 在第一次 push 后 => 入口 +4；无 [ebp..]、无 ecx 读
ck('A_no_ebp_refs', [hex(i.address) for i in body if 'ebp' in i.op_str.lower()], [])
ck('A_ecx_read_count', sum(1 for i in body if i.mnemonic != 'pop' and 'ecx' in i.op_str.lower()), 0)
ck('A_entry_esp8_after_push', (body[1].address, body[1].op_str),
   (0x7C9436, 'dword ptr [esp + 8]'))
# 全文件 E8 指向 0x7C9430 计数
sites = []
for i in range(len(data) - 4):
    if data[i] == 0xE8:
        rr = struct.unpack_from('<i', data, i + 1)[0]
        if i + BASE + 5 + rr == 0x7C9430: sites.append(i + BASE)
ck('A_e8_count', len(sites), 54)
fake = 0
for i in range(len(data) - 4):
    if data[i] == 0xE8:
        rr = struct.unpack_from('<i', data, i + 1)[0]
        if i + BASE + 5 + rr == 0x7C9431: fake += 1
ck('A_fake_e8_count', fake, 0)
ck('A_first_byte_after_ret', hex(data[raw(0x7C9442)]), '0x83')
# 正反控
n = next(md.disasm(data[raw(0x7C9431):raw(0x7C9431)+6], 0x7C9431))
ck('A_neg_control', (n.mnemonic, n.op_str), ('xor', 'eax, 0xb782c4'))

# ---- Card B / 2457: 0x7CF7BD 叶子 + 0x7CF7E8 字段 RMW ----
bd = data[raw(0x7CF7BD):raw(0x7CF7BD) + 0x30]
ck('B_BD_entry16', bd[:16].hex(), 'a1948bb7008d0c80a1988bb7008d0c88')
ibd = list(md.disasm(bd, 0x7CF7BD))
rbd = next(i for i in ibd if i.mnemonic == 'ret')
ck('B_BD_first_ret_va', hex(rbd.address), '0x7cf7e7')
ck('B_BD_ret_bytes', rbd.bytes.hex(), 'c3')
bd_body = [i for i in ibd if i.address <= rbd.address]
ck('B_BD_body_size', rbd.address + 1 - 0x7CF7BD, 43)
ck('B_BD_body_insn_count', len(bd_body), 14)
# 0x7CF7E8: 窗口 0x180 内 RMW 候选（子代理引的具体字节）
b2 = data[raw(0x7CF7E8):raw(0x7CF7E8) + 0x180]
ck('B_E8_entry16', b2[:16].hex(), '558bec83ec148b550c8b4d0853568b41')
ck('B_E8_no_ret_in_0x180', all(i.mnemonic != 'ret' for i in md.disasm(b2, 0x7CF7E8)), True)
rmw = {0x7CF85F: '217cb044', 0x7CF863: 'fe09',
       0x7CF881: '21bcb0c4000000', 0x7CF94D: '215104'}
for va, hx in rmw.items():
    ck(f'B_RMW_{hex(va)}', data[raw(va):raw(va)+len(hx)//2].hex(), hx)
# 首个 ret 在扩展扫描 0x7CFB12（子代理附带信息）
ext = data[raw(0x7CF7E8):raw(0x7CF7E8) + 0x340]
rext = next((i for i in md.disasm(ext, 0x7CF7E8) if i.mnemonic == 'ret'), None)
ck('B_E8_ext_first_ret', hex(rext.address) if rext else None, '0x7cfb12')
ck('B_E8_ext_first_ret_bytes', rext.bytes.hex() if rext else None, 'c3')
# 调用方关系
ck('B_caller_BD_bytes', data[raw(0x7C93F9):raw(0x7C93F9)+5].hex(), 'e8bf630000')
relbd = struct.unpack_from('<i', data, raw(0x7C93F9)+1)[0]
ck('B_caller_BD_target', 0x7C93F9 + 5 + relbd, 0x7CF7BD)
ck('B_caller_E8_bytes', data[raw(0x7C9406):raw(0x7C9406)+5].hex(), 'e8dd630000')
rele8 = struct.unpack_from('<i', data, raw(0x7C9406)+1)[0]
ck('B_caller_E8_target', 0x7C9406 + 5 + rele8, 0x7CF7E8)
ck('B_0x7C93E8_entry', data[raw(0x7C93E8):raw(0x7C93E8)+4].hex(), '568b7424')
ck('B_0x7CF761_ret', data[raw(0x7CF761):raw(0x7CF761)+1].hex(), 'c3')
ck('B_fake_BE_not_reproduce', bd[1:17].hex() != bd[:16].hex(), True)

ok = sum(1 for c in checks if c[3])
print(f'RECOMPUTE {ok}/{len(checks)} PASS; FAIL={len(checks)-ok}')
for nm, g, e, p in checks:
    if not p: print(f'FAIL {nm}: got={g!r} expected={e!r}')
print('POSCTRL: sha/caller-E8/ret/entry/RMW/caller-target checked above')
print('NEGCTRL: A_neg_control, A_fake_e8_count, B_fake_BE_not_reproduce checked above')
sys.exit(0 if ok == len(checks) else 1)
