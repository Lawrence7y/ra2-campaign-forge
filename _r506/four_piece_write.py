#!/usr/bin/env python3
# R506 four-piece append with unique wx backups, old sha/CR assertions, single write, readback.
# Board is at 263 lines; archive earliest two sections first, keeping CR/LF invariants.
import os, hashlib, re, json, uuid

BASE = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(BASE, 'lead/next_re_20261117_r14/R14_COMMON.md')
LED = os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md')
LOCK = os.path.join(BASE, 'lead/LEAD_LOCK')
BOARD = os.path.join(BASE, 'lead/next_re_20261117_r14/STATUS_BOARD.md')
ARCH = os.path.join(BASE, 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md')
BK = os.path.join(BASE, 'R17_LEAD_BASELINE')

def count_cr(b): return b.count(b'\x0d')
def count_lf(b): return b.count(b'\x0a')
def hash_sha(b): return hashlib.sha256(b).hexdigest()
def read_file(p): return open(p, 'rb').read()

def do_backup(tag, path):
    data = read_file(path); h = hash_sha(data)
    outp = os.path.join(BK, f'R506_{tag}_{h[:12]}_{uuid.uuid4().hex[:8]}.bak')
    with open(outp, 'xb') as f: f.write(data)
    return outp, h, count_cr(data), count_lf(data), data

R14SEC = (
'## 2.794（R506 · 2026-12-07 · 被调用者分配链与 13 入站调用者参数静态取证）\n'
'- 两张 HY4-free 执行卡 2662（请80/实33轮6.97分 succeeded，_r506/cardA/ 四件套）与 2663（请80/实12轮3.83分 succeeded，_r506/cardB/ 四件套）；两卡均无 OVERTIME。\n'
'- A 卡：0x69e740 是 142 字节字段初始化器，5 个直接调用、无首槽虚表写入，eax 最后定义 0x69e7c8 add eax,ecx；0x7c8e17 是 14 字节工厂分发器，唯一调用 0x7c9442，其下游 0x7c946e 含 push 9 与 0x7cd9f5/0x7cfb13/0x7cda56 分配样式调用，两被调用者均不写返回对象首槽虚表。0x4aef59 只传栈参数，0x4aef71 设 ecx=ebx，同源不成立；虚表写入 0x7e2104/0x7e2070 在调用方 0x4aef92/0x4aefb6 写到 esi（0x7c8e17 返回对象）。字段写 0x4aef8b [esi+0xc]=0、0x4aefaa [esi+0x10]=1 同属该对象；只有 0x4aefbc→esi→[esp+0x14]→0x4af26e→0x4af277 能静态连到 0x7e2070，0x4aef7c 分支对象首槽静态未写。判 H2+H3；H1/H4 否定。\n'
'- B 卡：E8→0x4af2a0 为 13、分属 9 函数；E8→0x4aed70 为 104、分属 59 函数；函数级重叠仅 0x4b6c30 一个（4+5 站点、14 处 .rdata 虚表写）。13 站点参数来源 stack_param 8、ebx_copy 5，无统一 ecx/edx 模式；0x4af2eb edx 来自 0x4af2e8 mov edx,[ecx+0xc]，0x4af889 ebx 来自 0x4af87b mov ebx,[esp+0x10]。判 H4：静态不足以归一为同一上游 ebx 对象族，运行期别名与间接落点留 win-main。\n'
'- 主会话独立复算：_r506/main_recompute.py/json 78/78 PASS；EXE sha 73201cc0…f67476，10 个锚点全命中、错锚 +1/+2 与 deadbeef 负控 0；64KB 分块 disasm_lite 扫描 1150311 条，E8 目标 0x4af2a0=13、0x4aed70=104、0x69e740=13，纯字节 E8 rel32 对 13 站点独立复核一致。未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n\n')
LEDSEC = (
'## §1840（R506 · 2026-12-07 · 被调用者分配链与 13 入站调用者参数）\n'
'- task 2662（HY4-free，请80/实33轮6.97分 succeeded）交付 _r506/cardA/ 四件套；task 2663（HY4-free，请80/实12轮3.83分 succeeded）交付 _r506/cardB/ 四件套；两卡均无 OVERTIME。\n'
'- A 卡：0x69e740 142 字节字段初始化器无首槽虚表写、eax 最后定义 0x69e7c8 add eax,ecx；0x7c8e17 14 字节工厂分发器唯一调用 0x7c9442，下游分配样式链 0x7c946e→0x7cd9f5/0x7cfb13/0x7cda56；0x4aef71 ecx=ebx 与 0x4aef59 栈参不同源；调用方 0x4aef92/0x4aefb6 写 0x7e2104/0x7e2070 到 esi；只有 0x4aefbc 分支可静态连到 0x4af277 虚调用。判 H2+H3。\n'
'- B 卡：0x4af2a0 E8 入站 13/9 函数，0x4aed70 E8 入站 104/59 函数，函数重叠 0x4b6c30 一个；13 站点 stack_param 8/ebx_copy 5；0x4af2eb edx 从 [ecx+0xc] 读，0x4af889 ebx 从 [esp+0x10] 读；判 H4，运行期别名与间接落点留 win-main。\n'
'- 主会话复算：main_recompute.json 78/78 PASS，10 锚点、错锚/deadbeef 负控、1150311 条 lite 指令、E8 13/104/13 全通过；看板先归档 R406/R407 后追加 R506：四件套 wx 备份+sha/CR 断言，CR 1081/337/137/0/2952 不变。\n\n')
LOCKSEC = (
'## AEQ · R17 第 506 轮（2026-12-07）· 被调用者分配链与 13 入站调用者参数\n'
'- 本轮主攻 gamemd.exe 静态：两张 HY4-free 执行卡 2662（请80/实33轮6.97分 succeeded，_r506/cardA/ 四件套）与 2663（请80/实12轮3.83分 succeeded，_r506/cardB/ 四件套）完成独立取证，均无 OVERTIME。\n'
'- A 卡结论：0x69e740 为已有对象的字段初始化器（无首槽虚表写，eax=add eax,ecx），0x7c8e17 为工厂分发器（0x7c9442→0x7c946e 分配样式链）；两个写 [esp+0x14] 的非零对象不同源。调用方才把 0x7e2104/0x7e2070 写到 0x7c8e17 返回的 esi 对象；0x4aefbc 分支可静态连到 0x4af277，0x4aef7c 分支首槽无静态写入。判 H2+H3。\n'
'- B 卡结论：0x4af2a0 13 入站/9 函数，0x4aed70 104 入站/59 函数，函数重叠仅 0x4b6c30；参数来源 stack_param 8/ebx_copy 5；edx 从 [ecx+0xc] 读、ebx 从 [esp+0x10] 读，判 H4，运行期别名与间接落点留 win-main。\n'
'- 主会话复算：_r506/main_recompute.json 78/78 PASS；10 锚点、错锚/deadbeef 负控、1150311 条 lite 指令、E8 13/104/13 全通过。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。\n\n')
BOARDSEC = (
'## R506（2026-12-07）静态主攻：被调用者分配链与 13 入站参数归因\n'
'- 2662 A（HY4-free，请80/实33轮6.97分 succeeded）与 2663 B（HY4-free，请80/实12轮3.83分 succeeded）：_r506/cardA/、_r506/cardB/ 四件套，均无 OVERTIME。\n'
'- A：0x69e740 无首槽虚表写、eax=add eax,ecx；0x7c8e17 经 0x7c9442→0x7c946e 分配样式链；0x4aef71 ecx=ebx 与 0x4aef59 栈参不同源；0x4aef92/0x4aefb6 写 0x7e2104/0x7e2070 到 esi；仅 0x4aefbc 分支可连到 0x4af277 虚调用。判 H2+H3。\n'
'- B：E8→0x4af2a0 13/9 函数，E8→0x4aed70 104/59 函数，重叠仅 0x4b6c30；参数 stack_param 8/ebx_copy 5；edx 从 [ecx+0xc]，ebx 从 [esp+0x10]，判 H4。\n'
'- 主会话 _r506/main_recompute.json 78/78 PASS；10 锚点、错锚/deadbeef 负控、1150311 条 lite 指令、E8 13/104/13 全通过。看板先归档 R406/R407 两段后追加本轮；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。\n\n')

info = {}
for tag, path in [('R14', R14), ('LEDGER', LED), ('LOCK', LOCK), ('BOARD', BOARD), ('ARCHIVE', ARCH)]:
    info[tag] = do_backup(tag, path)

assert count_cr(info['R14'][4]) == 1081
assert count_cr(info['LEDGER'][4]) == 337
assert count_cr(info['LOCK'][4]) == 137
assert count_cr(info['BOARD'][4]) == 0
assert count_cr(info['ARCHIVE'][4]) == 2952
assert (count_lf(info['R14'][4]), count_lf(info['LEDGER'][4]), count_lf(info['LOCK'][4]), count_lf(info['BOARD'][4]), count_lf(info['ARCHIVE'][4])) == (22432, 54056, 13970, 263, 14539)
assert '## 2.794' not in info['R14'][4].decode('utf-8','replace')
assert '## §1840' not in info['LEDGER'][4].decode('utf-8','replace')
assert '## AEQ' not in info['LOCK'][4].decode('utf-8','replace')

bt = info['BOARD'][4].decode('utf-8')
parts = re.split(r'(?m)^(?=## R)', bt)
header = parts[0]; sections = parts[1:]
assert len(sections) >= 2 and sections[0].startswith('## R406') and sections[1].startswith('## R407')
arch_new = info['ARCHIVE'][4].decode('utf-8') + sections[0] + sections[1]
board_new = header + ''.join(sections[2:]) + BOARDSEC
r14_new = info['R14'][4].decode('utf-8') + R14SEC
led_new = info['LEDGER'][4].decode('utf-8') + LEDSEC
lock_new = info['LOCK'][4].decode('utf-8') + LOCKSEC

out = {}
for tag, path, text in [('R14', R14, r14_new), ('LEDGER', LED, led_new), ('LOCK', LOCK, lock_new), ('BOARD', BOARD, board_new), ('ARCHIVE', ARCH, arch_new)]:
    b = text.encode('utf-8')
    with open(path, 'wb') as f: f.write(b)
    rb = read_file(path); assert rb == b
    out[tag] = {'backup': info[tag][0], 'old_sha': info[tag][1], 'new_sha': hash_sha(rb),
                'old_cr': info[tag][2], 'new_cr': count_cr(rb),
                'old_lines': info[tag][3], 'new_lines': count_lf(rb), 'readback_ok': True}
assert out['R14']['new_cr'] == 1081 and out['LEDGER']['new_cr'] == 337 and out['LOCK']['new_cr'] == 137
assert out['BOARD']['new_cr'] == 0 and out['ARCHIVE']['new_cr'] == 2952
assert out['BOARD']['new_lines'] <= 300
json.dump(out, open(os.path.join(BASE, '_r506/four_piece_write.json'), 'w'), indent=2)
print(json.dumps(out, indent=2))
