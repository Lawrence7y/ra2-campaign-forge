#!/usr/bin/env python3
# R505 four-piece append with unique wx backups, old sha/CR assertions, single write, readback.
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
    outp = os.path.join(BK, f'R505_{tag}_{h[:12]}_{uuid.uuid4().hex[:8]}.bak')
    with open(outp, 'xb') as f: f.write(data)
    return outp, h, count_cr(data), count_lf(data), data

R14SEC = (
'## 2.793（R505 · 2026-12-07 · 非零 this 对象双链与 ret 后函数边界静态取证）\n'
'- 两张 HY4-free 执行卡 2659（请80/实39轮5.65分 succeeded，_r505/cardA/ 四件套）与 2660（请80/实19轮4.78分 succeeded，_r505/cardB/ 四件套）；两卡均无 OVERTIME。\n'
'- A 卡：0x4aef7c 写 eax 的最近定义是 0x4aef71 call 0x69e740 新对象；0x4aefbc 写 esi 的最近定义是 0x4aef5e mov esi,eax，源为 0x4aef59 call 0x7c8e17 返回值。两个非零写者不同源；esi 对象在 0x4aef92/0x4aefb6 写固定虚表 0x7e2104/0x7e2070，eax 对象不同块。两个零写者分别受 0x4aef65 je 与 0x4aef22 je 控制，写 0 后 0x4af275 je 跳过 0x4af277/0x4af27b 虚调用。判 H2 不同对象，H1/H3/H4 不支持。\n'
'- B 卡：0x4af292 是真实 ret 0x38，其后四个 [esp+0x14] 写点分属 0x4af2a0（0x4af2eb）与 0x4af800（0x4af843/0x4af86d/0x4af889）两个后续函数；9 处 0x7e7f7c/0x7e7eb0/0x7e7e8c 虚表写分属 0x4af540/0x4af5e0/0x4af780 三函数且各自完整三件套。四函数直接 E8 入站共 13 均指向 0x4af2a0，回 0x4aed70..0x4af292 直接 E8/E9 为 0。判 H2 独立后续函数，H1 否定，H3 形态符合但缺静态入站。\n'
'- 主会话独立复算：_r505/main_recompute.py/json 90/90 PASS；18 个锚点全命中、错锚 +1/+2 与 deadbeef 负控 0；区间 379 条指令，ret 30，9 虚表站点；E8 到 0x4aed70 为 104、到 0x4af2a0 为 13，字节口径对 0x4af2a0 为 13。未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n\n')
LEDSEC = (
'## §1839（R505 · 2026-12-07 · 非零 this 对象双链与 ret 后函数边界）\n'
'- task 2659（HY4-free，请80/实39轮5.65分 succeeded）交付 _r505/cardA/ 四件套；task 2660（HY4-free，请80/实19轮4.78分 succeeded）交付 _r505/cardB/ 四件套；两卡均无 OVERTIME。\n'
'- A 卡数字：0x4aedb3 8b03、0x4aef52 8b400c、0x4aef59 e8b99e3100、0x4aef5e 8bf0、0x4aef7c 89442414、0x4aefbc 89742414、0x4aefca/0x4aefee c744241400000000 等 11 处锚点命中；0x4aef7c 源 eax 最近定义 0x4aef71 call 0x69e740，0x4aefbc 源 esi 最近定义 0x4aef5e mov esi,eax，非同源。\n'
'- B 卡数字：0x4af292 c23800；四写点分属 0x4af2a0、0x4af800 两函数；9 虚表写分属 0x4af540、0x4af5e0、0x4af780 三函数且完整三件套；0x4af2a0 E8 入站 13；无回 0x4aed70..0x4af292 的直接边。\n'
'- 主会话复算：main_recompute.json 90/90 PASS，错锚与 deadbeef 负控 0；区间 379 指令、30 ret、9 虚表站点、E8 104 与 13 复现。看板先归档最早两段后追加 R505；四件套 wx 备份+sha/CR 断言，CR 1081/337/137/0/2952 不变。\n\n')
LOCKSEC = (
'## AEP · R17 第 505 轮（2026-12-07）· 非零 this 对象双链与 ret 后函数边界\n'
'- 本轮主攻 gamemd.exe 静态：两张 HY4-free 执行卡 2659（请80/实39轮5.65分 succeeded，_r505/cardA/ 四件套）与 2660（请80/实19轮4.78分 succeeded，_r505/cardB/ 四件套）完成独立取证，均无 OVERTIME。\n'
'- A 卡结论：0x4aef7c 的 eax 来自 0x4aef71 call 0x69e740 新对象，0x4aefbc 的 esi 来自 0x4aef59 call 0x7c8e17 返回值；两非零写者不同源。esi 对象在本函数内写固定虚表 0x7e2104/0x7e2070，eax 对象不写这些虚表；两个零写者受判空分支控制，写 0 后跳过虚调用。判 H2 不同对象。\n'
'- B 卡结论：0x4af292 是真实 ret 0x38，ret 后四写点分属 0x4af2a0 与 0x4af800 两函数；9 处三虚表写分属 0x4af540/0x4af5e0/0x4af780 三函数且各自完整三件套。四函数直接回 0x4aed70..0x4af292 边为 0，判 H2 独立后续函数，H3 仅形态符合。\n'
'- 主会话复算：_r505/main_recompute.json 90/90 PASS；18 锚点、错锚/deadbeef 负控、379 指令、30 ret、9 虚表站点、E8 104/13 全通过。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。\n\n')
BOARDSEC = (
'## R505（2026-12-07）静态主攻：非零 this 对象双链与 ret 后函数边界\n'
'- 2659 A（HY4-free，请80/实39轮5.65分 succeeded）与 2660 B（HY4-free，请80/实19轮4.78分 succeeded）：_r505/cardA/、_r505/cardB/ 四件套，均无 OVERTIME。\n'
'- A：0x4aef7c 的 eax 最近定义 0x4aef71 call 0x69e740；0x4aefbc 的 esi 最近定义 0x4aef5e mov esi,eax，源自 0x4aef59 call 0x7c8e17；两非零写者不同源。esi 写虚表 0x7e2104/0x7e2070，两个零写者受判空控制，写 0 后跳过 0x4af277/0x4af27b。\n'
'- B：0x4af292 为真实 ret 0x38；ret 后四个 [esp+0x14] 写点分属 0x4af2a0/0x4af800 两函数；9 处 0x7e7f7c/0x7e7eb0/0x7e7e8c 写分属 0x4af540/0x4af5e0/0x4af780 三函数且完整三件套；回 0x4aed70..0x4af292 直接 E8/E9 为 0。\n'
'- 主会话 _r505/main_recompute.json 90/90 PASS；18 锚点、错锚/deadbeef 负控、379 指令、30 ret、9 虚表站点、E8 104/13 全通过。四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。\n\n')

info = {}
for tag, path in [('R14', R14), ('LEDGER', LED), ('LOCK', LOCK), ('BOARD', BOARD), ('ARCHIVE', ARCH)]:
    info[tag] = do_backup(tag, path)

assert count_cr(info['R14'][4]) == 1081
assert count_cr(info['LEDGER'][4]) == 337
assert count_cr(info['LOCK'][4]) == 137
assert count_cr(info['BOARD'][4]) == 0
assert count_cr(info['ARCHIVE'][4]) == 2952
assert (count_lf(info['R14'][4]), count_lf(info['LEDGER'][4]), count_lf(info['LOCK'][4]), count_lf(info['BOARD'][4]), count_lf(info['ARCHIVE'][4])) == (22426, 54050, 13964, 268, 14528)
assert ('## 2.793' not in info['R14'][4].decode('utf-8','replace'))
assert ('## §1839' not in info['LEDGER'][4].decode('utf-8','replace'))
assert ('## AEP' not in info['LOCK'][4].decode('utf-8','replace'))

bt = info['BOARD'][4].decode('utf-8')
parts = re.split(r'(?m)^(?=## R)', bt)
header = parts[0]; sections = parts[1:]
assert len(sections) >= 2 and sections[0].startswith('## R') and sections[1].startswith('## R')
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
    out[tag] = {
        'backup': info[tag][0], 'old_sha': info[tag][1], 'new_sha': hash_sha(rb),
        'old_cr': info[tag][2], 'new_cr': count_cr(rb),
        'old_lines': info[tag][3], 'new_lines': count_lf(rb), 'readback_ok': True,
    }
assert out['R14']['new_cr'] == 1081 and out['LEDGER']['new_cr'] == 337 and out['LOCK']['new_cr'] == 137
assert out['BOARD']['new_cr'] == 0 and out['ARCHIVE']['new_cr'] == 2952
assert out['BOARD']['new_lines'] <= 300
assert out['R14']['new_lines'] == info['R14'][3] + 6
assert out['LEDGER']['new_lines'] == info['LEDGER'][3] + 5
assert out['LOCK']['new_lines'] == info['LOCK'][3] + 5
json.dump(out, open(os.path.join(BASE, '_r505/four_piece_write.json'), 'w'), indent=2)
print(json.dumps(out, indent=2))
