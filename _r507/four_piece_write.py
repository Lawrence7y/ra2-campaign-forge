#!/usr/bin/env python3
# R507 four-piece append with unique wx backups, old sha/CR/LF assertions, single write, readback.
# Board is at 258 lines (<260): no archiving this round; ARCHIVE untouched.
import os, hashlib, re, json, uuid

BASE = '/home/t628/projects/ra2-campaign-forge'
R14 = os.path.join(BASE, 'lead/next_re_20261117_r14/R14_COMMON.md')
LED = os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md')
LOCK = os.path.join(BASE, 'lead/LEAD_LOCK')
BOARD = os.path.join(BASE, 'lead/next_re_20261117_r14/STATUS_BOARD.md')
BK = os.path.join(BASE, 'R17_LEAD_BASELINE')

def count_cr(b): return b.count(b'\x0d')
def count_lf(b): return b.count(b'\x0a')
def hash_sha(b): return hashlib.sha256(b).hexdigest()
def read_file(p): return open(p, 'rb').read()

def do_backup(tag, path):
    data = read_file(path); h = hash_sha(data)
    outp = os.path.join(BK, f'R507_{tag}_{h[:12]}_{uuid.uuid4().hex[:8]}.bak')
    with open(outp, 'xb') as f: f.write(data)
    return outp, h, count_cr(data), count_lf(data), data

R14SEC = (
'## 2.795（R507 · 2026-12-07 · 工厂分发器三调用分类与 0x4b6c30 对象族同源判定）\n'
'- 两张 HY4-free 执行卡 2665（请80/实39轮5.87分 succeeded，_r507/cardA/ 四件套）与 2666（请80/实26轮6.18分 succeeded，_r507/cardB/ 四件套）；两卡均无 OVERTIME。\n'
'- A 卡：0x7c8e17 是 14 字节工厂分发器，唯一 E8 调用 0x7c9442，后者在 0x7c944d 直接调用 0x7c946e；0x7c946e 内三个关注调用落到 0x7cd9f5/0x7cfb13/0x7cda56。分类为 H4 混合：0x7cd9f5 为堆分配加全局缓存（push 0x18 后 call 0x7c9430 并写全局表项），0x7cfb13 为全局指针加辅助调用混合路径，0x7cda56 无 E8、经 ff15 [0x7e11ec] 间接透传；排除纯 H2（存在明确 0x18 字节分配调用）。纯字节 E8 rel32 入站 0x7cd9f5=55、0x7cda56=71、0x7cfb13=3、0x7c8e17=2832；disasm_lite 口径为 21/32/1/2334，两口径差异源于 lite 拒绝未对齐指令。0x69e7c8 的 ecx 来自 [ecx+0x14]，沿 0x69e7e0 上游收敛到 0x69e580 结果；未能静态证明 0x69e740 返回对象首槽来自 0x7e2104/0x7e2070。\n'
'- B 卡：四个 ecx 站点 0x4b85eb/0x4b8984/0x4b89f5/0x4b8e1b 最近定义全部是 mov ecx,[0x88730c]，同源全局槽；五个 ebx 站点 0x4b7741/0x4b865f/0x4b8b5c/0x4b8d66/0x4b8f55 无一追到 0x88730c（四个块内无定义、一个 xor ebx,ebx），两族不同源。虚表写 0x7e2104 与 0x7e2070 各 5 次，成对写 esi+0 首槽，目标 esi 与 ecx/ebx 两族均不同源；卡面 14 处口径与实测不符，分别记录宽口径 73 处、c7 06 esi 槽写 43 处、严格配对 10 条，未裁剪判据。模式槽分开建账：0x8872fc 字节模式 fc728800 全文件 31 次、0x6d3d10 内 7 次引用；0x88732c 模式 2c738800 全文件 16 次、0x6d3d10 内 0 次引用。0x6d3d10 有 3 个 E8 直接入站，均来自上层入口 0x004f4480。判 H2 为主（多对象族）、H3 为辅（模式槽分开），H4 仅限运行期身份与间接落点。\n'
'- 主会话独立复算：_r507/main_recompute.py/json 54/54 PASS；EXE sha 73201cc0…f67476，10 个锚点全命中、错锚 +1/+2 与 deadbeef 负控 0；独立纯字节 E8 rel32 复核入站 55/71/3/2832 与 A 卡 raw 计数一致，模式字节模式独立计数 31/16 与 B 卡一致，九站点结构与调度者 3 入站一致。两模式槽 VA 落在 .data 虚拟尾部（rva 0x4872fc > raw 末端 0x47e000），VA 到文件映射无效，采用文件全字节模式计数为正确口径。未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n\n')
LEDSEC = (
'## §1841（R507 · 2026-12-07 · 工厂分发器三调用与单对象族否定）\n'
'- task 2665（HY4-free，请80/实39轮5.87分 succeeded）交付 _r507/cardA/ 四件套；task 2666（HY4-free，请80/实26轮6.18分 succeeded）交付 _r507/cardB/ 四件套；两卡均无 OVERTIME。\n'
'- A 卡：0x7c8e17 14 字节分发器唯一调用 0x7c9442，0x7c944d 调 0x7c946e，三个关注目标 0x7cd9f5/0x7cfb13/0x7cda56 分类为堆分配加缓存/全局指针混合/间接透传，判 H4 混合并排除纯 H2；raw E8 入站 55/71/3/2832，lite 21/32/1/2334；0x69e7c8 ecx=[ecx+0x14] 上游收敛 0x69e580，0x69e740 返回对象首槽虚表静态未证。\n'
'- B 卡：四 ecx 站点同源 mov ecx,[0x88730c]，五 ebx 站点不同源，判 H2 多对象族；0x7e2104/0x7e2070 各 5 次成对写 esi+0，宽口径 73/严格配对 10；0x8872fc=fc728800 全文件 31、0x88732c=2c738800 全文件 16，0x6d3d10 内引用 7/0；0x6d3d10 三 E8 入站全部来自 0x004f4480。\n'
'- 主会话复算：main_recompute.json 54/54 PASS，10 锚点、错锚/deadbeef 负控、raw E8 55/71/3/2832、模式 31/16 全通过；四件套 wx 备份+sha/CR/LF 断言，CR 1081/337/137/0/2952 不变，看板 258 行未达归档阈值故本轮不归档。\n\n')
LOCKSEC = (
'## AER · R17 第 507 轮（2026-12-07）· 工厂分发器三调用分类与对象族同源判定\n'
'- 本轮主攻 gamemd.exe 静态：两张 HY4-free 执行卡 2665（请80/实39轮5.87分 succeeded，_r507/cardA/ 四件套）与 2666（请80/实26轮6.18分 succeeded，_r507/cardB/ 四件套）完成独立取证，均无 OVERTIME。\n'
'- A 卡结论：0x7c8e17 经 0x7c9442→0x7c946e 的三个调用 0x7cd9f5/0x7cfb13/0x7cda56 分属堆分配加缓存、全局指针混合、间接透传，判 H4 混合并排除纯查表单例；raw E8 入站 55/71/3/2832；0x69e740 返回对象首槽虚表静态未证，留待上游追。\n'
'- B 卡结论：four ecx 站点同源全局槽 0x88730c，five ebx 站点不同源，判 H2 多对象族 H3 模式槽辅助；0x7e2104/0x7e2070 各 5 次成对写 esi+0 且 esi 另源；0x8872fc 模式 31 次与 0x88732c 模式 16 次分开建账；0x6d3d10 三 E8 入站全部来自 0x004f4480。\n'
'- 主会话复算：_r507/main_recompute.json 54/54 PASS；10 锚点、错锚/deadbeef 负控、raw E8 55/71/3/2832、模式 31/16 全通过。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail；无孤儿。\n\n')
BOARDSEC = (
'## R507（2026-12-07）静态主攻：工厂分发器三调用分类与对象族同源判定\n'
'- 2665 A（HY4-free，请80/实39轮5.87分 succeeded）与 2666 B（HY4-free，请80/实26轮6.18分 succeeded）：_r507/cardA/、_r507/cardB/ 四件套，均无 OVERTIME。\n'
'- A：0x7c8e17→0x7c9442→0x7c946e 三目标 0x7cd9f5/0x7cfb13/0x7cda56 分类为堆分配加缓存/全局指针混合/间接透传，判 H4 混合排除纯 H2；raw E8 入站 55/71/3/2832，lite 21/32/1/2334；0x69e740 返回对象首槽虚表静态未证。\n'
'- B：四 ecx 站点同源 0x88730c，五 ebx 站点不同源，判 H2 多对象族；0x7e2104/0x7e2070 各 5 次成对写 esi+0；0x8872fc 模式 31 次、0x88732c 模式 16 次分开建账；0x6d3d10 三 E8 入站全部来自 0x004f4480。\n'
'- 主会话 _r507/main_recompute.json 54/54 PASS；10 锚点、错锚/deadbeef 负控、raw E8 55/71/3/2832、模式 31/16 全通过。看板 258 行未达归档阈值故本轮不归档；四件套 wx 备份+sha/CR/LF 断言；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。\n\n')

info = {}
for tag, path in [('R14', R14), ('LEDGER', LED), ('LOCK', LOCK), ('BOARD', BOARD)]:
    info[tag] = do_backup(tag, path)

assert count_cr(info['R14'][4]) == 1081
assert count_cr(info['LEDGER'][4]) == 337
assert count_cr(info['LOCK'][4]) == 137
assert count_cr(info['BOARD'][4]) == 0
assert (count_lf(info['R14'][4]), count_lf(info['LEDGER'][4]), count_lf(info['LOCK'][4]), count_lf(info['BOARD'][4])) == (22438, 54062, 13976, 258)
assert '## 2.795' not in info['R14'][4].decode('utf-8','replace')
assert '## §1841' not in info['LEDGER'][4].decode('utf-8','replace')
assert '## AER · R17 第 507 轮' not in info['LOCK'][4].decode('utf-8','replace')
assert count_lf(info['BOARD'][4]) < 260, 'board must be archived first if >=260'

r14_new = info['R14'][4].decode('utf-8') + R14SEC
led_new = info['LEDGER'][4].decode('utf-8') + LEDSEC
lock_new = info['LOCK'][4].decode('utf-8') + LOCKSEC
board_new = info['BOARD'][4].decode('utf-8') + BOARDSEC

out = {}
for tag, path, text in [('R14', R14, r14_new), ('LEDGER', LED, led_new), ('LOCK', LOCK, lock_new), ('BOARD', BOARD, board_new)]:
    b = text.encode('utf-8')
    with open(path, 'wb') as f: f.write(b)
    rb = read_file(path); assert rb == b
    out[tag] = {'backup': info[tag][0], 'old_sha': info[tag][1], 'new_sha': hash_sha(rb),
                'old_cr': info[tag][2], 'new_cr': count_cr(rb),
                'old_lines': info[tag][3], 'new_lines': count_lf(rb), 'readback_ok': True}
assert out['R14']['new_cr'] == 1081 and out['LEDGER']['new_cr'] == 337 and out['LOCK']['new_cr'] == 137
assert out['BOARD']['new_cr'] == 0
assert out['BOARD']['new_lines'] <= 300
json.dump(out, open(os.path.join(BASE, '_r507/four_piece_write.json'), 'w'), indent=2)
print(json.dumps(out, indent=2))
