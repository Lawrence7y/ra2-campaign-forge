#!/usr/bin/env python3
# R503 four-piece append with wx backup + sha/CR assertions. No backticks in appended text.
import os, hashlib, json

BASE = '/home/t628/projects/ra2-campaign-forge'
BAK = os.path.join(BASE, 'R17_LEAD_BASELINE')
os.makedirs(BAK, exist_ok=True)

FILES = [
    ('R14', os.path.join(BASE, 'lead/next_re_20261117_r14/R14_COMMON.md'), 1081,
     '\n## 2.791（R503 · 2026-12-07 · gamemd.exe 上游全局槽成组写入与 0x4af277 虚表候选）\n'
     '- 两张 HY4-free 执行卡 2653（请80/实41轮8.12分 succeeded，OVERTIME，_r503/cardA/ 四件套）与 2654（请80/实20轮4.35分 succeeded，_r503/cardB/ 四件套）。\n'
     '- A 卡：五个上游槽 0x8872fc/0x887300/0x88730c/0x887310/0x88731c 与 0x887314 均无 imm32 固定初始化；0x533fd1、0x560dd9、0x6bb8e5 各把同一寄存器连续写入全五槽，同时写多槽函数 4 个，两两宿主交集最大 4；.data 非等距相邻 ASCII/UTF-16 样式数据否定连续对象池；0x887314 判交换中介与最新指针共享槽，H2 部分成立、H1/H3 否定、运行期帧节奏留 win-main。\n'
     '- B 卡：0x4af277 mov eax,[ecx] 的 ecx 来自栈槽 [esp+0x14]；区间 0x4aed70..0x4af2a0 有 13 处 .rdata 虚表写入、去重 5 个虚表首槽 0x4115a0/0x411650/0x4af720/0x4b4d90/0x4b4dc0，全部前 8 槽落 .text；判 H1 固定虚表拒绝、H2 多对象虚表静态支持。E8 入站 104 与 R501 一致，ret imm16 0x38 作为 14 参数 stdcall 清栈合理，72/104 调用点后 8 条内 eax 被读取，返回走 eax 通道。\n'
     '- 主会话独立复算 _r503/main_recompute.py/json 与 main_verify_cards.py/json：纯字节模式 fc728800=31、00738800=111、0c738800=229、10738800=261、1c738800=111、14738800=300；E8 104（skipdata=False 与 R501 一致，skipdata=True 会虚增到 166）；成组写站点 23/23 字节锚点通过；5 虚表首槽全 match、13 写站点全解码；错锚 +1/+2 与 deadbeef 全 0。四件套 wx 备份+sha/CR 断言写盘回读，CR 不变。未改 EXE/FACT_INDEX/check_disc.py/判据，未启动 gamemd.exe，无整段 detail，无孤儿。\n'),
    ('LEDGER', os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md'), 337,
     '\n## §1837（R503 · 2026-12-07 · 上游槽快照与虚表候选）\n'
     '- task 2653（HY4-free，请80/实41轮8.12分 succeeded，OVERTIME）交付 _r503/cardA/ 四件套；task 2654（HY4-free，请80/实20轮4.35分 succeeded）交付 _r503/cardB/ 四件套。\n'
     '- A 卡静态数字：六槽字面引用合计 1043，写站点 53，同时写多槽函数 4，最大两两宿主交集 4；0x8872fc 正确模式 fc728800=31（调度卡给的 2c738800 实为 0x88732c 的 16 次，卡面已自纠）；0x887314 300 引用（24 写/276 读）与 R502 一致。\n'
     '- B 卡静态数字：5 个虚表首槽 0x4115a0/0x411650/0x4af720/0x4b4d90/0x4b4dc0，13 处写入站点，E8 入站 104，eax 读取 72/104，三处字节锚点 8b01/ff10/c23800 全匹配。\n'
     '- 主会话复算：main_verify_cards.json 八项检查 ALL_PASS（字节模式、成组站点、虚表首槽、写站点解码、E8、锚点、负控）；main_recompute.json 正控 4 项非零、deadbeef 0。看板 258 行 <260 未归档，四件套 CR 1081/337/137/0/2952 不变。\n'),
    ('LOCK', os.path.join(BASE, 'lead/LEAD_LOCK'), 137,
     '\n## AEN · R17 第 503 轮（2026-12-07）· 上游槽成组写入与 0x4af277 虚表候选\n'
     '- 本轮主攻 gamemd.exe 静态：两张 HY4-free 执行卡 2653（请80/实41轮8.12分 succeeded，OVERTIME，_r503/cardA/）与 2654（请80/实20轮4.35分 succeeded，_r503/cardB/）完成独立取证。\n'
     '- A 卡结论：五上游槽与 0x887314 无 imm32 固定初始化，三个函数各把同一寄存器连续写全五槽，判 H2 成组状态快照部分成立；0x887314 是交换中介与最新指针槽，非连续对象池成员；H1/H3 否定，运行期对象同一性与帧节奏留 win-main。\n'
     '- B 卡结论：0x4af277 的 ecx 来自栈槽 [esp+0x14] 有 8 种写入路径；区间内 13 处 .rdata 虚表写入去重 5 个虚表首槽，判 H1 拒绝、H2 静态支持；E8 入站 104，ret imm16 0x38 合理，返回值走 eax（72/104 读取），虚表真值留 win-main。\n'
     '- 主会话复算：_r503/main_recompute.py/json 与 main_verify_cards.py/json ALL_PASS；字节模式与 lite 双口径、23 成组站点字节锚点、5 虚表首槽、13 写站点、E8 104、三处锚点、错锚/deadbeef 负控全部通过；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。\n'),
    ('BOARD', os.path.join(BASE, 'lead/next_re_20261117_r14/STATUS_BOARD.md'), 0,
     '## R503（2026-12-07）静态主攻：上游槽成组写入与 0x4af277 虚表候选\n'
     '- 2653 A（HY4-free，请80/实41轮8.12分 succeeded，OVERTIME）与 2654 B（HY4-free，请80/实20轮4.35分 succeeded）：_r503/cardA/、_r503/cardB/ 四件套。\n'
     '- A：五上游槽与 0x887314 无 imm32 初始化，三函数连续写全五槽、多槽函数 4，.data 非等距否连续池；0x887314 判交换中介，H2 部分成立。B：ecx 来自栈槽，5 虚表首槽候选，E8 104，ret 0x38 合理，eax 读取 72/104。\n'
     '- 主会话 main_recompute.json/main_verify_cards.json 八项 ALL_PASS，正控 4 项非零、负控全 0；看板 258 行 <260 未归档；四件套 CR 1081/337/137/0/2952 不变；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。\n'),
]

results = []
for tag, path, expected_cr, addition in FILES:
    with open(path, 'rb') as f:
        old = f.read()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b'\r')
    assert old_cr == expected_cr, (tag, 'old CR', old_cr, expected_cr)
    assert old.endswith(b'\n'), (tag, 'no trailing LF')
    # wx exclusive backup
    bpath = os.path.join(BAK, 'R503_' + tag + '_' + old_sha[:12] + '.bak')
    with open(bpath, 'xb') as bf:
        bf.write(old)
    # build new bytes: addition is LF-only text; board needs leading newline separation
    if tag == 'BOARD':
        new = old + ('\n' + addition).encode('utf-8')
    else:
        new = old + addition.encode('utf-8')
    new_cr = new.count(b'\r')
    assert new_cr == expected_cr, (tag, 'new CR mismatch', new_cr, expected_cr)
    # one-shot write
    with open(path, 'wb') as f:
        f.write(new)
    # readback verify
    with open(path, 'rb') as f:
        rb = f.read()
    assert rb == new, (tag, 'readback mismatch')
    assert rb.count(b'\r') == expected_cr
    results.append({
        'tag': tag, 'path': path, 'backup': bpath,
        'old_sha': old_sha, 'new_sha': hashlib.sha256(rb).hexdigest(),
        'old_cr': old_cr, 'new_cr': rb.count(b'\r'),
        'old_lines': old.count(b'\n'), 'new_lines': rb.count(b'\n'),
        'readback_ok': True,
    })
    print(tag, 'old_sha', old_sha[:16], 'new_sha', results[-1]['new_sha'][:16],
          'CR', old_cr, '->', rb.count(b'\r'), 'lines', old.count(b'\n'), '->', rb.count(b'\n'), 'backup', bpath)

assert results[-1]['new_lines'] <= 300, 'board over 300 lines'
json.dump(results, open(os.path.join(BASE, '_r503/four_piece_write.json'), 'w'), indent=2)
print('ALL_FOUR_PIECE_WRITES_OK')
