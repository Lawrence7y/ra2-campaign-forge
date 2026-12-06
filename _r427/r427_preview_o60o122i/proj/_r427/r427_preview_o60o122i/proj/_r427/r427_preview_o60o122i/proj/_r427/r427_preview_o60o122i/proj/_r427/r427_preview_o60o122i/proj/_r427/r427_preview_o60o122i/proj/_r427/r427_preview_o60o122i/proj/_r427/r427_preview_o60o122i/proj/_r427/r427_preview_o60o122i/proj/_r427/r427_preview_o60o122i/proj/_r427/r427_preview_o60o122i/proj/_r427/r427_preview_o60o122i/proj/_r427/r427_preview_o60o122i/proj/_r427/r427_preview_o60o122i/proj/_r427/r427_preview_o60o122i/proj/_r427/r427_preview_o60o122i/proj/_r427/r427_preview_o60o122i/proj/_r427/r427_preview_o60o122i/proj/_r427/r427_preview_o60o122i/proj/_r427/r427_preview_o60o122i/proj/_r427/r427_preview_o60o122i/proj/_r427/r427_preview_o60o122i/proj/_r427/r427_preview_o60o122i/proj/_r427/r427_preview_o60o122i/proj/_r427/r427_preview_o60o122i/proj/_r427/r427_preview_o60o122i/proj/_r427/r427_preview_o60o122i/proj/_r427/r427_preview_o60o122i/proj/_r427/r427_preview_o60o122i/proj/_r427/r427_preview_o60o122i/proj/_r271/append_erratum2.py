import hashlib, time

SEC1 = """
**R271 勘误（同轮追加，规则 D 与子代理实测）.**

子代理实测：#903 hy4 免费 / exec / **7 轮 / 35.05 分 / status=cancelled / [OVERTIME 35.05' vs 8.0']**，未交付 REPORT.md（仅 run.py 与 run2.log），其「单元」误取为单函数内 13 条指令，全部数字否决；#904 hy4 免费 / exec / **48 轮 / 11.13 分 / succeeded / [OVERTIME 11.13' vs 8.0']**，交付 REPORT.md 76 行 + run.py 312 行 + out.txt 62 行 + leftovers.tsv 325 行 + rets.tsv 19 行，Q1 不成立与 Q2 不能区分经复算采纳；#905 deepseek / audit / **14 轮 / 23.45 分 / succeeded / [OVERTIME 23.45' vs 8.0']**，报告 338 行，A1..A6 全判 TRUE。

规则 D 逐条复算：A1 TRUE 一致（3945 / 项0=0 / 3944 严格递增 / 首 0x403ce0 / 末 0x7bc950 / 越界 0 / 重复 0）。A2 TRUE，其「12 条而非 13 条」更正**经我复算成立并采纳**（0x7cbed3..0x7cbeec 恰 12 条，第 13 条 0x7cbeed 是 55 push ebp 属下一函数）。**A3 驳回其「11 条」更正**：我复算 0x7cbdaf..0x7cbddc 为 **12 条指令、46 字节**，审计的 11 条 45 字节有误；其核心（两 _initterm 区间、3945 与 5 的算术）成立。A4 TRUE 一致（AEP 0x3cd80f / 唯一 E8 站点 0x7cd8b4 / 指针持有者 0）。A5 TRUE 一致（0x812000 立即数站点 1 处、入口地址命中的指令操作数 0 处）。**A6 部分采纳**：252/3276/668/18/4536/0x87e190/0xb78120 全一致，例外槽 0x8b4098 与外部写站点 0x4e44ae 一致；但**驳回其「归属精确化」**——审计称 0x4e44ae 属「0x4e43ba 起的另一个函数」，我复算 0x4e43ba 处字节为 90 90 90 90 90 90 68 db 01 00 00 68（nop 填充）**不是函数序言**，且 0x4e44ae 在自 0x4e43ba 连续反汇编的指令边界上（前条 0x4e44a9 call 0x734e60，本条 mov dword ptr [0x8b4098],eax 长 5 字节），故该站点为真实外部写站点。
"""

SEC2 = """
自抓错补第 5 条：我一度在错误起点反汇编的窗口里读到 mov dword ptr [0x8b408c],eax，据此怀疑 m7 站点表漏检；改从已知正确序言连续反汇编后核对，m7 同时收录 0x4e44a4（写 0x8b408c）与 0x4e44ae（写 0x8b4098），且 0x4e43ba 起 0x2000 字节窗口内 64 条绝对 .data 操作数漏检 0 条，m7 覆盖率结论不变（4536/4536）。
"""

# append to LEAD_LOCK (CR=137)
p = 'lead/LEAD_LOCK'
old = open(p, 'rb').read()
print('LOCK base CR', old.count(b'\r'), 'LF', old.count(b'\n'))
assert old.count(b'\r') == 137
bak = 'R17_LEAD_BASELINE/LEAD_LOCK.before_r271_erratum_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
with open(p, 'wb') as f:
    f.write(old + SEC1.encode('utf-8'))
rb = open(p, 'rb').read()
print('LOCK BAK', bak, 'NEW CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
assert rb.count(b'\r') == 137 and rb.startswith(old)

# append to STATUS_BOARD (CR=0)
p2 = 'lead/next_re_20261117_r14/STATUS_BOARD.md'
o2 = open(p2, 'rb').read()
print('BOARD base CR', o2.count(b'\r'), 'LF', o2.count(b'\n'))
assert o2.count(b'\r') == 0
b2 = 'R17_LEAD_BASELINE/STATUS_BOARD.md.before_r271_erratum_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(b2, 'xb') as f:
    f.write(o2)
with open(p2, 'wb') as f:
    f.write(o2 + SEC2.encode('utf-8'))
r2 = open(p2, 'rb').read()
print('BOARD BAK', b2, 'NEW CR', r2.count(b'\r'), 'LF', r2.count(b'\n'))
assert r2.count(b'\r') == 0 and r2.startswith(o2)
assert r2.count(b'\n') <= 300, r2.count(b'\n')
print('OK board lines', r2.count(b'\n'))
