import hashlib, time

SEC = """
**R271 勘误与规则 D 复算（同轮追加）.**

**子代理实测.** #903 hy4 免费 / exec / **7 轮 / 35.05 分 / status=cancelled / [OVERTIME 35.05' vs 8.0']**，未交付 REPORT.md（仅 run.py 与 run2.log）；其把「单元」误定义为单函数内 13 条指令，与 R270 的 13 函数单元不同，全部数字否决、不采信。#904 hy4 免费 / exec / **48 轮 / 11.13 分 / status=succeeded / [OVERTIME 11.13' vs 8.0']**，交付 REPORT.md 76 行 + run.py 312 行 + out.txt 62 行 + leftovers.tsv 325 行 + rets.tsv 19 行；其 Q1「不成立」与 Q2「不能区分」经我复算采纳。#905 deepseek / audit / **14 轮 / 23.45 分 / status=succeeded / [OVERTIME 23.45' vs 8.0']**，报告 338 行，六条 A1..A6 全判 TRUE。

**规则 D（逐条复算审计结论）.** A1 TRUE 我复算一致（3945 dword / 项 0 为 0 / 3944 项严格递增 / 首 0x403ce0 / 末 0x7bc950 / 越界 0 / 重复 0）。A2 TRUE，其「12 条而非 13 条」的更正**经我复算成立并采纳**（0x7cbed3..0x7cbeec 恰 12 条，第 13 条 0x7cbeed 是 55 push ebp 属下一函数）。A3 **驳回其「11 条」更正**：我复算 0x7cbdaf..0x7cbddc 为 **12 条指令、46 字节**（末条 0x7cbddb ret + 1 = 0x7cbddc），审计说 11 条 45 字节有误；其核心内容（两个 _initterm 区间、3945 与 5 的算术）成立。A4 TRUE 复算一致（AEP 0x3cd80f / 唯一 E8 站点 0x7cd8b4 / 指针持有者 0）。A5 TRUE 复算一致（0x812000 立即数站点 1 处、入口地址命中的指令操作数 0 处）。**A6 部分采纳**：252/3276/668/18 槽/4536/0x87e190/0xb78120 全部复算一致；其实测 4535 个写站点落在本单元体内、1 个例外槽 0x8b4098 的第二个写站点是 0x4e44ae，与我一致。

**驳回审计 A6 的「归属精确化」.** 审计称「0x4e44ae 不在 3944 个构造函数任何一个体内，属于 0x4e43ba 起的另一个函数」。我复算：0x4e43ba 处字节为 90 90 90 90 90 90 68 db 01 00 00 68（nop 填充），**不是函数序言**；且 0x4e44ae 在从 0x4e43ba 连续反汇编出的指令边界上（前一指令 0x4e44a9 call 0x734e60，本条 0x4e44ae mov dword ptr [0x8b4098], eax，长 5 字节）。故 0x4e44ae **是真实的对槽 0x8b4098 的外部写站点**，审计把它判为「字节巧合/非真实站点」的说法不正确，虽结论（例外 1 个）相同。

**自抓错补 1 条（第 5 条）.** 我一度在从错误起点反汇编的窗口里读到 `mov dword ptr [0x8b408c], eax`，据此怀疑 m7 站点表漏检。改用「从已知正确序言连续反汇编」后核对：m7 同时收录 0x4e44a4（写 0x8b408c）与 0x4e44ae（写 0x8b4098）两条站点，且在 0x4e43ba 起 0x2000 字节窗口内 64 条绝对 .data 操作数**漏检 0 条**。该次怀疑由我自己的起点错误引起，m7 覆盖率结论不变（4536/4536）。
"""

p = 'lead/next_re_20261117_r14/R14_COMMON.md'
old = open(p, 'rb').read()
h = hashlib.sha256(old).hexdigest()
print('BASE sha', h, 'CR', old.count(b'\r'), 'LF', old.count(b'\n'))
assert old.count(b'\r') == 1081
bak = 'R17_LEAD_BASELINE/R14_COMMON.md.before_r271_erratum_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
with open(p, 'wb') as f:
    f.write(old + SEC.encode('utf-8'))
rb = open(p, 'rb').read()
print('BAK', bak)
print('NEW sha', hashlib.sha256(rb).hexdigest(), 'CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
assert rb.count(b'\r') == 1081 and rb.startswith(old)
print('OK CR=1081 preserved')
