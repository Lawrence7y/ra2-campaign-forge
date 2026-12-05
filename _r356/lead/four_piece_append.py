#!/usr/bin/env python3
# R356 four-piece append with wx backups, old sha256/CR assertions, one-shot write and readback.
import hashlib, pathlib, sys, datetime

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
D = ROOT / 'lead/next_re_20261117_r14'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

# Section texts, each ends with exactly one LF.
S_R14 = """## 2.643
- R356 static main attack: task 2164 used 18 turns against an 80-turn request (harness num_turns 62) and delivered _r356/cardA with VERDICT H2. The 188 corpus E8 calls to 0x7ca090 split into 4 immediate, 183 register-derived and 1 stack-derived form. Across the 184 non-immediate sites there are 53 distinct normalized source patterns; the top pattern lea eax, [eax + esi*IMM + IMM] appears 26 times, 14.2 percent of 183, below the 60 percent H1 threshold. The single stack site 0x7da295 uses push dword ptr [ebp + 0x14] with no prior write in the sixteen-row window and a pattern absent from all register sites.
- R356 task 2165 used 26 turns against an 80-turn request (harness num_turns 75) and delivered _r356/cardB with VERDICT H2. Twelve real jump-table targets from bases 0x7ca0f0, 0x7ca16c and 0x7ca1d8, with 0x7ca1e8 held as control base, share one ret-bounded region 0x7ca090..0x7ca226 but split into two construct signatures. DIRECT_E8_CALL covers six targets and LOCAL_REGISTER_OR_STACK_ONLY covers six. Absolute global writes 0, vtable-style indirect calls 0, targets with neither 12.
- Lead independent recompute _r356/lead/lead_recompute.txt passed 38 of 38 checks against the original corpus and PE. Four-piece append uses wx backups and CR assertions. No gamemd launch, no dynamic inference, no whole-text detail, no gate or FACT_INDEX edit, no orphan processes.
"""

S_LED = """## §1690
- R356 主攻静态：任务 2164 自报 18/80 轮（harness num_turns 62），交付 _r356/cardA，判 H2。0x7ca090 的 188 个 E8 调用点为立即数 4、寄存器派生 183、栈派生 1、其他 0；184 个非立即数站点共 53 种归一化来源形态，最高频形态 lea eax, [eax + esi*IMM + IMM] 出现 26 次，占 183 的 14.2%，远低于 H1 的 60% 门槛。唯一栈派生站点 0x7da295 使用 push dword ptr [ebp + 0x14]，十六行窗口内无前序写，形态与全部寄存器站点不同。
- R356 任务 2165 自报 26/80 轮（harness num_turns 75），交付 _r356/cardB，判 H2。来自 0x7ca0f0、0x7ca16c、0x7ca1d8 三个真实跳转表基址的 12 个目标，以及作为对照基的 0x7ca1e8，同处一个 ret 界定区域 0x7ca090..0x7ca226，但分成两种构造签名：DIRECT_E8_CALL 六个，LOCAL_REGISTER_OR_STACK_ONLY 六个；绝对全局写 0、vtable 式间接调用 0、二者皆无 12。
- 主会话独立复算 _r356/lead/lead_recompute.txt 38/38 PASS，逐项重验 188 个调用地址与字节、184 个前序写、53 种形态、12 个目标集合与 R355 对照基 4B 值。跨家族审计 2166 返回 REJECT 4/9，主会话 _r356/audit/lead_audit_recompute.txt 复算 36/36 PASS，判定五项 FAIL 均为审计断言逻辑或措辞口径问题，非证据缺陷。证据 _r356/EVIDENCE_R356.md。门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

S_LOCK = """## YW · R17 第 356 轮（2026-12-05）· 0x7ca090 参数来源与跳转表构造分族
R356 业务主攻：追查 0x7ca090 调用点参数来源，并分类真实跳转表目标的游戏代码构造。免费 HY4 执行卡 2164 申请 80 轮，自报实耗 18 轮（harness num_turns 62），交付 _r356/cardA，判 H2：184 个非立即数站点共 53 种归一化来源形态，最高频形态 26 次占 14.2%，唯一栈派生站点 0x7da295 形态独立。免费 HY4 执行卡 2165 申请 80 轮，自报实耗 26 轮（harness num_turns 75），交付 _r356/cardB，判 H2：12 个目标同处区域 0x7ca090..0x7ca226，但分成 DIRECT_E8_CALL 与 LOCAL_REGISTER_OR_STACK_ONLY 两种构造签名各六个，全局写与 vtable 间接调用均为 0。主会话独立复算 _r356/lead/lead_recompute.txt 38/38 PASS。跨家族审计 2166 返回 REJECT 4/9，主会话审计复算 36/36 PASS 后判定为断言口径缺陷，两卡证据成立。产物全 LF、零 CR、零反引号。未启动 gamemd，未做动态推断，未对整段 .text 开 detail，未改门禁与 FACT_INDEX，无孤儿取证进程。

"""

S_BOARD = """## R356 (2026-12-05) 0x7ca090 参数来源与跳转表构造分族
- 2164 HY4 free 18/80 轮自报（harness 62）：_r356/cardA，H2，184 站点 53 形态，最高频 26 次 14.2%，栈站点 0x7da295 独立。
- 2165 HY4 free 26/80 轮自报（harness 75）：_r356/cardB，H2，12 目标同区域两种构造签名各 6，全局写与 vtable 间接调用 0。
- 主会话独立复算 38/38 PASS；审计 2166 REJECT 4/9 经主会话复算 36/36 判定为口径缺陷。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。

"""

TARGETS = [
    ('R14', D / 'R14_COMMON.md', S_R14, 1081, None),
    ('LED', ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md', S_LED, 337, None),
    ('LOCK', ROOT / 'lead/LEAD_LOCK', S_LOCK, 137, None),
    ('BOARD', D / 'STATUS_BOARD.md', S_BOARD, 0, 300),
]

def cr_count(b): return b.count(b'\r')
def sha(b): return hashlib.sha256(b).hexdigest()

for tag, path, text, expect_cr, max_lines in TARGETS:
    old = path.read_bytes()
    old_cr = cr_count(old); old_sha = sha(old)
    assert old_cr == expect_cr, f'{tag} old CR {old_cr} != {expect_cr}'
    # wx exclusive backup
    bak = BASE / f'{path.name}.R356.pre.{STAMP}.wx.bak'
    with bak.open('xb') as f: f.write(old)
    if bak.read_bytes() != old: raise SystemExit(f'{tag} backup readback failed')
    new = old + text.encode('utf-8')
    if max_lines is not None:
        lines = new.count(b'\n')
        if lines > max_lines: raise SystemExit(f'{tag} lines {lines} > {max_lines}')
    if cr_count(new) != expect_cr: raise SystemExit(f'{tag} new CR mismatch')
    # one-shot write
    path.write_bytes(new)
    got = path.read_bytes()
    if got != new or sha(got) != sha(new): raise SystemExit(f'{tag} write readback failed')
    print(f'{tag} OK old_sha256={old_sha} new_sha256={sha(got)} cr={cr_count(got)} lf={got.count(bytes([10]))} backup={bak.name}')
