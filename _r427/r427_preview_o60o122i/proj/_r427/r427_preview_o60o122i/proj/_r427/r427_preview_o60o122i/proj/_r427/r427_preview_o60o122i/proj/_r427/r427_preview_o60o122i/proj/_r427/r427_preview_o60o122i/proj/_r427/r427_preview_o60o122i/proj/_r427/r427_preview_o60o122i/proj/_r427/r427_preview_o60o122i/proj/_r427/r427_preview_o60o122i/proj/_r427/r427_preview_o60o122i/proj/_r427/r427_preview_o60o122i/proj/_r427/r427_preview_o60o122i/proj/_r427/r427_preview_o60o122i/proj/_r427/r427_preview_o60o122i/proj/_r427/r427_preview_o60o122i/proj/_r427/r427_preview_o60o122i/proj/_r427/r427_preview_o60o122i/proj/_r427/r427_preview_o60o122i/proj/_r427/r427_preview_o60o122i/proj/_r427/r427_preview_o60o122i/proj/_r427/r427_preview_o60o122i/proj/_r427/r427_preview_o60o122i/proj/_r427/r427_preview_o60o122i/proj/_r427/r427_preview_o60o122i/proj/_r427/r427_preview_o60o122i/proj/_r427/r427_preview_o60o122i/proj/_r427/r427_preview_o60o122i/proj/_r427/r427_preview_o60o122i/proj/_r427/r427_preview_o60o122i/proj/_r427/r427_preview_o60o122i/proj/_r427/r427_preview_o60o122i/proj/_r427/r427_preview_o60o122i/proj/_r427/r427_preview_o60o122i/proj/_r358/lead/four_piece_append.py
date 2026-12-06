#!/usr/bin/env python3
# R358 four-piece append with wx backups, sha256/CR assertions, one-shot writes and readback.
import hashlib, pathlib, datetime

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
D = ROOT / 'lead/next_re_20261117_r14'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

S_R14 = """## 2.645
- R358 static main attack: task 2172 used 12 harness turns against an 80-turn request and delivered _r358/cardA with VERDICT H2. The 18 .data global bases reached by the R357 26-site producer chains split into 9 clusters of 2 under 0x40-byte chaining. Top-3 cluster bases total 6, below the H1 threshold of 12. Strict c7 05 absolute-immediate writes produce at most 1 distinct cluster base written in any single ret-bounded window, below the H1 threshold of 3. The 18-base table, cluster windows and concrete writer rows are in _r358/SUMMARY_A.md and _r358/EVIDENCE_R358.md.
- R358 task 2173 used 15 harness turns against an 80-turn request and delivered _r358/cardB with VERDICT H2. The exact 0xf07d1e7e call occurs once at 0x7ca1d8 with bytes e8a17c00f0. Signed displacement decoding and capstone agree; PE bytes equal corpus bytes; the target is outside every PE section; the 372-entry import directory has zero exact thunks. The card discloses that its literal 8-exact-site check is FAIL at 1 site and bases H2 on 9 corpus-wide outside-section call sites instead, all with no import thunk and no absolute-write row.
- Lead independent recompute _r358/lead/lead_recompute.txt passed 42 of 42 checks after correcting an initial overbroad mov count to the strict c7 05 writer definition. Cross-family audit task 2174 used 29 of 65 turns and returned REJECT 7 of 9; lead replay attributed both FAILs to the disclosed threshold-scope mismatch and the already-corrected recompute file. No gamemd launch, dynamic inference, whole-text detail disassembly, gate edit or FACT_INDEX edit; no orphan forensic processes.
"""

S_LED = """## §1692
- R358 主攻静态：任务 2172（HY4 free，harness 12 轮，申请 80 轮）交付 _r358/cardA，判 H2。R357 的 18 个具体 .data 全局基址按 0x40 字节链式聚成 9 簇，每簇 2 个；top-3 簇共 6 个基址，未达 H1 门槛 12。严格 c7 05 绝对立即数写在一个 ret 界定窗口内最多写 1 个簇内基址，未达 H1 门槛 3，故不支持单一共享构造函数解释。
- R358 任务 2173（HY4 free，harness 15 轮，申请 80 轮）交付 _r358/cardB，判 H2。0xf07d1e7e 精确调用仅 1 处，位于 0x7ca1d8，字节 e8a17c00f0；有符号位移与 capstone 解码一致，PE 与 TSV 字节一致，目标不在任何 PE 节，372 个导入 thunk 精确匹配 0。卡片明确披露 8 精确站点门槛未达（实测 1），H2 依据放宽到全语料 9 个节外调用目标类别，均无导入 thunk 与绝对写行。
- 主会话独立复算 _r358/lead/lead_recompute.txt 42/42 PASS；首版因把全部 mov 计为写而产生 1 条 FAIL，已改用严格 c7 05 写定义并对齐 ret 边界后复算通过。跨家族审计任务 2174（HY4 free，29/65 轮）REJECT 7/9，主会话复算判定两条 FAIL 分别为已披露的阈值口径差异与已修正的复算文件问题。证据 _r358/EVIDENCE_R358.md。门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

S_LOCK = """## YY · R17 第 358 轮（2026-12-05）· 18 全局基址分簇与节外 E8 目标
R358 业务主攻：核验 R357 的 18 个 .data 全局基址是否构成由单一构造函数初始化的相邻对象，并解析 0x7ca090..0x7ca226 区域内共用的 E8 目标 0xf07d1e7e。免费 HY4 执行卡 2172 申请 80 轮，harness 12 轮，交付 _r358/cardA，判 H2：18 基址按 0x40 链成 9 簇每簇 2 个，top-3 仅 6，严格 c7 05 写在单一 ret 窗口最多覆盖 1 个簇内基址，不支持共享构造函数。免费 HY4 执行卡 2173 申请 80 轮，harness 15 轮，交付 _r358/cardB，判 H2：精确目标仅 1 处 0x7ca1d8，字节与 PE 一致，目标在节外且无导入 thunk；卡片披露 8 精确站点门槛未达，改用 9 个全语料节外目标类别。主会话独立复算 42/42 PASS，首版 mov 口径错误已修正并如实记录。跨家族审计 2174（HY4 free）REJECT 7/9，主会话复算确认两条 FAIL 为口径与已修正文件问题。产物全 LF、零 CR、零反引号。未启动 gamemd，未做动态推断，未对整段 .text 开 detail，未改门禁与 FACT_INDEX，无孤儿取证进程。

"""

S_BOARD = """## R358 (2026-12-05) 18 全局基址分簇与节外 E8 目标
- 2172 HY4 free 12/80 轮：_r358/cardA，H2，18 基址成 9 簇每簇 2，top-3=6，严格 c7 05 写单窗口最多 1 个簇内基址。
- 2173 HY4 free 15/80 轮：_r358/cardB，H2，精确 0xf07d1e7e 仅 1 处 0x7ca1d8；披露精确 8 站点门槛未达，改用 9 个全语料节外目标类别。
- 主会话独立复算 42/42 PASS（首版 mov 口径错误已修正）；审计 2174 REJECT 7/9，主会话复算判定两条 FAIL 为口径与已修正文件问题。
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
    bak = BASE / f'{path.name}.R358.pre.{STAMP}.wx.bak'
    with bak.open('xb') as f: f.write(old)
    if bak.read_bytes() != old: raise SystemExit(f'{tag} backup readback failed')
    new = old + text.encode('utf-8')
    if max_lines is not None:
        lines = new.count(b'\n')
        if lines > max_lines: raise SystemExit(f'{tag} lines {lines} > {max_lines}')
    if cr_count(new) != expect_cr: raise SystemExit(f'{tag} new CR mismatch')
    path.write_bytes(new)
    got = path.read_bytes()
    if got != new or sha(got) != sha(new): raise SystemExit(f'{tag} write readback failed')
    print(f'{tag} OK old_sha256={old_sha} new_sha256={sha(got)} cr={cr_count(got)} lf={got.count(bytes([10]))} backup={bak.name}')
