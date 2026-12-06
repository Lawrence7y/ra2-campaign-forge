#!/usr/bin/env python3
# R357 four-piece append with wx backups, old sha256/CR assertions, one-shot write and readback.
import hashlib, pathlib, datetime

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'R17_LEAD_BASELINE'
D = ROOT / 'lead/next_re_20261117_r14'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

S_R14 = """## 2.644
- R357 static main attack: task 2168 used 51 harness turns against an 80-turn request and delivered _r357/cardA with VERDICT H1. The 26 top-pattern E8 call sites to 0x7ca090 all decode and byte-match in PE and TSV. Producer classes are 4 distinct with top class eax, dword ptr [GLOBAL] at 46 emitted steps. Site classes are 2: esi,eax plus eax,dword ptr [GLOBAL] at 20 sites and esi,dword ptr [esp+IMM] plus eax,dword ptr [GLOBAL] at 6 sites. All 26 sites carry a concrete global in the chain. Eighteen distinct global bases lie in the uninitialized .data tail and each has nonzero whole-corpus xrefs, range 7 to 114.
- R357 task 2169 used 34 harness turns against an 80-turn request and delivered _r357/cardB with VERDICT H2. Twelve real jump-table targets in 0x7ca090..0x7ca226 share one ret-bounded region with four ret rows. The six DIRECT_E8_CALL and six LOCAL_REGISTER_OR_STACK_ONLY groups both contain the same single E8 target 0xf07d1e7e with no IAT match; no repeated call or import signature separates them. Absolute global writes 0 and vtable-style indirect calls 0. Whole-corpus xrefs to 0x7ca090 are 188 E8, 0 E9 and 0 FF25. Six fake-control collisions are disclosed and excluded from the verdict gate; 24 of 24 strict row-free controls pass.
- Lead independent recompute _r357/lead/lead_recompute.txt passed 32 of 32 checks; cross-family audit task 2170 returned 9 of 9 PASS and CONFIRM; lead audit replay passed 7 of 7. No gamemd launch, dynamic inference, whole-text detail disassembly, gate edit or FACT_INDEX edit; no orphan forensic processes.
"""

S_LED = """## §1691
- R357 主攻静态：任务 2168（HY4 free，harness 51 轮，申请 80 轮）交付 _r357/cardA，判 H1。0x7ca090 的 26 个最高频 lea eax,[eax+esi*4+4] 调用点全部由 PE 与 TSV 字节解码证实。产出类 4 种，最高频 eax,dword ptr [GLOBAL] 46 步；站点类 2 种，esi,eax 加 eax,dword ptr [GLOBAL] 覆盖 20 站，esi,dword ptr [esp+IMM] 加 eax,dword ptr [GLOBAL] 覆盖 6 站。26 站均含具体全局基址，18 个基址全在未初始化 .data 尾段，全语料 xref 数 7 至 114，非零。
- R357 任务 2169（HY4 free，harness 34 轮，申请 80 轮）交付 _r357/cardB，判 H2。12 个真实跳转表目标全部处于单一 ret 界定区域 0x7ca090..0x7ca226，四个 ret 行。六个 DIRECT_E8_CALL 与六个 LOCAL_REGISTER_OR_STACK_ONLY 同处一个函数窗口，且都包含同一 E8 目标 0xf07d1e7e，无 IAT 匹配；没有仅属于 direct 组的重复调用或导入签名。绝对全局写 0、vtable 式间接调用 0。函数起点 0x7ca090 的全语料交叉引用为 188 E8、0 E9、0 FF25。
- 六个字面 slot+1/start+1 假对照与真实语料行碰撞，已披露并从判定门禁排除，严格无行假对照 24/24 PASS。主会话独立复算 _r357/lead/lead_recompute.txt 32/32 PASS；跨家族审计任务 2170 返回 9/9 PASS CONFIRM，主会话审计复算 7/7 PASS。证据 _r357/EVIDENCE_R357.md。门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

S_LOCK = """## YX · R17 第 357 轮（2026-12-05）· 0x7ca090 生产者链与单一函数分族
R357 业务主攻：追查 0x7ca090 的 26 个最高频参数形态站点上游生产者，并核验 12 个跳转表目标是否属于两个函数对象。免费 HY4 执行卡 2168 申请 80 轮，harness 51 轮，交付 _r357/cardA，判 H1：26 站全部字节解码与 PE/TSV 一致，producer 类 4 种、站点类 2 种，top 站点类 20 站，18 个具体 .data 全局基址全部有非零全语料 xref。免费 HY4 执行卡 2169 申请 80 轮，harness 34 轮，交付 _r357/cardB，判 H2：12 目标同处单一 ret 界定函数 0x7ca090..0x7ca226，6+6 两签名不分成两个函数对象，无仅 direct 组重复调用签名，起点 E8 xref 188。主会话独立复算 32/32 PASS。跨家族审计 2170（HY4 free）9/9 PASS CONFIRM，主会话审计复算 7/7 PASS。产物全 LF、零 CR、零反引号。未启动 gamemd，未做动态推断，未对整段 .text 开 detail，未改门禁与 FACT_INDEX，无孤儿取证进程。

"""

S_BOARD = """## R357 (2026-12-05) 0x7ca090 生产者链与单一函数分族
- 2168 HY4 free 51/80 轮：_r357/cardA，H1，26 站全部字节验证；producer 类 4，站点类 2，top 20 站，18 个 .data 全局基址全有非零 xref。
- 2169 HY4 free 34/80 轮：_r357/cardB，H2，12 目标同处 0x7ca090..0x7ca226；6+6 两签名不分成两个函数，起点 E8 xref 188。
- 主会话独立复算 32/32 PASS；审计 2170 9/9 PASS CONFIRM，主会话审计复算 7/7 PASS。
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
    bak = BASE / f'{path.name}.R357.pre.{STAMP}.wx.bak'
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
