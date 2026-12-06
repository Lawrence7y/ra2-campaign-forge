#!/usr/bin/env python3
# R360 four-piece append with wx backups, sha256/CR assertions, one-shot writes and readback.
import hashlib, pathlib, datetime

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
D = ROOT / 'lead/next_re_20261117_r14'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

S_R14 = """## 2.647
- R360 static main attack: task 2181 (HY4 free, 80 requested turns) delivered _r360/cardA with VERDICT H2. For symbols.json class Blitter, the record is col_va 0x007FF4C8, type_descriptor_va 0x0081EFF8, vtable_va 0x007E5B88, five vfuncs 0x00499CC0 and four copies of 0x004C9150. The 40-byte PE dump from vt-16 through vt+23 is in .rdata at file offsets 0x003E5B78 to 0x003E5B9B; independent dword recompute gives vt-8=0x00491490, vt-4=0x007FF4C8, vt+0=0x00499CC0. The common -8 COL and -4 type descriptor layout is false for this record, while the listed function words at vt+0..+16 match exactly, hence H2. Exact operand xref counts are zero for both metadata slots, zero for the five vfunc addresses, 58 for vtable_va and 52 for the fake vtable_va+24; no runtime claim is made.
- R360 task 2182 (HY4 free, 80 requested turns) delivered _r360/cardB with VERDICT H1. The window 0x77c940-0x77c95c writes zeros to 0x00b76980, 0x00b76984 and 0x00b76988 then calls 0x7c978a and returns. The consumer 0x77c960-0x77c99d reads 0x00b76980 as a signed count with test and jle, reads 0x00b76988 as a dword base, addresses elements with lea ecx, [eax + esi*4], loops by jl 0x77c96c, and writes zero back to 0x00b76980 before returning. All 41 slice rows, eight exact operand rows, five calls, four rets, one scaled lea and one zero write are emitted with PE byte agreement controls.
- Lead recompute _r360/lead/lead_recompute.txt has CHECKS 30 PASS 30 FAIL 0 plus CHECKS 7 PASS 7 FAIL 0. Cross-family audit task 2183 (deepseek, 65 requested turns) returned REJECT 8 PASS 1 FAIL; the sole failed audit claim asserted a wrong col_va 0x0080EDC8 in the audit card itself, while the symbols.json record and card A both hold 0x007FF4C8. Lead replay confirmed the card record and PE dwords. No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic processes.
"""

S_LED = """## §1694
- R360 业务主攻静态：任务 2181（HY4 free，申请 80 轮）交付 _r360/cardA，判 H2。symbols.json 的 Blitter 记录为 col_va 0x007FF4C8、type_descriptor_va 0x0081EFF8、vtable_va 0x007E5B88、5 个 vfunc（0x00499CC0 与四个 0x004C9150）。PE 中 vt-16 至 vt+23 共 40 字节位于 .rdata 文件偏移 0x003E5B78 至 0x003E5B9B；独立复算 vt-8=0x00491490、vt-4=0x007FF4C8、vt+0=0x00499CC0，常见的 -8 COL 与 -4 type descriptor 布局不成立，五个函数字精确匹配，因此只能定 H2，不给出运行期断言。
- R360 任务 2182（HY4 free，申请 80 轮）交付 _r360/cardB，判 H1。0x77c940-0x77c95c 将 0x00b76980、0x00b76984、0x00b76988 清零后调用 0x7c978a 并返回；0x77c960-0x77c99d 将 0x00b76980 作为 test 与 jle 判定的有符号计数，将 0x00b76988 作为 dword 基址，以 lea ecx, [eax + esi*4] 索引，jl 0x77c96c 回边循环，结束时把 0x00b76980 清零再返回。41 行完整指令切片、8 行精确全局操作数、5 次 call、4 次 ret、1 条 scale-4 lea、1 条零写均有 PE 字节一致控制。
- 主会话独立复算 _r360/lead/lead_recompute.txt：CHECKS 30 PASS 30 FAIL 0 与 CHECKS 7 PASS 7 FAIL 0。跨家族审计任务 2183（deepseek，申请 65 轮）REJECT 8 PASS 1 FAIL；唯一 FAIL 来自审计卡自身写错的 col_va 0x0080EDC8，symbols.json 与 card A 均为 0x007FF4C8，主会话复算确认。未改门禁/FACT_INDEX，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

S_LOCK = """## ZA · R17 第 360 轮（2026-12-06）· Blitter RTTI 布局证伪与相邻全局计数/基址语义
R360 业务主攻：回答两个具体问题。其一，symbols.json 中 Blitter 的 vtable 是否采用 vt-8 为 COL、vt-4 为 type descriptor 的常见 MSVC 布局；其二，R359 共享窗口 0x77c93e-0x77c95c 内三个相邻全局槽在后续函数中的静态角色。免费 HY4 执行卡 2181 申请 80 轮，交付 _r360/cardA，判 H2：Blitter 记录 col_va 0x007FF4C8、type_descriptor_va 0x0081EFF8、vtable_va 0x007E5B88；PE 40 字节位于 .rdata 偏移 0x003E5B78 至 0x003E5B9B，vt-8=0x00491490、vt-4=0x007FF4C8、vt+0=0x00499CC0，常见双元数据布局不成立，五个函数字精确匹配，元数据槽精确操作数引用均为 0。免费 HY4 执行卡 2182 申请 80 轮，交付 _r360/cardB，判 H1：0x77c940-0x77c95c 清零三个相邻 dword 后调用 0x7c978a；0x77c960-0x77c99d 把 0x00b76980 作为有符号计数、0x00b76988 作为 dword 数组基址，以 [eax+esi*4] 索引和 jl 回边循环，结束前把计数槽清零。主会话独立复算 _r360/lead/lead_recompute.txt 30/30 与 7/7 PASS；跨家族审计 2183 deepseek REJECT 8 PASS 1 FAIL，唯一 FAIL 是审计卡自身写错 col_va，主会话复算确认卡片与符号文件一致。产物全 LF、零 CR、零反引号；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁与 FACT_INDEX、无孤儿取证进程。

"""

S_BOARD = """## R360 (2026-12-06) Blitter RTTI 布局证伪与相邻全局计数/基址语义
- 2181 HY4 free 80 轮申请：_r360/cardA，H2。Blitter vt-8=0x00491490，vt-4=0x007FF4C8，vt+0=0x00499CC0；常见 COL/type descriptor 双槽布局不成立，五个 vfunc 字匹配。
- 2182 HY4 free 80 轮申请：_r360/cardB，H1。0x77c940 清零 0x00b76980/84/88 并调用 0x7c978a；0x77c960 按有符号计数与 dword 基址消费，lea 采用 scale-4，jl 回边，末尾清零计数槽。
- lead 复算 30/30 与 7/7 PASS；审计 2183 deepseek REJECT 8 PASS 1 FAIL，唯一 FAIL 为审计卡写错 col_va，主会话复算确认。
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
    bak = BASE / f'{path.name}.R360.pre.{STAMP}.wx.bak'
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
