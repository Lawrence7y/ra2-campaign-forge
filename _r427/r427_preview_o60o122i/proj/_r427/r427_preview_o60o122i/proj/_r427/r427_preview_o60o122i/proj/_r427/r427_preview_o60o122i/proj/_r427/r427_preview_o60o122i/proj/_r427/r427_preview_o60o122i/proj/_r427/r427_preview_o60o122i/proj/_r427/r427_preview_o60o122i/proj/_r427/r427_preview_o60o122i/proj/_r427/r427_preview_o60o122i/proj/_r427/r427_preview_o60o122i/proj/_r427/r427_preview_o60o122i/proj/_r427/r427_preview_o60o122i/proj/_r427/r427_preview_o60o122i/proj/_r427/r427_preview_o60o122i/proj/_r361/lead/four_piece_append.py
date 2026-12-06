#!/usr/bin/env python3
"""R361 four-piece append with wx backups, sha256/CR assertions, one-shot writes and readback."""
import hashlib, pathlib, datetime

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14/R17_LEAD_BASELINE'
D = ROOT / 'lead/next_re_20261117_r14'
STAMP = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

S_R14 = """## 2.648
- R361 static main attack: task 2185 (HY4 free, 80 requested turns, 16 harness turns) delivered _r361/cardA with VERDICT H2. For symbols.json class ?$BlitPlainXlat@E, col_va is 0x007FEFB8, type_descriptor_va 0x0081ED28, vtable_va 0x007E5B70 and the five vfuncs are 0x00499CE0, 0x004913F0, 0x00491460, 0x00491430 and 0x00491490. The 40-byte PE window from vt-16 through vt+23 is in .rdata at file offsets 0x003E5B60 through 0x003E5B87; dword recompute gives vt-8=0x00491560, vt-4=0x007FEFB8 which equals col_va, and no occurrence of type_descriptor_va at offsets -16, -12, -8, -4, 0 or +4. All five function words match at vt+0..+16, so the conventional -8 COL and -4 type descriptor layout is not confirmed and H2 shifted or partial is selected. Exact operand xrefs are 1 for the vtable, 0 for both metadata slots and each unique vfunc, 58 for the comparison target vt+24 and 0 for the fake vtable key. No runtime claim is made.
- R361 task 2186 (HY4 free, 80 requested turns, 15 harness turns) delivered _r361/cardB with VERDICT H1. The consumer at 0x77c960 reads 0x00b76980 as a signed count with test and jle, reads 0x00b76988 into eax, uses lea ecx, [eax + esi*4] for element addresses, calls 0x7b46f0 per element, loops with jl 0x77c96c and clears the count slot before returning. The callee at 0x7b46f0 copies ecx to esi, reads dword ptr [esi], conditionally calls 0x7c8b3d, writes dword ptr [esi], 0 and returns. The other callee at 0x7c978a only passes stack arguments, calls 0x7c970c and normalizes a return value without touching the three chain globals. Exact operand counts are 114 for 0x00b76980, 16 for 0x00b76984, 38 for 0x00b76988, 336 for 0x7c978a and 910 for 0x7b46f0; fake 0x00b7697c and fake 0x7c978b both have zero counts. All 93 emitted slice rows have PE byte agreement and lie in .text.
- Lead recompute _r361/lead/lead_recompute.txt has CHECKS 52 PASS 52 FAIL 0. No gamemd launch, no dynamic inference, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic processes.
"""

S_LED = """## §1695
- R361 业务主攻静态：任务 2185（HY4 free，申请 80 轮，实际 16 轮）交付 _r361/cardA，判 H2。symbols.json 的 ?$BlitPlainXlat@E 记录为 col_va 0x007FEFB8、type_descriptor_va 0x0081ED28、vtable_va 0x007E5B70、五个 vfunc。PE 中 vt-16 至 vt+23 共 40 字节位于 .rdata 文件偏移 0x003E5B60 至 0x003E5B87；独立复算 vt-8=0x00491560、vt-4=0x007FEFB8 等于 col_va，但 type_descriptor_va 在六个测试偏移均不出现，五个函数字全部精确匹配。因此该具体类的常见 -8 COL 与 -4 type descriptor 布局仍不成立，只能定 H2，不作运行期断言。精确操作数引用：vtable 1，两个元数据槽与各唯一 vfunc 均 0，比较目标 vt+24 为 58，假 vtable 键 0。
- R361 任务 2186（HY4 free，申请 80 轮，实际 15 轮）交付 _r361/cardB，判 H1。消费者 0x77c960 将 0x00b76980 作为 test 与 jle 判定的有符号计数，将 0x00b76988 读入 eax 并以 lea ecx, [eax + esi*4] 取元素地址，调用 0x7b46f0 后用 jl 0x77c96c 回边循环，结束前清零计数槽。被调用者 0x7b46f0 把 ecx 复制到 esi，读 dword ptr [esi]，条件调用 0x7c8b3d，写 dword ptr [esi], 0 后 ret；0x7c978a 仅完成栈参数传递、调用 0x7c970c 与返回值归一化，不访问三个链上全局变量。精确操作数计数：0x00b76980 114、0x00b76984 16、0x00b76988 38、0x7c978a 336、0x7b46f0 910；假全局 0x00b7697c 与假调用目标 0x7c978b 均为 0。93 行切片全部字节一致且在 .text。
- 主会话独立复算 _r361/lead/lead_recompute.txt：CHECKS 52 PASS 52 FAIL 0。未改门禁/FACT_INDEX，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
"""

S_LOCK = """## ZB · R17 第 361 轮（2026-12-06）· 具体类 RTTI 布局再证伪与全局数组基址语义确认
R361 业务主攻回答两个具体问题。其一，换用与 Blitter 不同的具体派生类 ?$BlitPlainXlat@E，检验常见 MSVC 布局是否在 PE 字节中成立；其二，沿 R360 全局链追到 0x7c978a 与 0x7b46f0 两个被调用者，判定 0x00b76988 是 dword 元素数组基址还是标量句柄。免费 HY4 执行卡 2185 申请 80 轮、实际 16 轮，交付 _r361/cardA，判 H2：col_va 0x007FEFB8、type_descriptor_va 0x0081ED28、vtable_va 0x007E5B70；40 字节窗口位于 .rdata 偏移 0x003E5B60 至 0x003E5B87，vt-8=0x00491560、vt-4=0x007FEFB8 等于 col_va，type_descriptor_va 在六个测试偏移均无匹配，五个函数字全部匹配；常见布局不成立，元数据槽精确操作数引用均为 0。免费 HY4 执行卡 2186 申请 80 轮、实际 15 轮，交付 _r361/cardB，判 H1：0x77c960 以 [eax+esi*4] 索引 0x00b76988 指向的 dword 元素并调用 0x7b46f0，0x7b46f0 读 dword ptr [esi]、条件调用 0x7c8b3d、写 dword ptr [esi], 0 后返回；0x7c978a 不访问三个链上全局变量。精确操作数计数 114/16/38/336/910，两个假目标均为 0，93 行切片字节一致且在 .text。主会话独立复算 _r361/lead/lead_recompute.txt CHECKS 52 PASS 52 FAIL 0。产物全 LF、零 CR、零反引号；未启动 gamemd、未做动态推断、未对整段 .text 开 detail、未改门禁与 FACT_INDEX、无孤儿取证进程。

"""

S_BOARD = """## R361 (2026-12-06) 具体类 RTTI 布局再证伪与全局数组基址语义确认
- 2185 HY4 free 申请 80 轮实际 16 轮：_r361/cardA，H2。?$BlitPlainXlat@E 的 vt-8=0x00491560、vt-4=0x007FEFB8 等于 col_va，type_descriptor_va 六个偏移均无匹配，五个 vfunc 字全部匹配；常见布局不成立。
- 2186 HY4 free 申请 80 轮实际 15 轮：_r361/cardB，H1。0x77c960 以 [eax+esi*4] 索引 0x00b76988 并调用 0x7b46f0；0x7b46f0 读写 dword ptr [esi]；0x7c978a 不访问三个链上全局。精确计数 114/16/38/336/910，两个假目标 0。
- lead 复算 CHECKS 52 PASS 52 FAIL 0。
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
    bak = BASE / f'{path.name}.R361.pre.{STAMP}.wx.bak'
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
