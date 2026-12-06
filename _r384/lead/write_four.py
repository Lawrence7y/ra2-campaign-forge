#!/usr/bin/env python3
"""R384 four-piece writer: wx backups, SHA/CR assertions, one-shot writes, readback."""
import hashlib, time, json
from pathlib import Path
R=Path('/home/t628/projects/ra2-campaign-forge')
RDIR=R/'lead/next_re_20261117_r14'
COMMON=RDIR/'R14_COMMON.md'; LEDGER=R/'lead/GOAL_THREE_TARGETS_20261018.md'; LOCK=R/'lead/LEAD_LOCK'
BOARD=RDIR/'STATUS_BOARD.md'; ARCHIVE=RDIR/'BOARD_ARCHIVE.md'; BAK=R/'R17_LEAD_BASELINE'
FILES=[COMMON,LEDGER,LOCK,BOARD,ARCHIVE]; EXPECT={COMMON:1081,LEDGER:337,LOCK:137,BOARD:0,ARCHIVE:2952}
def sha(b):return hashlib.sha256(b).hexdigest()
def cr(b):return b.count(b'\r')
old={p:p.read_bytes() for p in FILES}
for p,b in old.items():
 assert cr(b)==EXPECT[p],(p,cr(b),EXPECT[p])
 stamp=time.strftime('%Y%m%dT%H%M%S')
 bp=BAK/(p.name+'.R384_'+stamp+'.bak')
 with bp.open('xb') as f:f.write(b)
 assert bp.read_bytes()==b
 print('BACKUP',bp.name,sha(b)[:16])
assert old[BOARD].count(b'\n')<=300,'board already over cap'
board_base=old[BOARD].decode('utf-8').rstrip('\n'); archive_text=old[ARCHIVE].decode('utf-8')

new_board=board_base+'''

## R384 · 2026-12-06 · 0x7ceaff API 探测与 0x7cda56 残留索引溯源

- 任务 2259（S384-R384-A，HY4-free 80 申请 / harness 20 轮 / 自报 9，无 OVERTIME）判 H1：0x7ceaff 以 push KERNEL32 / call dword [0x7e1240] / push IsProcessorFeaturePresent / push eax / call dword [0x7e1250] / call eax 做 API 解析，两个 IAT 由 PE 导入表解析为 KERNEL32.dll!GetModuleHandleA 与 GetProcAddress；0x7ceaaf 的两个立即数 0x30000/0x10000 是 x87 精度控制 mask/value，经 0x7cbf49 掩码后由 0x7cbf14 执行 wait/fnstcw/fldcw 链，非分配 size 参数；全局读点 0x7cef82 cmp dword [0xb781a0],1 与 0x7ce687/0x7d2597/0x7dd8ea call dword [0x87c4d4] 均 detail 验证。零 .rdata 格式串与 printf 类调用。
- 任务 2260（S384-R384-B，HY4-free 80 申请 / harness 13 轮 / 自报 9，无 OVERTIME）判 H3：71 个 0x7cda56 E8 调用点中 70 个的 96 字节回看窗口无 0x87c2a8/0x87c368 字面；其中 19 个窗口无到 0x7cd9f5 的直接 E8；初始化器 0x7cd9f5 为按索引 cmp/lea 加递归调用，无 48 槽上界常量。有界证据不足以判同一初始化种群，也无第二表字节证据。
- 任务 2261（deepseek 跨家族审计，11 轮，只读）复算确认上述 8 个子项全部 PASS，并独立提出两处措辞更正：FPU 位于 0x7cbf49→0x7cbf14 包装链而非 0x7ceaff 本体；0x30000/0x10000 为精度控制 mask/value 而非 size 参数。主会话 _r384/lead/lead_recompute.py 53/53 PASS，含 0x7cef82 7 字节整指令与 0x7cef83 伪指令对照、0x7c8aaf/0x7c8de1/0x7c940d 重同步、19/70 窗口计数与负控。
- 卫生：五项 CR 保持 1081/337/137/0/2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

new_common=old[COMMON].decode('utf-8').rstrip('\n')+'''

## 2.671 (R384) gamemd.exe 静态实证：0x7ceaff API 探测链与 0x7cda56 残留索引有界溯源

R384 静态主攻交付两项独立取证。事实 A：0x7c8f46 调用的 0x7ceaff detail 解码至 0x7ceb22 ret，依次为 push 0x7f988c / call dword [0x7e1240] / push 0x7f9870 / push eax / call dword [0x7e1250] / push 0 / call eax；两个 IAT 槽由 PE 导入表解析为 KERNEL32.dll!GetModuleHandleA 与 KERNEL32.dll!GetProcAddress，两个 .rdata 立即数指向 ASCII KERNEL32 与 IsProcessorFeaturePresent，判 API/lookup 探测。0x7ceaaf 解码至 0x7ceac0 ret，push 0x30000 / push 0x10000 / call 0x7cbf49；0x7cbf49 掩码 0xfff7ffff 后转 0x7cbf14，后者 wait / fnstcw / fldcw 为 x87 精度控制字面（0x30000=_MCW_PC mask，0x10000=_PC_53 value），不是 size 参数。全局读点为 0x7cef82 cmp dword [0xb781a0],1（7 字节整指令）与 0x7ce687/0x7d2597/0x7dd8ea call dword [0x87c4d4]，均 detail 验证；0xb781a0 是 BSS，无 raw 值。事实 B：全 .text 原始 E8 rel32 重算得到 71 个 0x7cda56 调用点与 55 个 0x7cd9f5 调用点；70/71 的 96 字节回看窗口无 0x87c2a8/0x87c368 字面，其中 19 个无到 0x7cd9f5 的直接 E8；初始化器 0x7cd9f5 为按索引 cmp/lea 与递归调用，无 48 槽上界常量，按有界判据落 H3，不声称存在第二表。主会话 _r384/lead/lead_recompute.py 53/53 PASS；deepseek 跨家族审计 11 轮确认 8 个子项并提出措辞更正。未运行期断言、未改门禁与 FACT_INDEX。
'''

new_ledger=old[LEDGER].decode('utf-8').rstrip('\n')+'''

## §1718 (R384) API 探测链与残留索引有界溯源

任务 2259：0x7ceaff 解析为 KERNEL32!GetModuleHandleA/GetProcAddress 调用并压入 KERNEL32 与 IsProcessorFeaturePresent 两个 .rdata ASCII 串；0x7ceaaf 的 0x30000/0x10000 为 x87 精度控制 mask/value，经 0x7cbf49 到 0x7cbf14 的 wait/fnstcw/fldcw 链；全局读点 0x7cef82 与 0x7ce687/0x7d2597/0x7dd8ea 均 detail 验证，判 H1。任务 2260：71 个 0x7cda56 E8 调用点中 70 个 96 字节回看窗口无 0x87c2a8/0x87c368 字面，19 个无到 0x7cd9f5 的直接 E8，初始化器无 48 槽上界常量，判 H3。任务 2261 deepseek 审计确认 8 子项并更正 FPU 位置与立即数语义。主会话独立复算 53/53 PASS。未宣称运行期顺序或值。
'''

new_lock=old[LOCK].decode('utf-8').rstrip('\n')+'''

## ZY · R17 第 384 轮（2026-12-06）· 0x7ceaff API 探测 H1 与 0x7cda56 残留索引 H3 并 53/53 复算收口

R384 静态主攻：任务 2259（S384-R384-A，HY4-free 80 申请/harness 20 轮/自报 9，无 OVERTIME）判 H1，0x7ceaff 以 push KERNEL32 / call dword [0x7e1240] / push IsProcessorFeaturePresent / push eax / call dword [0x7e1250] 做 API 解析，IAT 解析为 KERNEL32.dll!GetModuleHandleA 与 GetProcAddress；0x7ceaaf 的 0x30000/0x10000 经 0x7cbf49 到 0x7cbf14 的 wait/fnstcw/fldcw 链是 x87 精度控制 mask/value，非 size 参数；全局读点 0x7cef82 cmp dword [0xb781a0],1 与三处 call dword [0x87c4d4] detail 验证。任务 2260（S384-R384-B，HY4-free 80 申请/harness 13 轮/自报 9，无 OVERTIME）判 H3，71 个 0x7cda56 E8 调用点中 70 个 96 字节回看窗口无 0x87c2a8/0x87c368 字面，其中 19 个无到 0x7cd9f5 的直接 E8，初始化器无 48 槽上界常量，有界证据不足。任务 2261（deepseek 跨家族审计 11 轮）复算确认 8 子项并提出两处措辞更正，已由主会话独立复算采纳。主会话 _r384/lead/lead_recompute.py 53/53 PASS，含 0x7cef82 7 字节整指令与 0x7cef83 伪指令对照、三站点重同步、19/70 窗口计数与负控。四件套 wx 备份+SHA/CR 断言写入，五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''

def write_assert(p,text):
 p.write_text(text,encoding='utf-8');got=p.read_bytes()
 assert cr(got)==EXPECT[p],(p,cr(got),EXPECT[p])
 print('WRITE',p.name,'sha',sha(got)[:16],'cr',cr(got))
write_assert(ARCHIVE,archive_text);write_assert(BOARD,new_board);write_assert(COMMON,new_common);write_assert(LEDGER,new_ledger);write_assert(LOCK,new_lock)
print('BOARD_LINES',BOARD.read_bytes().count(b'\n'))
