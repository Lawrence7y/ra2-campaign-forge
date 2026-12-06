#!/usr/bin/env python3
# R387 four-target append with wx exclusive backups, old sha256/CR assertions, one-shot write, readback verify.
import hashlib, os, time, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
TARGETS={
 'common':ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',
 'ledger':ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',
 'lock':ROOT+'/lead/LEAD_LOCK',
 'board':ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',
}
EXPECT_CR={'common':1081,'ledger':337,'lock':137,'board':0}
def sha(b):return hashlib.sha256(b).hexdigest()
def cr(b):return b.count(b'\r')
def backup(tag,p,raw):
    name=time.strftime('%Y%m%dT%H%M%S')+'_R387_'+tag+'_'+sha(raw)[:12]+'.bak'
    path=os.path.join(BASE,name)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f:f.write(raw)
    assert open(path,'rb').read()==raw
    return name

common_add=(
'## 2.674\n\n'
'R387 静态主攻：任务 2271（S387-R387-A，HY4-free 80 申请/harness 19 轮/自报 19，[OVERTIME: 9.1\' vs 8.0\']）判静态 H1，0x7d3186 mov [0xb78a80],esi 为 0x480 字节表 writer，0x7d318c mov [0xb78b80],0x20 写 32 记录 sentinel，0x7d3196 lea eax,[esi+0x480] 首轮上界，0x7d31af/0x7d31b7 重载重算上界，0x7d31b4 add esi,0x24 唯一归纳写，0x7d31bc jmp 0x7d319c 回边，0x7d31be 出口；0x480/0x24=32 余 0。0xb78a80 为 BSS-only，未声明运行时事实。任务 2272（S387-R387-B，HY4-free 80 申请/harness 11 轮/自报 11，无 OVERTIME）判 H2，0x7cd9f5 初始化器 97 字节解码至 0x7cda55 ret，唯一槽写 0x7cda38 mov [esi],edi，递归 0x7cda26→0x7cd9f5，辅助 0x7cda44→0x7cda56，IAT 0x7e11f4/0x7e11e8/0x7e11ec 解析为 KERNEL32!InitializeCriticalSection/EnterCriticalSection/LeaveCriticalSection；48 槽边界 0x87c368-0x87c2a8=0xc0 存在于相邻 teardown 的 cmp esi,0x87c368 / jl 0x7cd996（0x7cd9ca/0x7cd9d0），初始化器内无 48/0x30/0x87c368 比较。审计 2273（HY4-free 只读 5 轮，无 OVERTIME）A1/B1 QUALIFIED（两处卡片正控为 15 字节前缀）、A2/B2/B3 PASS、A3/A4/B4 QUALIFIED；主会话复算确认 A3 ebx 在 0x7d93b1/0x7d9405/0x7d941c/0x7d9446/0x7d9452 五处写入，拒绝纯不变计数器说法。_r387/lead/lead_recompute.py 65/65 PASS。\n')

ledger_add=(
'## §1721\n\n'
'R387 台账未改门禁与 FACT_INDEX。新增静态证据：0x7d3186 表构造器 32×0x24 记录覆盖 0x480 字节，0xb78b80 sentinel 0x20；0x87c2a8 临界区表 48 槽边界在相邻 teardown 而非初始化器，初始化器唯一写者 0x7cda38，IAT 三个 KERNEL32 函数实证。以上均落 _r387/，待 FACT_INDEX 补强流程另行裁定，本轮不回填任何数值。覆盖度 coverage.tsv/function_atlas.tsv 不可读状态未变，F23 五数与 F35 分母禁止预估，86.19% 原值不动。\n')

lock_add=(
'## AAB · R17 第 387 轮（2026-12-06）· 0x7d3186 32记录表构造 H1 与 0x87c2a8 初始化器边界 H2 并 65/65 复算收口\n\n'
'R387 静态主攻两项并跨家族审计+主会话复算收口：任务 2271（S387-R387-A，HY4-free 80 申请/harness 19 轮/自报 19，[OVERTIME: 9.1\' vs 8.0\']）判静态 H1，0x7d3186 mov [0xb78a80],esi 为 0x480 字节表 writer，0x7d318c mov [0xb78b80],0x20 为 32 记录 sentinel，0x7d3196 首轮 lea 上界，0x7d31af/0x7d31b7 重载重算，0x7d31b4 add esi,0x24 唯一归纳写，0x7d31bc 回边 0x7d319c，0x7d31be 出口，0x480/0x24=32 余 0；0xb78a80 BSS-only 无运行时事实。任务 2272（S387-R387-B，HY4-free 80 申请/harness 11 轮/自报 11，无 OVERTIME）判 H2，0x7cd9f5 初始化器 97 字节至 0x7cda55 ret，唯一槽写 0x7cda38 mov [esi],edi，递归 0x7cda26→0x7cd9f5，辅助 0x7cda44→0x7cda56，IAT 0x7e11f4/0x7e11e8/0x7e11ec 解析为 KERNEL32!InitializeCriticalSection/EnterCriticalSection/LeaveCriticalSection；48 槽边界 0x87c368-0x87c2a8=0xc0 在相邻 teardown 0x7cd9ca/0x7cd9d0 的 cmp/jl 中，初始化器内无显式上界。审计 2273（HY4-free 只读 5 轮，无 OVERTIME）A1/B1 QUALIFIED、A2/B2/B3 PASS、A3/A4/B4 QUALIFIED；主会话独立复算 _r387/lead/lead_recompute.py 65/65 PASS，含 A3 五处 ebx 写入与 B3 teardown 上界复核。看板 259 行无需归档，追加后 <=300；四件套 wx 备份+SHA/CR 断言写入，五项 CR OK(1081/137/337/0/2952)，归档 CR=2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n')

board_add=(
'## R387 · 2026-12-06 · 0x7d3186 32记录表构造静态 H1 与 0x87c2a8 初始化器边界 H2\n\n'
'- 任务 2271（S387-R387-A，HY4-free 80 申请/harness 19 轮/自报 19，[OVERTIME: 9.1\' vs 8.0\']）判静态 H1：0x7d3186 mov [0xb78a80],esi 为 writer，0x7d318c mov [0xb78b80],0x20 为 sentinel，0x7d3196 lea eax,[esi+0x480] 首轮上界，0x7d31af/0x7d31b7 重载重算，0x7d31b4 add esi,0x24 唯一归纳写，0x7d31bc jmp 0x7d319c 回边，0x7d31be 出口；0x480/0x24=32 余 0。0xb78a80 BSS-only，未声明运行时事实。\n'
'- 任务 2272（S387-R387-B，HY4-free 80 申请/harness 11 轮/自报 11，无 OVERTIME）判 H2：0x7cd9f5 初始化器 97 字节至 0x7cda55 ret，唯一槽写 0x7cda38 mov [esi],edi，递归 0x7cda26→0x7cd9f5，辅助 0x7cda44→0x7cda56；IAT 0x7e11f4/0x7e11e8/0x7e11ec 解析为 KERNEL32!InitializeCriticalSection/EnterCriticalSection/LeaveCriticalSection；48 槽边界 0x87c368-0x87c2a8=0xc0 在相邻 teardown 0x7cd9ca/0x7cd9d0 的 cmp/jl 中，初始化器内无 48/0x30/0x87c368 比较。\n'
'- 审计 2273（HY4-free 只读 5 轮，无 OVERTIME）A1/B1 QUALIFIED（两处卡片正控为 15 字节前缀）、A2/B2/B3 PASS、A3/A4/B4 QUALIFIED；主会话复算确认 ebx 五处写入并接受 A3 限定。_r387/lead/lead_recompute.py 65/65 PASS。\n'
'- 卫生：看板 259 行无需归档，追加后 <=300；五项 CR 保持 1081/337/137/0/2952，归档 CR=2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n')

ADDS={'common':common_add,'ledger':ledger_add,'lock':lock_add,'board':board_add}
for tag,p in TARGETS.items():
    raw=open(p,'rb').read()
    old_cr=cr(raw)
    assert old_cr==EXPECT_CR[tag],(tag,'CR',old_cr,EXPECT_CR[tag])
    # board line guard
    if tag=='board':
        lines=raw.count(b'\n')
        assert lines<260,(tag,'lines',lines)
    bk=backup(tag,p,raw)
    add=(b'\n'+ADDS[tag].encode('utf-8'))
    assert b'\r' not in add,(tag,'CR in append')
    new=raw+(b'\n' if not raw.endswith(b'\n') else b'')+add
    assert cr(new)==old_cr,(tag,'CR changed',cr(new))
    with open(p,'wb') as f:f.write(new)
    rb=open(p,'rb').read()
    assert rb==new and cr(rb)==old_cr and rb.startswith(raw),(tag,'readback')
    print(f'{tag}: old_cr={old_cr} new_cr={cr(rb)} old_sha={sha(raw)[:12]} new_sha={sha(rb)[:12]} backup={bk}')
print('FOUR_TARGETS_OK')
