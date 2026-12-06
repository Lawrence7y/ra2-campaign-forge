#!/usr/bin/env python3
# R386 four-piece append with wx backups, SHA/CR assertions, one-shot writes, readback.
import hashlib, os, time
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
P={
 'common':ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',
 'ledger':ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',
 'lock':ROOT+'/lead/LEAD_LOCK',
 'board':ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',
}
EXP_CR={'common':1081,'ledger':337,'lock':137,'board':0}
def sha(b):return hashlib.sha256(b).hexdigest()
def cr(b):return b.count(b'\r')
def backup(tag,p,raw):
    name=time.strftime('%Y%m%dT%H%M%S')+'_R386_'+tag+'_'+sha(raw)[:12]+'.bak'
    path=os.path.join(BASE,name)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f:f.write(raw)
    assert open(path,'rb').read()==raw
    return name
old={k:open(p,'rb').read() for k,p in P.items()}
for k,raw in old.items():
    assert cr(raw)==EXP_CR[k],(k,cr(raw),EXP_CR[k])
BAKS={k:backup(k,P[k],old[k]) for k in P}

COMMON='''

## 2.673 (R386) gamemd.exe 静态实证：0x7d86d1 FPU 包装器判 H2 与 0xb78a80 表构造器 writer 改判 H1

R386 静态主攻交付两项取证并跨家族审计+主会话复算收口。任务 2267（S386-R386-A，HY4-free 80 申请 / harness 6 轮 / 自报 5，无 OVERTIME）判 H2：0x7d86d1 函数体为 8 指令 21 字节至 0x7d86e5 ret，push eax / sub esp,0x2c / fstp xword[esp+0xc] / fstp xword[esp] / call 0x7d7ee0 / add esp,0x2c / pop eax / ret；无绝对 dword 操作数、无间接调用，唯一直接 call 0x7d7ee0 的传递闭包在 0x7d7f02 ret 且无 0xb781a0/0x7ceaff/0x7c8f46 引用与全局内存操作数。守卫窗口 0x7cef00..0x7cf050 的 0x87c4f0/0x87c4fa 是 fld xword 读取点（0x7cefcc/0x7ceffd/0x7cf03f，raw count 6/1），属另一 FPU 常量族，不改变 0x7d86d1 与 CPU 探测链无静态引用关系的 H2 结论。任务 2268（S386-R386-B，HY4-free 80 申请 / harness 15 轮 / 自报 10，无 OVERTIME）原判 H2（无 writer、ebx 不可溯源），被跨家族审计 2269（deepseek 只读 26 轮，[OVERTIME: 实测 8.37 分 vs 预算 8.0 分]）以 C1/C2/C3/C4 逐项推翻，主会话复算采纳改判 H1：0x7d3186 mov dword ptr [0xb78a80],esi 是 .text 中该族的静态 writer（前序 call 0x7c9430 分配 0x480 字节，紧随 0x7d318c mov [0xb78b80],0x20 与 0x480 字节初始化循环），0x7d32a6 mov ecx,[0xb78a80] 为读取；0x7d93b1 xor ebx,ebx 经 0x7d9452 inc ebx 构成循环计数器，0x7d947c lea ecx,[ebx*4+0xb78a80] 以 scale4 索引该表；0x87c2a8 族 4 命中含 0x7cda38 mov [esi],edi（esi=0x7cda04 lea [eax*4+0x87c2a8]）真实 writer，审计员指出执行器把 0x7cd9fc/0x7cda5c 的 cmp/push 误计为 writer 亦经主会话复算确认。38 个 0xb78a80 raw 命中全部位于 .text 且 detail 复核；两处所谓算术命中（0x7d3187/0x7d32a7）均为晚一字节错位，实指令为 0x7d3186 mov writer 与 0x7d32a6 mov 读。主会话 _r386/lead/lead_recompute.py 50/50 PASS（含首版 4 处判据错误修正：call 目标非全局立即数、函数按首 ret 截断、fld 内存操作数识别、C3 窗口扩至 0x7cda80）。未运行期断言、未改门禁与 FACT_INDEX。
'''.encode()

LEDGER='''

## §1720 (R386) R17 静态取证、改判与复算收口

任务 2267（S386-R386-A，HY4-free 80 申请 / harness 6 轮 / 自报 5，无 OVERTIME）判 H2：0x7d86d1 是 21 字节 FPU 包装器，唯一 call 0x7d7ee0 且传递闭包无 probe-chain 引用。任务 2268（S386-R386-B，HY4-free 80 申请 / harness 15 轮 / 自报 10，无 OVERTIME）原判 H2 被审计任务 2269（deepseek 只读 26 轮，[OVERTIME: 8.37' vs 8.0']）推翻，主会话复算改判 H1：0x7d3186 mov [0xb78a80],esi 为 0x480 字节表构造器 writer，ebx 是 0x7d93b1 xor→0x7d9452 inc 的循环计数器，0x7d947c 以 scale4 索引该表；0x87c2a8 族 4 命中含 0x7cda38 register-indirect writer。审计 A1/A2/A3 PASS、A4 QUALIFIED（仅措辞：je-taken 耦合不等于 unrelated helper）、B1/B2 PASS-QUALIFIED、B3/B4 FAIL 并被主会话复算采纳更正；主会话 _r386/lead/lead_recompute.py 50/50 PASS。看板 263 行先归档 R341/R342 两段至 252 行再追加 R386；五项 CR 保持 1081/137/337/0/2952，归档 CR=2952。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''.encode()

LOCK='''

## AAA · R17 第 386 轮（2026-12-06）· 0x7d86d1 判 H2 与 0xb78a80 表构造器 writer 改判 H1 并 50/50 复算收口

R386 静态主攻：任务 2267（S386-R386-A，HY4-free 80 申请/harness 6 轮/自报 5，无 OVERTIME）判 H2，0x7d86d1 为 8 指令 21 字节 FPU 包装器（0x7d86e5 ret），唯一 call 0x7d7ee0 传递闭包无 probe-chain 引用与全局内存操作数；守卫窗口 0x87c4f0/0x87c4fa 的 fld 读取点属另一 FPU 常量族。任务 2268（S386-R386-B，HY4-free 80 申请/harness 15 轮/自报 10，无 OVERTIME）原判 H2 被跨家族审计 2269（deepseek 26 轮，[OVERTIME: 8.37' vs 8.0']）C1/C2/C3/C4 推翻：0x7d3186 mov [0xb78a80],esi 是 0x480 字节表构造器 writer，ebx 由 0x7d93b1 xor 与 0x7d9452 inc 驱动为循环计数器，0x7d947c lea ecx,[ebx*4+0xb78a80] 以 scale4 索引；0x87c2a8 族含 0x7cda38 register-indirect writer。审计 A1/A2/A3 PASS、A4 QUALIFIED、B1/B2 PASS-QUALIFIED、B3/B4 FAIL，主会话复算采纳改判 H1；_r386/lead/lead_recompute.py 50/50 PASS（首版 4 处判据错误已修正）。看板 263→252 行先归档 R341/R342 再追加本轮；五项 CR 保持 1081/137/337/0/2952。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''.encode()

BOARD='''

## R386 · 2026-12-06 · 0x7d86d1 判 H2 与 0xb78a80 表构造器 writer 改判 H1

- 任务 2267（S386-R386-A，HY4-free 80 申请 / harness 6 轮 / 自报 5，无 OVERTIME）判 H2：0x7d86d1 为 8 指令 21 字节 FPU 包装器（0x7d86e5 ret），唯一 direct call 0x7d7ee0 的传递闭包在 0x7d7f02 ret 且无 probe-chain 引用；守卫窗口 0x87c4f0/0x87c4fa 为 fld xword 读取点属另一常量族。
- 任务 2268（S386-R386-B，HY4-free 80 申请 / harness 15 轮 / 自报 10，无 OVERTIME）原判 H2 被审计 2269（deepseek 26 轮，[OVERTIME: 8.37' vs 8.0']）推翻，主会话复算改判 H1：0x7d3186 mov [0xb78a80],esi 是 0x480 字节表构造器 writer，ebx 为 0x7d93b1 xor→0x7d9452 inc 循环计数器，0x7d947c lea ecx,[ebx*4+0xb78a80] 为 scale4 索引；0x87c2a8 族含 0x7cda38 register-indirect writer。审计 B3/B4 FAIL 被采纳。
- 主会话 _r386/lead/lead_recompute.py 50/50 PASS（含 4 处首版判据错误修正：call 目标非全局、函数按首 ret 截断、fld 内存操作数、C3 窗口扩至 0x7cda80）。
- 卫生：看板 263 行先归档 R341/R342 两段至 252 行再追加本轮；五项 CR 保持 1081/137/337/0/2952，归档 CR=2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''.encode()

NEW={'common':COMMON,'ledger':LEDGER,'lock':LOCK,'board':BOARD}
for k,p in P.items():
    raw=old[k]
    if raw.endswith(b'\n\n'):new=raw+NEW[k].lstrip(b'\n')
    elif raw.endswith(b'\n'):new=raw+b'\n'+NEW[k].lstrip(b'\n')
    else:new=raw+b'\n\n'+NEW[k].lstrip(b'\n')
    assert cr(new)==EXP_CR[k],(k,cr(new),EXP_CR[k])
    if k=='board':assert new.count(b'\n')<=300,(k,new.count(b'\n'))
    with open(p,'wb') as f:f.write(new)
    rb=open(p,'rb').read()
    assert rb==new and sha(rb)==sha(new)
    print(k,'backup',BAKS[k],'old_cr',cr(raw),'new_cr',cr(rb),'old_bytes',len(raw),'new_bytes',len(rb),'lines',rb.count(b'\n'))
print('FOUR_PIECE_OK')
