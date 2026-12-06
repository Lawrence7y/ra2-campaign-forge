#!/usr/bin/env python3
# R385 four-piece append with wx backups, SHA/CR assertions, one-shot writes, readback.
import hashlib, os, time, sys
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
    name=time.strftime('%Y%m%dT%H%M%S')+'_R385_'+tag+'_'+sha(raw)[:12]+'.bak'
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

## 2.672 (R385) gamemd.exe 静态实证：0xb781a0 读点守卫与 0x7cda56 残留站点跨函数重同步

R385 静态主攻交付两项独立取证并做主会话复算。事实 A（限定 H1）：0x7cef82 cmp dword ptr [0xb781a0],1（833da081b70001）由 0x7cef89 je 7404 守卫 0x7cef8f 的直接 call 0x7d86d1；落空路径为 FPU 指令并在 0x7cef8d jmp 0x7cef94，紧邻分支内无间接调用、无全局读写；全文件 raw dword a081b700 恰两处且均为 .text 消费者，写者 0x7c8f50（a3a081b700）、读者 0x7cef82。0x7ceb0e..0x7ceb22 解码为 push 0x7f9870 / push eax / call dword [0x7e1250] / test / je / push 0 / call eax(0x7ceb20) / ret；0x7f9870 是 .rdata 的 IsProcessorFeaturePresent，IAT 0x7e1240/0x7e1250 解析为 KERNEL32.dll!GetModuleHandleA/GetProcAddress。证据支持“CPU 探测结果被写入 0xb781a0 且至少有一个读点守卫一条直接调用路径”，不宣称运行期取值或调用频率。事实 B（限定 H2）：全 .text E8 rel32 重算得 71 个 0x7cda56 与 55 个 0x7cd9f5 调用点，按 96 字节回看窗口无 0x87c2a8/0x87c368 字面且无到 0x7cd9f5 的直接 E8 筛出 19 个残留站点；主会话独立复算确认 Card B 声称的三处替代基址字节并不在其声称地址：0x8d0c9d808ab700 实位于 0x7d947c（lea ecx,[ebx*4+0xb78a80]，在残留站点 0x7d94b5 之前 0x39 字节），0x80a43d78ffffff00 实位于 0x7cdc4a（and byte [ebp+edi-0x88],0，在 0x7cdc93 之前 0x49 字节），0x836402fc00 实位于 0x7d4b2c（and dword [edx+eax-4],0，在 0x7d4b50 之前 0x24 字节）；后两者不是索引基址。只有 0xb78a80 在一处残留站点的有界前窗内呈现同形 scale4 索引表达式（lea ecx,[ebx*4+0xb78a80] 位于 0x7d947c，距站点 0x7d94b5 为 0x39 字节），按证据只判局部 H2；0xb78a80 位于 .data BSS 尾部无 raw 映射，其内容不可静态核验，不外推为第二初始化器或第二表。交叉家族审计任务 2265（deepseek 只读 14 轮）判定 A1/A2/A4/B1/B2/B4 PASS、A3 QUALIFIED（引用的是指令起始地址而非 raw 命中偏移）、B3 FAIL（三处字节的引用地址均为站点自身 E8），主会话复算采纳并更正。主会话 _r385/lead/lead_recompute.py 48/48 PASS。未运行期断言、未改门禁与 FACT_INDEX。
'''.encode()

LEDGER='''

## §1719 (R385) R17 静态取证与复算收口

任务 2263（S385-R385-A，HY4-free 80 申请 / harness 27 轮 / 自报 18，无 OVERTIME）判限定 H1：0x7cef82 读 0xb781a0 守卫 0x7cef8f 直接 call 0x7d86d1，全文件两个 raw 引用分别为 0x7c8f50 写与 0x7cef82 读；0x7ceb20 唯一 call eax 经 GetProcAddress("IsProcessorFeaturePresent") 解析。任务 2264（S385-R385-B，HY4-free 80 申请 / harness 43 轮 / 自报 7，[OVERTIME: 实测 16.02 分 vs 预算 8.0 分]）判 H2 但三处替代基址字节中两处被主会话复算否证为索引基址，仅 0xb78a80 在 0x7d94b5 前窗有 scale4 同形表达。交叉家族审计任务 2265（deepseek 14 轮）复核两卡并确认 B3 三处地址误引，仅 0xb78a80 前窗同形成立。主会话 _r385/lead/lead_recompute.py 48/48 PASS，含 19/71/55 站点计数、0x7cef82 与 0x7ceb20 逐字节、IAT 解析、BSS 无 raw 与负控。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''.encode()

LOCK='''

## ZZ · R17 第 385 轮（2026-12-06）· 0xb781a0 读点守卫与 0x7cda56 残留站点局部 H2 并 48/48 复算收口

R385 静态主攻：任务 2263（S385-R385-A，HY4-free 80 申请/harness 27 轮/自报 18，无 OVERTIME）判限定 H1，0x7cef82 cmp dword [0xb781a0],1 由 0x7cef89 je 守卫 0x7cef8f 直接 call 0x7d86d1，落空路径为 FPU 加 jmp，紧邻分支无间接调用/全局；全文件 raw a081b700 两处分别写 0x7c8f50 与读 0x7cef82；0x7ceb20 call eax 经 GetProcAddress("IsProcessorFeaturePresent") 解析。任务 2264（S385-R385-B，HY4-free 80 申请/harness 43 轮/自报 7，[OVERTIME: 实测 16.02 分 vs 预算 8.0 分]）判 H2，71/55/19 站点计数正确，但主会话独立复算否证其两处替代基址字节：0x80a43d78ffffff00 实为 0x7cdc4a 的 and byte 指令，0x836402fc00 实为 0x7d4b2c 的 and dword 指令，仅 0x7d947c 的 lea ecx,[ebx*4+0xb78a80] 在 0x7d94b5 前窗成立，判局部 H2。交叉家族审计 2265 判 A1/A2/A4/B1/B2/B4 PASS、A3 QUALIFIED、B3 FAIL，主会话复算采纳。主会话 _r385/lead/lead_recompute.py 48/48 PASS，含正负控。看板先归档最早两段再追加本轮；五项 CR 保持 1081/137/337/0/2952。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''.encode()

BOARD='''
## R385 · 2026-12-06 · 0xb781a0 读点守卫与 0x7cda56 残留站点局部 H2

- 任务 2263（S385-R385-A，HY4-free 80 申请 / harness 27 轮 / 自报 18，无 OVERTIME）判限定 H1：0x7cef82 cmp dword [0xb781a0],1 经 0x7cef89 je 守卫 0x7cef8f 直接 call 0x7d86d1；全文件 raw a081b700 两处为 0x7c8f50 写与 0x7cef82 读；0x7ceb20 call eax 由 GetProcAddress(IsProcessorFeaturePresent) 解析，零 .rdata 格式串与 printf 类调用。
- 任务 2264（S385-R385-B，HY4-free 80 申请 / harness 43 轮 / 自报 7，[OVERTIME: 实测 16.02 分 vs 预算 8.0 分]）判 H2 但主会话复算降级为局部 H2：71/55/19 站点计数正确，三处替代基址中 0x80a43d78ffffff00 与 0x836402fc00 分别实为 0x7cdc4a/0x7d4b2c 的 and 指令而非索引表达式，仅 0x7d947c lea ecx,[ebx*4+0xb78a80] 在残留站点 0x7d94b5 前窗成立。
- 主会话 _r385/lead/lead_recompute.py 48/48 PASS，含 0x7cef82/0x7ceb20 逐字节、IAT、19/71/55 计数、BSS 无 raw 与负控。
- 交叉家族审计任务 2265（deepseek 只读 14 轮）判 A1/A2/A4/B1/B2/B4 PASS、A3 QUALIFIED、B3 FAIL，主会话复算采纳。
- 卫生：看板 266 行先归档最早两段至 255 行再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
'''.encode()

NEW={'common':COMMON,'ledger':LEDGER,'lock':LOCK,'board':BOARD}
for k,p in P.items():
    raw=old[k]
    if raw.endswith(b'\n\n'):new=raw+NEW[k].lstrip(b'\n')
    elif raw.endswith(b'\n'):new=raw+b'\n'+NEW[k].lstrip(b'\n')
    else:new=raw+b'\n\n'+NEW[k].lstrip(b'\n')
    assert cr(new)==EXP_CR[k],(k,cr(new),EXP_CR[k])
    with open(p,'wb') as f:f.write(new)
    rb=open(p,'rb').read()
    assert rb==new and sha(rb)==sha(new)
    print(k,'backup',BAKS[k],'old_cr',cr(raw),'new_cr',cr(rb),'old_bytes',len(raw),'new_bytes',len(rb))
print('FOUR_PIECE_OK')
