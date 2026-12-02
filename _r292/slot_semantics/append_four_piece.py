#!/usr/bin/env python3
"""R292 四件套追加：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib, os, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=f'{ROOT}/R17_LEAD_BASELINE'
FILES={
 'r14': (f'{ROOT}/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
 'ledger': (f'{ROOT}/lead/GOAL_THREE_TARGETS_20261018.md', 337),
 'lock': (f'{ROOT}/lead/LEAD_LOCK', 137),
 'board': (f'{ROOT}/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
old={}
for k,(p,ecr) in FILES.items():
    b=open(p,'rb').read()
    cr=b.count(b'\r')
    assert cr==ecr, f'{k} CR {cr} != {ecr}'
    old[k]=(sha(b),len(b),b.count(b'\n'),cr)
    bak=f'{BASE}/r292_{k}.bak'
    with open(bak,'xb') as f: f.write(b)
    print('BACKUP',bak,'sha',old[k][0][:8],'bytes',old[k][1])
# prepare new content (all LF)
r14 = """

## 2.369 R292 静态本体：0x7b5230 构造路径排除与虚表 slot2/slot0 语义

卡1112 hy4flash-free/exec 23/80 轮、卡1113 hy4flash-free/exec 22/80 轮均无 OVERTIME。Q1/Q2 结论：0x7b5230 函数体 0x7b5230..0x7b532e 108 条，mov [mem],imm 4 条（imm 全 0），虚表区立即数写 0，6 个直接 call 的深度 2 callee 亦无 this+0 虚表写；0x7b5230 是字符串构造例程，栈临时对象 vptr 非 0x7eed20，[edx+4] 仍不可解析。全语料 0xabfda0 引用 29 条，直接 +0x28 写 0；0x5d5bba mov [esi+0x28],edx 的 esi=调用者 this、edx=栈参数，排除。裁决 H2。
slot2 0x5d8730..0x5d87dd 73 条（2 ret），2 个 allocator call 0x7c8e17/0x7c8b3d、1 个间接 call [edx+0xc]，写 Items/Count/flags/Capacity，+0x28 读写 0、虚表立即数写 0；语义为容器级重新分配/深拷贝赋值，排除单元素工厂。slot0 0x5d8900..0x5d8946 24 条（ret 4），0x5d8906 mov [esi],0x7eed40，Items/Count/flag 清零、Capacity 未写、条件 call 0x7c8b3d、ret this；疑似重建/初始化或析构式重置方法，非确证 YRpp 名。slot1 正控 31 条/2 ret/0 call。三个 slot 全语料直接 call 均 0。
主会话复算语料 sha 3677ef4c（1392706 行）、exe sha 73201cc0、sym sha 4446f4f6；PE 48 字节窗口与 insn.tsv 逐字节一致，虚表 0x7eed1c dword 全序一致。卡 B 自纠 0x5d8731 反控无效（push ebx 1 字节），改用 0x5d8733，主会话复算确认。证据 _r292/slot_semantics/EVIDENCE_R292.md。
"""
ledger = """

## §1422 · R292 栈临时构造路径排除与 slot2/slot0 函数体正向定名

0x7b5230 栈临时构造路径排除：108 条指令，imm 内存写 4 条全为 0，虚表区写 0；深度 2 callee 亦无 vtable 写，[edx+4] 目标仍不可收敛。0xabfda0 全局对象路径 29 条引用，+0x28 写站点 0（0x5d5bba 假阳性排除）。slot2 0x5d8730 73 条，2 allocator call + 1 间接 call [edx+0xc]，语义为容器级重新分配/深拷贝赋值，非单元素工厂。slot0 0x5d8900 24 条，写 vtable 0x7eed40 + Items/Count/flag 清零，Capacity 未写，疑似重建/初始化或析构式重置，非确证符号。slot0/slot2/slot1 直接调用者均 0（纯虚表间接）。证据 _r292/slot_semantics/EVIDENCE_R292.md。
"""
lock = """

**AAA · R292 收口.** 静态本体：0x7b5230 栈临时构造路径排除（108 条、4 条 imm 写全 0、虚表写 0、深度 2 callee 无 vtable 写），call [edx+4] 目标仍不可收敛；0xabfda0 全局路径 29 条引用、+0x28 写站点 0（0x5d5bba 假阳性排除）。虚表 0x7eed20 slot2 0x5d8730 定语义为容器重新分配/深拷贝赋值（2 allocator call、1 间接 call [edx+0xc]、无 +0x28），slot0 0x5d8900 定语义为疑似重建/初始化或析构式重置（写 0x7eed40、Items/Count 清零、Capacity 未在函数体内写、ret this）。卡1112/1113 各 23/22 轮无 OVERTIME，审计卡1114 回收中须复算。未取得：+0x28 写站点、间接调用目标、31 调用者子系统名、slot0 确证 YRpp 名。
"""
board = """## R292 (2026-12-02) · 静态本体：0x7b5230 构造路径排除；slot2 深拷贝赋值 / slot0 初始化重置定名

卡1112 hy4flash-free/exec 23/80 轮 H2（call [edx+4] 目标不可收敛，+0x28 写站点仍 0），卡1113 hy4flash-free/exec 22/80 轮（slot2 H1 字面/语义深拷贝，slot0 H3 主证据但 Capacity 未写），卡1114 deepseek/audit 回收中。0x7b5230 是字符串构造例程，108 条中 imm 内存写 4 条全为 0、虚表写 0；0xabfda0 29 条引用、+0x28 写 0。slot2 0x5d8730 73 条含 2 allocator call 与 1 间接 call [edx+0xc]，slot0 0x5d8900 24 条写 vtable 0x7eed40 与 Items/Count/flag 清零、Capacity 未写。三槽直接调用者均 0。主会话复算 sha 3677ef4c/73201cc0/4446f4f6，PE 小窗口逐字节一致，未开整段 detail。证据 _r292/slot_semantics/EVIDENCE_R292.md。

"""
adds={'r14':r14.encode(),'ledger':ledger.encode(),'lock':lock.encode(),'board':board.encode()}
for k,(p,ecr) in FILES.items():
    b=open(p,'rb').read()
    assert sha(b)==old[k][0], f'{k} changed after backup'
    nb=b+adds[k]
    with open(p,'wb') as f: f.write(nb)
    rb=open(p,'rb').read()
    assert rb==nb
    assert rb.count(b'\r')==ecr, f'{k} CR drift {rb.count(b"\r")} != {ecr}'
    assert sha(rb[:len(b)])==old[k][0]
    print('WRITE',k,'bytes',len(b),'->',len(rb),'CR',rb.count(b'\r'),'LF',rb.count(b'\n'))
