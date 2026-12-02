#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293 四件套追加：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib, os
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
    bak=f'{BASE}/r293_{k}.bak'
    with open(bak,'xb') as f: f.write(b)
    print('BACKUP',bak,'sha',old[k][0][:8],'bytes',old[k][1])

r14 = """

## 2.370 R293 静态本体：虚表 slot3/5/6/4 定名与全局 0xabfda0 +0x28 标量化裁决

卡1116 hy4flash-free/exec 16/80 轮、卡1117 hy4flash-free/exec 18/80 轮均无 OVERTIME；卡1118 deepseek/audit 上限 50 轮 result 回传被 killed，三份报告文件已落盘（audit.txt 367 行/audit2.txt 3945 行/audit3.txt 146 行），主会话逐项复算采纳订正。
虚表 0x7eed20 四槽定名：slot3 0x5d8110 清空/释放式 reset（19 条、1 allocator call 0x7c8b3d@0x5d8126、写 +4/+8/+0xd/+0x10、void ret）；slot5 0x5d8140 地址转下标 ItemToIndexLike（10 条、ret 4、读 byte [+0xc] 开关、返回 (arg−[ecx+4])>>2，非无参 size getter）；slot6 0x5d8160 元素访问 operator[]（4 条、ret 4、mov eax,[Items+index*4]）；slot4 0x5d87e0 find/index-of by value（17 条、ret 4、上界 [ecx+0x10]、未命中返回 −1，附带观察）。四槽静态直接 call 全 0。虚表 0x7eed1c 八 dword 全序 PE 实测与复算一致。
全局 0xabfda0 +0x28（0xabfdc8）字面命中 2：写 0x5d58ec fstp qword（scalar-float 唯一）、读 0x5d5906 fdiv；叶子函数 0x5d58e0..0x5d58f2 计算 [0xabfd58]÷[0x7eed08] 写入。审计 C5 常量解码：0x7eed08=60.0、0x7eed10=π/180、0x7e1718=1.0，故该 double 为除以 60 的速率换算，非对象成员。审计订正：H1 指针写由『证伪』降级『未发现 INCONCLUSIVE』（mov reg,0xabfda0 立即载入 10 处、后 40 条内 [reg+0x28] 写 0，窗口有限不构成排除）；slot3 +0xc 无访问、slot5 +0xc 为 byte 标志，不得标 Capacity，降级 unknown-byte。语义名均为谨慎建议，非确证 YRpp 符号。
主会话复算 recalc.py 29 项 PASS、recalc_audit.py 12 项 PASS，语料 sha 3677ef4c/exe sha 73201cc0，PE 小窗口逐字节一致，未开整段 detail。证据 _r293/EVIDENCE_R293.md。
"""
ledger = """

## §1423 · R293 虚表 slot3/5/6/4 正向定名与 +0x28 标量化裁决

slot3 0x5d8110 清空/释放式 reset（19 条、allocator 0x7c8b3d、写 +4/+8/+0xd/+0x10、void ret）；slot5 0x5d8140 地址转下标（10 条、ret 4、byte [+0xc] 开关、(arg−Items)>>2，非 size getter）；slot6 0x5d8160 元素访问 operator[]（4 条、ret 4、Items[index]）；slot4 0x5d87e0 find/index-of（17 条、上界 +0x10、未命中 −1）。四槽直接调用者 0，纯虚表间接。0xabfdc8 字面命中 2（写 fstp 0x5d58ec 唯一、读 fdiv 0x5d5906），叶子函数 0x5d58e0 做 ÷60（0x7eed08=60.0），审计降级 H1 为未发现、+0xc 标 unknown-byte。证据 _r293/EVIDENCE_R293.md。
"""
lock = """

**AAB · R293 收口.** 静态本体：虚表 0x7eed20 slot3 0x5d8110 定名清空/释放式 reset（19 条、1 allocator call、写 +4/+8/+0xd/+0x10、void ret），slot5 0x5d8140 定名地址转下标 ItemToIndexLike（10 条、ret 4、非 size getter），slot6 0x5d8160 定名元素访问 operator[]（4 条），slot4 0x5d87e0 附带 find/index-of（17 条、上界 +0x10）。四槽直接 call 0。全局 0xabfda0 +0x28（0xabfdc8）写站点唯一 = 0x5d58ec fstp qword（÷60 速率换算，0x7eed08=60.0），指针写降级『未发现 INCONCLUSIVE』（10 处基址载入后 40 条内 [reg+0x28] 写 0，窗口有限）。卡1116/1117 各 16/18 轮无 OVERTIME；审计卡1118 result 回传 killed、报告文件落盘，主会话 recalc 29+12 项 PASS 采纳订正（H1 降级、+0xc 降 unknown-byte）。未取得：间接调用目标、31 调用者子系统名、七槽确证 YRpp 名、+0x28 指针写的更大窗口数据流证明。
"""
board = """## R293 (2026-12-02) · 静态本体：虚表 slot3/5/6/4 正向定名；0xabfda0 +0x28 标量化裁决

卡1116 hy4flash-free/exec 16/80 轮 +0x28 H2（写站点唯一 0x5d58ec fstp，无指针写），卡1117 hy4flash-free/exec 18/80 轮 slot3/5/6/4 定名，卡1118 deepseek/audit result 回传 killed、报告文件落盘。slot3 0x5d8110 清空/释放式 reset（19 条、1 allocator call、写 +4/+8/+0xd/+0x10），slot5 0x5d8140 地址转下标（非 size getter），slot6 0x5d8160 operator[]，slot4 0x5d87e0 find/index-of。四槽直接 call 0。0xabfdc8 字面 2 命中（写 fstp 唯一），叶子函数 0x5d58e0 做 ÷60（0x7eed08=60.0），审计降级 H1 为未发现、+0xc 为 unknown-byte。主会话复算 29+12 项 PASS，语料 sha 3677ef4c/exe 73201cc0，未开整段 detail。证据 _r293/EVIDENCE_R293.md。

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
