#!/usr/bin/env python3
"""R292 审计订正追加：wx(xb) 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=f'{ROOT}/R17_LEAD_BASELINE'
FILES={
 'r14': (f'{ROOT}/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
 'ledger': (f'{ROOT}/lead/GOAL_THREE_TARGETS_20261018.md', 337),
 'lock': (f'{ROOT}/lead/LEAD_LOCK', 137),
 'board': (f'{ROOT}/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
old={}
for k,(p,ecr) in FILES.items():
    b=open(p,'rb').read(); cr=b.count(b'\r')
    assert cr==ecr, f'{k} CR {cr} != {ecr}'
    old[k]=(sha(b),len(b),b.count(b'\n'),cr)
    bak=f'{BASE}/r292_audit_{k}.bak'
    with open(bak,'xb') as f: f.write(b)
    print('BACKUP',bak,'sha',old[k][0][:8])
r14="""

**R292 审计订正.** 卡1114 deepseek/audit 18 轮 [OVERTIME 14.92 分] 交付，主会话逐条复算采纳关键订正：A 卡 T4/T5 的『+0x28 写站点 0』口径过窄——真实存在 0x5d58ec dd1dc8fdab00 fstp qword ptr [0xabfdc8]，即绝对地址 0xabfda0+0x28 的 8 字节浮点写（0x5d5906 dc35c8fdab00 fdiv 为读侧），操作数文本不含 0xabfda0 故卡 A 字面扫描漏掉；连同 +0x2c 反控 0 也被证伪（该 qword 写覆盖 +0x28..+0x2f）。主会话 PE 小窗口 dd1dc8fdab00c3 与 insn.tsv 一致，确认该站点。注意这是 double/float 标量写而非指针写，针对指针型 +0x28 的追问仍无证据，Q2 从 False 降级为 INCONCLUSIVE；Q1 的 H2（0x7b5230 非 vtable 写者）证据充分不变。审计另指出 A 卡 SIZE 255 实为跨度算法（字节和 257）、虚表高亮窗口 0x7e0000..0x7f0000 比 .rdata 窄；均不影响 Q1。B 卡 T1/T2/T3/T4/T5 主会话已独立复算 PASS，审计显示的 allocator set hits 4 为展示层重复计数（同一 call 按助记符与 imm 各计一次），实际唯一 call 地址 2 个。
"""
ledger="""

**R292 审计订正.** 卡1114 deepseek/audit 18 轮 [OVERTIME]，主会话复算采纳：+0x28 写站点由『0』订正为『存在标量写 0x5d58ec fstp qword ptr [0xabfdc8]，指针型 +0x28 写仍 0』；Q2 降级 INCONCLUSIVE，Q1 与 slot2/slot0 定名不变。虚表高亮窗口口径与 A 卡 SIZE 算法瑕疵记录但不影响裁决。
"""
lock="""

**AAA 补订.** 审计卡1114 deepseek 18 轮 [OVERTIME]，主会话复算采纳：0x5d58ec fstp qword ptr [0xabfdc8] 是 0xabfda0+0x28 的真实 8 字节浮点写（PE 窗口 dd1dc8fdab00c3 一致），卡1112『+0x28 写站点 0』字面口径过窄，Q2 降级 INCONCLUSIVE；指针型 +0x28 写仍 0，Q1 与 slot2/slot0 定名不变。
"""
board="""补订：卡1114 deepseek/audit 18 轮 [OVERTIME]，主会话复算采纳 +0x28 写口径订正：0x5d58ec fstp qword ptr [0xabfdc8] 是绝对地址 0xabfda0+0x28 的真实标量写（qword 覆盖 +0x2c），卡1112 字面 +0x28 写 0 结论过窄；Q2 降级 INCONCLUSIVE，指针型 +0x28 写仍 0，Q1 与 slot2/slot0 定名不变。
"""
adds={'r14':r14.encode(),'ledger':ledger.encode(),'lock':lock.encode(),'board':board.encode()}
for k,(p,ecr) in FILES.items():
    b=open(p,'rb').read(); assert sha(b)==old[k][0]
    nb=b+adds[k]
    with open(p,'wb') as f: f.write(nb)
    rb=open(p,'rb').read(); assert rb==nb and rb.count(b'\r')==ecr and sha(rb[:len(b)])==old[k][0]
    print('WRITE',k,len(b),'->',len(rb),'CR',rb.count(b'\r'),'LF',rb.count(b'\n'))
