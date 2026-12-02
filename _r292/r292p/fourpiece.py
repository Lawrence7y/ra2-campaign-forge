#!/usr/bin/env python3
# R292 four-piece append with strict write discipline.
import os, hashlib, datetime, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
B=ROOT+'/R17_LEAD_BASELINE'
D=ROOT+'/lead/next_re_20261117_r14'
FILES={
 'R14':D+'/R14_COMMON.md',
 'LEDGER':ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',
 'LOCK':ROOT+'/lead/LEAD_LOCK',
 'BOARD':D+'/STATUS_BOARD.md',
}
EXP_CR={'R14':1081,'LEDGER':337,'LOCK':137,'BOARD':0}
st=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

APPENDS={
'R14':'''

## 2.386（R292P：+0x38 写站点订正 + 0x7c8e17 分配器包装与 cdecl 实参清理）
EXE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，insn.tsv=1392706 行升序。0x5d5c23 c707f41a7e00 与 0x5d6826 c706f41a7e00 实为 mov [reg],0x7e1af4 的 vptr slot0 安装而非 +0x38 存储；真 +0x38 写四站点 0x5d5bde/0x5d5c32（构造 0x5d5b60..0x5d5d1d）与 0x5d681d/0x5d6839（惰性 0x5d67b0..0x5d688d）。构造路径 7 调用方 0x5c0df3/0x5c1494/0x5c5d03/0x5c6173/0x5c9403/0x5ca653/0x5cb3c3，惰性路径 2 调用方 0x668ba0/0x679dc6，TSV call 与 PE E8 rel32 双证。惰性门控 0x5d67b7 xor ebx,ebx，0x5d67bd cmp [edi+0x38],ebx，0x5d67c0 jne 0x5d6885。0x7c8e17 真身 6 指令 6a01ff742408e8200600005959c3：push 1 / push [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret；0x7c9442 为堆分配包装（call 0x7c946e free-list 与 call 0x7d06e8 分配），故 0x7c8e17 为 operator new(size,flag) 风格包装。两调用点 callee 裸 ret 且 caller add esp,4 ⇒ 单次实参 cdecl caller-clean；完整调用者栈平衡含 push esi 至 0x5d684d pop esi，静态不可闭合。0x58 仅为 32 位立即数，不能静态证明字节数或运行期地址。全表 push 0x58 后 6 内 call 0x7c8e17 共 11 对，含 0x5d67c9；cardB 初版 imm32 判据误报 0 已订正。0x7c8e17 精确 call 2832；0x7c8e18/0x7e1af5 错址 0。task 1173/1174 hy4flash-free 实跑 15/11 轮无 OVERTIME，task 1175 deepseek 实跑 23 轮 OVERTIME 8 CONFIRMED/2 PARTIAL/0 REFUTED；主会话复算 72 项全 PASS，审计两条 PARTIAL 与 cardB E5 订正均采纳。证据 _r292/r292p/EVIDENCE_R292P.md。
''',
'LEDGER':'''

## §1439（R292P：+0x38 写站点订正 + 0x7c8e17 分配器包装）
静态可判：0x5d5c23/0x5d6826 是 CCINIClass vptr slot0 安装，非 +0x38 存储；+0x38 四写站点 0x5d5bde/0x5d5c32/0x5d681d/0x5d6839，构造 7 调用方与惰性 2 调用方全表双证。0x7c8e17 为 6 指令分配包装转调 0x7c9442（含 0x7c946e/0x7d06e8 分配链），两调用点单次实参 cdecl caller-clean，callee 裸 ret 且自身两 pop ecx。静态不可判：0x58 是否字节数、运行期地址、完整调用者栈平衡（push esi 至 pop esi 中间 4 次 push 与约定不明调用）、其他调用者的源码类名。审计 8 CONFIRMED/2 PARTIAL，cardB E5 imm32 判据误报 0 已备份订正为 11 对，重跑 32/32 PASS。证据 _r292/r292p/EVIDENCE_R292P.md。
''',
'LOCK':'''
## SQ · R17 第 292 轮静态本体推进（2026-12-02）· +0x38 写站点订正 + 0x7c8e17 分配器包装

**A 两问两判据.** 问一 +0x38 两 vptr 安装之外是否另有写站点、调用方与惰性判空上游；判据为区间内全部 [reg+0x38] 存储、精确 call/jmp 引用与逐指令序列。问二 0x7c8e17 函数体边界与实参传递能否静态分 cdecl/stdcall、push 0x58 是否字节数；判据为最近 ret、callee 尾部 ret 形态与调用点栈调整。结论：写站点订正为四处，0x7c8e17 为分配包装，单次实参 cdecl caller-clean。

**B 实证.** 0x5d5c23/0x5d6826 是 mov [reg],0x7e1af4 的 vptr slot0 安装；真 +0x38 写为 0x5d5bde/0x5d5c32/0x5d681d/0x5d6839。构造路径 7 调用方、惰性路径 2 调用方，TSV 与 PE E8 双证。惰性门控 0x5d67b7 xor ebx,ebx → 0x5d67bd cmp [edi+0x38],ebx → 0x5d67c0 jne 0x5d6885。0x7c8e17 六指令 6a01ff742408e8200600005959c3 转调 0x7c9442（堆分配包装含 0x7c946e/0x7d06e8）。两调用点 callee 裸 ret、caller add esp,4；callee 自身两 pop ecx 抵消内部 push。push 0x58 后 6 内 call 共 11 对含 0x5d67c9。0x7c8e17 精确 call 2832。

**C 订正与审计.** 审计 8 CONFIRMED/2 PARTIAL/0 REFUTED：Claim 8 收窄为单次实参 cdecl caller-clean（完整栈平衡静态不可闭合）；Claim 10 记 +0x39 无操作数但被 dword +0x38 store 覆盖；额外发现 cardB E5 imm32 判据误报 0（实为 11）经复算成立并备份订正为 11 对，重跑 32/32 PASS。task 1173/1174 hy4flash-free 实跑 15/11 轮无 OVERTIME，task 1175 deepseek 实跑 23 轮 OVERTIME。主会话 lead_recalc 17/lead_recalc2 8/card_verify 29/audit_recalc 18 共 72 项全 PASS。看板开局 262 行先归档最早两段（R289/R290 共 35 行）至 BOARD_ARCHIVE，看板降至 228 行，CR 0/2952 保持。

**D 未取得.** 0x58 运行期值、分配地址、完整调用者栈平衡源码类名、其他 2830 调用点的实参语义须 win-main；次优先门禁 C16b unpinned 10 节重钉（check_disc exit 1 历史欠账）、C11 现态 12 冻结 id、C7 三死分支；台账 F24/F29 精度审计与 F23/F35 禁止预估回填。证据 _r292/r292p/EVIDENCE_R292P.md。
''',
'BOARD':'''
## R292P（2026-12-02）· +0x38 写站点订正 + 0x7c8e17 分配器包装与 cdecl 实参清理
- 两问：+0x38 两 vptr 安装之外写站点与惰性判空上游、0x7c8e17 边界与实参约定能否静态分 cdecl/stdcall。判据为区间内 [reg+0x38] 存储、call/jmp 双证、最近 ret、callee ret 形态与调用点栈调整。
- 订正：0x5d5c23/0x5d6826 是 mov [reg],0x7e1af4 vptr slot0 安装非 +0x38 存储；真 +0x38 写四站点 0x5d5bde/0x5d5c32/0x5d681d/0x5d6839。构造 7 调用方、惰性 2 调用方双证；惰性门控 0x5d67b7 xor ebx,ebx → 0x5d67bd cmp [edi+0x38],ebx → 0x5d67c0 jne 0x5d6885。
- 0x7c8e17 六指令 6a01ff742408e8200600005959c3 转调 0x7c9442（堆分配包装含 0x7c946e/0x7d06e8）；两调用点 callee 裸 ret + caller add esp,4 ⇒ 单次实参 cdecl caller-clean；完整栈平衡静态不可闭合。push 0x58 后 6 内 call 共 11 对含 0x5d67c9；0x7c8e18/0x7e1af5 错址 0。
- 子代理：task 1173/1174 hy4flash-free 实跑 15/11 轮无 OVERTIME，task 1175 deepseek 实跑 23 轮 OVERTIME 8 CONFIRMED/2 PARTIAL/0 REFUTED。审计两条 PARTIAL 与 cardB E5 imm32 误报 0 经主会话复算成立并订正（cardB 重跑 32/32 PASS）。主会话 72 项全 PASS。开局看板 262 行先归档 R289/R290 两段至 BOARD_ARCHIVE，降至 228 行，CR 0/2952 保持。证据 _r292/r292p/EVIDENCE_R292P.md。
- 未取得：0x58 运行期值/分配地址/源码类名须 win-main；次优先门禁 C16b unpinned 10 节重钉（check_disc exit 1 历史欠账）、C11/C7；台账 F24/F29/F23/F35。
''',
}

# preconditions & backups
old={}
for k,p in FILES.items():
    b=open(p,'rb').read()
    assert cr(b)==EXP_CR[k],(k,cr(b),EXP_CR[k])
    assert b'\x60' not in APPENDS[k].encode(),('backtick in append',k)
    old[k]=b
    fd=os.open('%s/%s.r292_fourpiece.%s.bak'%(B,k,st),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    os.write(fd,b); os.close(fd)
    assert open('%s/%s.r292_fourpiece.%s.bak'%(B,k,st),'rb').read()==b

# append all LF-only
for k,p in FILES.items():
    data=old[k]+APPENDS[k].encode('utf-8')
    assert b'\r' not in APPENDS[k].encode()
    tmp=p+'.tmp_r292'
    with open(tmp,'wb') as f: f.write(data)
    os.replace(tmp,p)

# readback
for k,p in FILES.items():
    b=open(p,'rb').read()
    assert b[:len(old[k])]==old[k],('prefix changed',k)
    assert b.endswith(APPENDS[k].encode()),('append missing',k)
    assert cr(b)==EXP_CR[k],('CR changed',k,cr(b))
    print(k,'CR',cr(b),'sha',sha(b)[:16],'bytes',len(b),'OK')
bd=open(FILES['BOARD'],'rb').read()
print('BOARD lines',len(bd.decode().split(chr(10))))
assert len(bd.decode().split('\n'))<=300
ba=open(D+'/BOARD_ARCHIVE.md','rb').read()
assert cr(ba)==2952
print('BOARD_ARCHIVE CR',cr(ba),'OK')
