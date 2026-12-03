#!/usr/bin/env python3
# R295 four-artifact guarded append. Run only after audit is finalized.
import os, hashlib, time, sys

ROOT="/home/t628/projects/ra2-campaign-forge"
BASE=ROOT+"/lead/next_re_20261117_r14"
LEDGER=ROOT+"/lead/GOAL_THREE_TARGETS_20261018.md"
LOCK=ROOT+"/lead/LEAD_LOCK"
BK=ROOT+"/R17_LEAD_BASELINE"

def rd(p):
    return open(p,'rb').read()

def bak(p,label):
    b=rd(p); dest=f"{BK}/r295_{label}_{int(time.time())}.bak"
    with open(dest,'xb') as f: f.write(b)
    assert hashlib.sha256(rd(dest)).digest()==hashlib.sha256(b).digest(), dest
    return b,dest

def wr(p,b,old,exp_cr,exp_lines=None):
    assert hashlib.sha256(old).digest()==hashlib.sha256(rd(p)).digest(), "changed before write: "+p
    assert old.count(bytes([13]))==exp_cr, "CR old: "+p
    assert b.count(bytes([13]))==exp_cr, "CR new: "+p
    if exp_lines is not None:
        assert len(b.decode('utf-8').splitlines())==exp_lines, "lines: "+p
    tmp=p+".tmp_r295"
    with open(tmp,'wb') as f: f.write(b)
    os.replace(tmp,p)
    got=rd(p)
    assert hashlib.sha256(got).digest()==hashlib.sha256(b).digest(), "readback: "+p
    print("OK",p,"bytes",len(got),"CR",got.count(bytes([13])),"lines",len(got.decode('utf-8').splitlines()))

COMMON=BASE+"/R14_COMMON.md"
BOARD=BASE+"/STATUS_BOARD.md"

common=("## 2.365 （R295）· MultiplayerGameMode +0x28 写侧穷举与 GameMode 五宿主定名\n\n"
"开局问题：R291 已证 GameMode 整数经 0x5d5f30 查表得 MultiplayerGameMode* 存单例 +0x04，元素 +0x28 仅为读侧；本轮追问 +0x28 有无可证静态写站点、另五处 GameMode 字面量宿主是否同源。判据：写类助记符 + [base+0x28] 目的操作数 + base 可证为元素指针；宿主四列取证（函数边界 / ecx 来源 / 查表链 / 调用者）。\n\n"
"结论 A（#1096 hy4flash-free/exec，30 轮，H2）：全语料 +0x28 写类 2385（非栈基址 367）、读源 3628、cmp 97、lea 1203；0x5d5f30 函数体 0x5d5f30..0x5d5ff8 内 +0x28 写 0，0x5d5e10 内 +0x28 访问 0。容器 0xabfda0 的 Items=0xabfda4/Count=0xabfdb0/Capacity=0xabfdb4；0x5d5e10 于 0x5d5ec7 a1a4fdab00 / 0x5d5ecc 5b pop ebx / 0x5d5ecd 8b00 取 Items[0] 返回（GetFirstElement），全语料 82 处容器写全落 header，7 槽虚表与 7 个容器操作函数体内非栈 +0x28 写 0。16 个调用者 ecx 最近来源 [0xa8b250]=5、[0xa8b23c]=0、其它=11；调用后 +0x28 写 0。367 条非栈基址写是类型未定上界，裁决限定为无可证写站点，不断言必然无写。\n\n"
"结论 B（#1097 hy4flash-free/exec，27 轮，H2）：五处 GameMode 字面量宿主 0x697f10/0x698f90/0x6990a0/0x6994f0/0x69a3b0 并不同源。仅 0x697f10 带 0x697f24 call 0x5d5e10 + 0x697f29 mov eax,[eax+0x28]，其 ecx 来自外部 ebx=[esp+0x1c]；0x6991b1 宿主 0x6990a0 虽属 this 方法集但无查表链，其数据流 0x6991a0 mov eax,[esi+4] → 0x6991a9 mov ecx,[eax+0x28] → 0x6991bb mov ecx,0x8870c0 → 0x6991c0 call 0x5275c0 写出；另三处均为外部参数/对象字段。H1 的同一单例加同一查表链 nowhere 同时成立。\n\n"
"主会话复算：#1096/#1097 核心断言 22/22 PASS（字节 394828 / 8b4028 / 8b4604 / 8b4828 / b9c0708800 / e8fbe3e8ff；0x83efd0 引用 6、0x83efcf/0x83efd1 引用 0；call 0x5d5f30=16、call 0x5d5e10=15；0x6990a0 体内 248 条无查表链）。insn.tsv 1392706 行、sha 3677ef4c；gamemd.exe sha 73201cc0…f67476。证据 _r295/EVIDENCE_R295.md。审计 #1098 deepseek/audit 结论见同节补订。未取得：+0x28 写站点、五宿主语义类名、367 条非栈写类型归属。\n\n")

ledger=("### §1418 （R295）· MultiplayerGameMode +0x28 写侧未取得与 GameMode 五宿主不同源\n\n"
"审计前结论：#1096 A 卡（hy4flash-free/exec，30/80 轮，cardA.py/cardA.txt）H2(A) 静态无可证 +0x28 写站点，容器 0xabfda0 Items=0xabfda4/Count=0xabfdb0/Capacity=0xabfdb4，0x5d5e10 GetFirstElement，82 处容器写全落 header，7 槽虚表操作函数体内非栈 +0x28 写 0；16 调用者 ecx 来源 [0xa8b250]=5 / [0xa8b23c]=0 / 其它=11。#1097 B 卡（27/80 轮，cardB.py/cardB.txt）H2(B) 五宿主 0x697f10/0x698f90/0x6990a0/0x6994f0/0x69a3b0 不同源，仅 0x697f10 有查表链且 ecx 是外部参数，0x6991b1 走 0x6991bb ecx=0x8870c0 + 0x6991c0 call 0x5275c0 不经 5d5f30。主会话复算 22/22 PASS；证据 _r295/EVIDENCE_R295.md。审计 #1098 50 轮上限，结论以主会话复算为准。\n\n")

lock=("**VV · R295 收口.** +0x28 写侧穷举：#1096（30 轮）H2，可证写站点 0、非栈基址写 367 为未定型上界；容器 0xabfda0 header 82 写与 7 槽函数体 0 写。五宿主定名：#1097（27 轮）H2，0x697f10/0x698f90/0x6990a0/0x6994f0/0x69a3b0 不同源，仅 0x697f10 有查表链但 ecx 外部参数；0x6991b1 走 0x8870c0 + call 0x5275c0。主会话复算 22/22 PASS，insn.tsv 3677ef4c，gamemd.exe 73201cc0；审计 #1098 待回收。未取得：+0x28 写站点、五宿主语义类名、367 条非栈写类型归属。\n\n")

# board archive already done (265 -> 228); append R295 record at end
board=("## R295（2026-12-02）· MultiplayerGameMode +0x28 可证写站点 0（非栈写 367 为未定型上界）+ GameMode 五宿主不同源（仅 0x697f10 有查表链）+ 审计 #1098\n"
"- 开局问题：+0x28 有无可证静态写站点？另五处 GameMode 字面量宿主是否走同一单例/查表链？判据为写类助记符加元素指针可证、宿主四列取证（函数边界/ecx 来源/查表链/调用者）。\n"
"- A 卡 #1096 hy4flash-free/exec 30/80 轮：cardA.py/cardA.txt；全语料 +0x28 写类 2385（非栈 367）、读源 3628、cmp 97、lea 1203；0x5d5f30/0x5d5e10 体内写 0；容器 0xabfda0 Items 0xabfda4/Count 0xabfdb0/Capacity 0xabfdb4，82 处写全落 header、7 槽操作函数体非栈 +0x28 写 0；16 调用者 ecx 最近来源 [0xa8b250]=5/[0xa8b23c]=0/其它=11；裁决 H2（无可证写站点，不断言必然无写）。\n"
"- B 卡 #1097 hy4flash-free/exec 27/80 轮：cardB.py/cardB.txt；五宿主 0x697f10/0x698f90/0x6990a0/0x6994f0/0x69a3b0 不同源；仅 0x697f10 有 call 0x5d5e10 且 ecx 来自外部 ebx=[esp+0x1c]；0x6991b1 走 0x6991bb ecx=0x8870c0 + 0x6991c0 call 0x5275c0 不经查表；裁决 H2。\n"
"- 主会话复算：#1096/#1097 核心断言 22/22 PASS；字节 394828/8b4028/8b4604/8b4828/b9c0708800/e8fbe3e8ff；GameMode 字面量 6、反控 0；call 0x5d5f30=16、0x5d5e10=15；insn.tsv 3677ef4c，gamemd.exe 73201cc0。证据 _r295/EVIDENCE_R295.md。审计 #1098 deepseek/audit 回收中，结论以主会话复算为准。\n"
"- 四件套与归档：R14_COMMON 2.365（CR 1081）、台账 §1418（CR 337）、LEAD_LOCK VV（CR 137）、看板本轮（CR 0）；开BOARD_ARCHIVE 追加最早两段（R288/R289，37 行），看板 265→228，归档 CR 2952 未变；四份 .bak 于 R17_LEAD_BASELINE 以 wx 独占创建并断言旧 sha 与 CR。\n"
"- 下轮待办：继续静态本体——① 对 367 条非栈 +0x28 写按调用图/对象工厂缩小类型归属，优先查 0xabfda0 容器元素构造路径与 7 槽函数直接调用者；② 五宿主语义类名从 RTTI/字面量旁证定名；③ 次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行；④ 台账 F24/F29 正文精度跨家族审计。禁止元审计待办。\n\n")

def main():
    for txt,name in [(common,"common"),(ledger,"ledger"),(lock,"lock"),(board,"board")]:
        assert bytes([96]) not in txt.encode('utf-8'), "backtick in new text: "+name
    bc,bcp=bak(COMMON,"R14_COMMON"); bl,blp=bak(LEDGER,"GOAL_THREE_TARGETS"); bk,bkp=bak(LOCK,"LEAD_LOCK"); bb,bbp=bak(BOARD,"STATUS_BOARD")
    nc=bc+common.encode('utf-8'); nl=bl+ledger.encode('utf-8'); nk=bk+lock.encode('utf-8'); nb=bb+board.encode('utf-8')
    wr(COMMON,nc,bc,1081)
    wr(LEDGER,nl,bl,337)
    wr(LOCK,nk,bk,137)
    wr(BOARD,nb,bb,0,228+len(board.splitlines()))
    print("FOUR_ARTIFACTS_OK")

if __name__=="__main__": main()
