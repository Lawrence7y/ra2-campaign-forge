#!/usr/bin/env python3
"""R295 guarded board archive + four-piece append. wx backups + sha/CR assertions."""
import os,hashlib,time,sys

ROOT="/home/t628/projects/ra2-campaign-forge"
BASE=ROOT+"/lead/next_re_20261117_r14"
COMMON=BASE+"/R14_COMMON.md"
LEDGER=ROOT+"/lead/GOAL_THREE_TARGETS_20261018.md"
LOCK=ROOT+"/lead/LEAD_LOCK"
BOARD=BASE+"/STATUS_BOARD.md"
ARCH=BASE+"/BOARD_ARCHIVE.md"
BK=ROOT+"/R17_LEAD_BASELINE"
STAMP=time.strftime("%Y%m%dT%H%M%S")

def rd(p): return open(p,'rb').read()
def sha(b): return hashlib.sha256(b).hexdigest()
def bak(p,label):
    b=rd(p); dest=f"{BK}/{STAMP}_R295LEAD_{label}_{sha(b)[:10]}.bak"
    with open(dest,'xb') as f: f.write(b)
    assert sha(rd(dest))==sha(b),dest
    print("BAK",dest)
    return b,dest
def wr(p,new,old,exp_cr,exp_lines=None):
    cur=rd(p)
    assert sha(cur)==sha(old),"changed before write: "+p
    assert old.count(b"\r")==exp_cr,"old CR: "+p
    assert new.count(b"\r")==exp_cr,"new CR: "+p
    if exp_lines is not None:
        assert len(new.decode('utf-8').splitlines())==exp_lines,"lines: "+p
    tmp=p+".tmp_r295lead"
    with open(tmp,'wb') as f: f.write(new)
    os.replace(tmp,p)
    got=rd(p); assert sha(got)==sha(new),"readback: "+p
    print("WR",p,"CR",got.count(b"\r"),"lines",len(got.decode('utf-8').splitlines()),"sha",sha(got)[:12])

common=("## 2.437 （R295）· Game Init 宿主定性与 Initializer 六分支同构\n\n"
"开局问题：0x52caf6 的 call 0x5d7ce0 是模式表注册总入口还是一次性初始化钩子；0x5d7ce0 的六条 vptr 分支是否同构。判据：宿主语言字符串/入边/全局写形态，以及六分支 push 标签与三-call 实参序列。\n\n"
"结论 A（#1376 hy4flash-free/exec，31/80 轮，H2）：宿主 0x52c9c4..0x52cb4c 101 条指令、尾声 add esp,0x2f30、末 ret 0x52cb4c（c3）；0x52caf6 字节 e8e5b10a00 = call 0x5d7ce0，TSV/PE 一致。push 0x825d08（Init Commands\\n）与 push 0x825cf0（Game Init Completed.\\n）分别作 2 次 call 0x4068e0 实参。call/jmp 入边 0x52c9c4=0、0x52caf6=0、0x5d7ce0=1（唯一 0x52caf6）；全分支口径下 0x52c963 jne 0x52c9c4 存在，故限定为零 call/jmp 入边。mode 数组循环 0x52ca99..0x52cac1、步进 0x70、上界 0xa8d5a8、8 次迭代；全局写 7 条/7 VA。正控 4 例负控 2 例 PASS。H2 成立，H1 排除。\n\n"
"结论 B（#1377 hy4flash-free/exec，21/80 轮，H1）：0x5d7ce0 CFG=线性=89 条（0x5d7ce0..0x5d7e49），入口 83ec1c、末 ret 0x5d7e49；0x5d7cd6 是上函数 ret。六 store 0x5d7d45/6c/98/c4/f0/0x5d7e1c 依次写 0x7eeebc/b0/a4/98/8c/80，PE 字节 c7442410bcee7e00 等六串逐字节一致；symbols.json 六 imm 命中 Initializer 子类 Battle/ManBattle/Siege/UnholyAlliance/FreeForAll/MPCooperative，store 顺序为枚举逆序。六 push 标签 0x830c00/0x830bf4/0x830bec/0x830be4/0x830bd8/0x830bcc 全部存在（Battle 至 Cooperative）；所谓 0x7eeebc 无标签是卡面口径误植。六分支共享 push 标签、lea ecx,[esp+0xc]、call 0x7b4630、lea edx,[esp+off]/lea ecx,[esp+8]、call 0x5d7590、call 0x7b46f0 序列，仅 off 递增 0x10..0x20。0x7b4630 41 条 = 字符串构造薄壳（ret 4、call 0x7c8e17 分配、rep movsd/movsb）；0x7b46f0 11 条 = 析构薄壳（call 0x7c8b3d 释放、mov [esi],0）。反控 20+20 caller 形态同类 PASS。H1 成立。\n\n"
"主会话复算：lead_recalc_A 13/13、lead_recalc_B 23/24（1 项为卡面 5 标签预期错误，实测 6）、lead_followup 9/9；合计 45 PASS/1 脚本口径假 FAIL。审计 #1378 deepseek/audit 35/50 轮 [OVERTIME 10.7 分]，A 组 5/5 PASS、B 组 2 条 REFUTED 均为卡面锚点错误，三项附加提醒全部由主会话复算采纳。insn.tsv 1392706 行 sha 3677ef4c，gamemd.exe sha 73201cc0。证据 _r295/r295lead/EVIDENCE_R295LEAD.md；门禁 exit 1、2 FAIL（C16 348/350、C16b 22），C19/C20 绿、V657 未回退。未取得：运行期对象身份、六 Initializer 逆序注册语义、0x7b4630 实参分配器返回值归属，留 win-main。\n\n")

ledger=("### §1490 （R295）· Game Init 宿主零 call/jmp 入边与 Initializer 六分支同构\n\n"
"审计后结论：#1376 A 卡（hy4flash-free/exec，31/80 轮，card R295A）H2：宿主 0x52c9c4..0x52cb4c 打印 Init Commands / Game Init Completed 并 8 次初始化 mode 数组，call/jmp 入边 0、0x5d7ce0 唯一来源 0x52caf6，全分支口径存在 0x52c963 jne 回边故限定措辞。#1377 B 卡（21/80 轮，card R295B）H1：六 vptr store 0x7eeebc/b0/a4/98/8c/80 与六 push 标签一一对应，0x7b4630/0x7b46f0 为字符串构造/析构薄壳，分支仅槽位递增。主会话复算 45 PASS/1 卡面口径假 FAIL；审计 #1378 35/50 轮 [OVERTIME]，两项 REFUTED 均为卡面锚点错。证据 _r295/r295lead/EVIDENCE_R295LEAD.md。\n\n")

lock=("**TT · R295 收口.** Game Init 宿主：#1376（31 轮）H2，0x52c9c4 打印 Game Init Completed、call/jmp 入边 0、mode 数组 8 次迭代，0x5d7ce0 唯一静态调用点 0x52caf6（e8e5b10a00）；全分支口径 0x52c963 jne 回边，措辞限定为零 call/jmp 入边。Initializer 六分支：#1377（21 轮）H1，六 store 0x7eeebc/b0/a4/98/8c/80 降序对应 Battle→Cooperative，六 push 标签齐全，0x7b4630 构造薄壳/0x7b46f0 析构薄壳；审计 #1378 35 轮 [OVERTIME] 两项 REFUTED 均卡面锚点错。主会话 45 PASS/1 假 FAIL，insn.tsv 3677ef4c、gamemd.exe 73201cc0。未取得：运行期对象身份、逆序注册语义，留 win-main。\n\n")

board=("## 第 295 轮 · R295LEAD Game Init 宿主定性 + Initializer 六分支同构\n"
"- 开局问题：0x52caf6 的 call 0x5d7ce0 是模式表注册总入口还是一次性初始化钩子；0x5d7ce0 六条 vptr 分支是否同构。判据：宿主字符串/入边/全局写形态，六分支 push 标签与三-call 实参。\n"
"- A 卡 #1376 hy4flash-free/exec 31/80 轮：H2；宿主 0x52c9c4..0x52cb4c 101 指令、末 ret 0x52cb4c，Init Commands/Game Init Completed 两串，call/jmp 入边 0/0/1（0x5d7ce0 唯一来自 0x52caf6），mode 数组 8 次迭代；0x52c963 jne 回边 ⇒ 措辞限定零 call/jmp 入边。\n"
"- B 卡 #1377 hy4flash-free/exec 21/80 轮：H1；六 store 0x7eeebc/b0/a4/98/8c/80 与六 push 标签 Battle..Cooperative 一一对应，卡面 0x7eeebc 无标签系口径误植；0x7b4630 41 条构造薄壳、0x7b46f0 11 条析构薄壳，反控 20+20 PASS。\n"
"- 审计 #1378 deepseek/audit 35/50 轮 [OVERTIME 10.7 分]：A 5/5 PASS、B 2 REFUTED 均卡面锚点错；三项提醒（jne 回边、逆序注册、产物重写快照）主会话复算采纳。主会话 45 PASS/1 卡面假 FAIL，insn.tsv 3677ef4c、gamemd.exe 73201cc0。\n"
"- 门禁 exit 1、2 FAIL（C16 348/350、C16b 22，新增 2.437 结构性递增），C19/C20 绿、FACT_INDEX V657 三路一致未回退。四件套 2.437/§1490/TT/看板 295 轮；备份 wx 独占 + 旧 sha/CR 断言。证据 _r295/r295lead/EVIDENCE_R295LEAD.md。\n"
"- 下轮待办：静态本体继续——① 沿 mode 数组 8 次迭代逐项定名并追 0x5d7ce0 六分支逆序注册语义（仅静态字节/insn.tsv）；② 对 0x7c8e17 分配器与 0x7c8b3d 释放器做函数体/调用者界面对照；③ 次优先门禁 C16 两节找自然真实行、C11 十二永不 FAIL id 现态复测；④ 台账 F24/F29 正文精度跨家族审计，F23/F35 grade 裁定。运行期对象身份/分配器返回值留 win-main；禁止元审计待办。\n\n")

def main():
    for txt,name in [(common,"common"),(ledger,"ledger"),(lock,"lock"),(board,"board")]:
        assert bytes([96]) not in txt.encode('utf-8'),"backtick in "+name
    bc,_=bak(COMMON,"R14_COMMON"); bl,_=bak(LEDGER,"LEDGER"); bk,_=bak(LOCK,"LEAD_LOCK")
    bb,_=bak(BOARD,"BOARD"); ba,_=bak(ARCH,"ARCHIVE")
    # archive 2 oldest sections from board (split at '## ' boundaries after preamble)
    btxt=bb.decode('utf-8')
    idxs=[i for i,l in enumerate(btxt.splitlines(True)) if l.startswith('## ')]
    assert len(idxs)>=3, "not enough board sections"
    lines=btxt.splitlines(True)
    cut=idxs[2]  # first two full sections -> archive
    moved=''.join(lines[:cut]); remain=''.join(lines[cut:])
    assert moved.startswith('## '), "unexpected preamble in moved block"
    nnew=ba+moved.encode('utf-8')
    wr(ARCH,nnew,ba,2952)
    wr(BOARD,remain.encode('utf-8')+board.encode('utf-8'),bb,0,len(remain.splitlines())+len(board.splitlines()))
    wr(COMMON,bc+common.encode('utf-8'),bc,1081)
    wr(LEDGER,bl+ledger.encode('utf-8'),bl,337)
    wr(LOCK,bk+lock.encode('utf-8'),bk,137)
    print("FOUR_ARTIFACTS_OK")

if __name__=="__main__": main()
