#!/usr/bin/env python3
import os,hashlib,datetime,json,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
FILES={
 'R14_COMMON':ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',
 'LEDGER':ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',
 'LEAD_LOCK':ROOT+'/lead/LEAD_LOCK',
 'STATUS_BOARD':ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',
}
BASE=ROOT+'/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
def read(p): return open(p,'rb').read()
def append(key,text,expect_cr):
    path=FILES[key]; old=read(path)
    assert old.count(b'\r')==expect_cr, (key,'old CR',old.count(b'\r'))
    bak=os.path.join(BASE,stamp+'_'+key+'_R293CF.bak')
    with open(bak,'xb') as f: f.write(old)
    assert read(bak)==old
    new=old+text.encode('utf-8')
    assert new.count(b'\r')==expect_cr, (key,'new CR',new.count(b'\r'))
    with open(path,'wb') as f: f.write(new)
    back=read(path)
    assert back==new and back.startswith(old) and back.count(b'\r')==expect_cr
    return {'key':key,'bak':os.path.basename(bak),'old_sha':sha(old),'new_sha':sha(back),'cr':back.count(b'\r'),'bytes':len(back)}
r14='''
## 2.427 · R293CF/CG/CH 六种 Initializer 子类虚表槽布局与 0x5d7590 saved EDX 链

- 问题一 H1：上轮六种 Initializer 子类对象的 vptr 写 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 是否真虚表且槽布局可复算。实测六址均在 .rdata，各恰好 2 个连续 .text 指针，第三 dword 非 .text；12 槽与 symbols.json vfuncs 逐项相等，TD+8 名称分别 .?AV?$Initializer@V{MultiplayerBattle,MultiplayerManBattle,MultiplayerSiege,UnholyAlliance,FreeForAll,MPCooperative}@@@MultiplayerGameMode@@，COL+12 等于各自 TD。槽对：0x7eeebc 0x5d7ff0/0x5d8170；0x7eeeb0 0x5d8010/0x5d81b0；0x7eeea4 0x5d8030/0x5d81f0；0x7eee98 0x5d8050/0x5d8230；0x7eee8c 0x5d8070/0x5d8270；0x7eee80 0x5d8090/0x5d82b0；全部解码为合法指令起点。0x7eee8c 确认 FreeForAll 非笔误；负控 0x7eee7c/0x7eee78 零匹配。
- 问题二 H2：0x5d7590 的 0x5d759a 8954246c 保存入口 EDX 至归一化槽 -176，全窗唯一同槽写即该指令；0x5d7655 8b74246c 字面同 disp 读实为不同归一化槽（-204 或 -184），三条间接调用 0x5d79d0 ff5204、0x5d7b16 ff5008、0x5d7bcc ff5208 的基址链分别来自 [esp+0x78] 对象、0xabfda8/0xabfda0 全局，均不连到 saved EDX 槽，故运行期 vptr 分派链静态不成立。
- 跨家族审计 task 1342 八项 C1/C2/C3/C5/C6/C7/C8 PASS，C4 FAIL 报 convention-correct 模型下三处 lea ecx,[esp+0x68] 也落槽 -176；主会话逐字节复算 0x5d7880..0x5d78d0 确认 0x5d7898/0x5d78a8/0x5d78b6 均为字符串构造实参地址运算（callee 0x7b4630/0x7b51d0/0x7b46f0），非写、非 vptr 装载、非间接调用，C4 FAIL 作为 lea/write 口径差异订正，唯一写与 H2 维持。free 1340 实跑 9 轮、free 1341 实跑 11 轮；audit 1342 超 13 分钟未自然回收，结果文件已完整，记 OVERTIME。证据 _r293/r293cf/EVIDENCE_R293CF.md。
'''
led='''
## §1480 · R293CF/CG/CH 六种 Initializer 虚表槽布局与 saved EDX 链

- 承接 §1479 六对象构造链，本轮静态闭合其 vptr 所指表的字节布局：六表各 2 槽，槽值与 symbols.json vfuncs 全等，TD 名与类一一对应，0x7eee8c 为 FreeForAll 已确认；12 槽均 .text 合法指令边界。正负控通过。
- 另一独立问对 0x5d7590 保存 EDX 的后续使用作全窗归一化跟踪：唯一写 0x5d759a，三条间接调用基址链不连该槽，判 H2；审计 C4 FAIL 经主会话按 lea 地址运算与写操作分类订正后维持。运行期 vptr 值、间接调用目标与 win-main 动态分派仍不可由静态证明。证据 _r293/r293cf/EVIDENCE_R293CF.md。
'''
lock='''

**CC · R293CF/CG/CH 收口.** 静态本体两问：① 六种 Initializer 子类 vptr 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 均为真实 .rdata 虚表，各 2 槽与 symbols.json/RTTI 完全匹配，0x7eee8c 确认 FreeForAll。② 0x5d7590 的 0x5d759a saved EDX 归一化槽 -176 全窗唯一写，三条间接调用无数据流相连，H2 维持；审计 1342 C4 FAIL 经逐字节复算为 lea 实参口径差异订正。free 1340 实跑 9 轮、1341 实跑 11 轮，audit 1342 超 13 分钟记 OVERTIME。证据 _r293/r293cf/EVIDENCE_R293CF.md。
'''
board='''## R293CF/CG/CH · 六 Initializer 虚表槽布局 + saved EDX 链
- 问题一 H1：0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 六表各 2 槽，PE 槽值与 symbols.json vfuncs 全等，TD 名一一对应，12 槽 .text 合法；0x7eee8c 为 FreeForAll，负控 0x7eee7c/0x7eee78 零。
- 问题二 H2：0x5d759a 8954246c saved EDX 槽 -176 全窗唯一写；0x5d7655 字面同 disp 读不同槽；0x5d79d0/0x5d7b16/0x5d7bcc 三间接调用无链到 saved EDX。
- 审计 1342：C1/C2/C3/C5/C6/C7/C8 PASS，C4 FAIL 经主会话按 lea 实参非写订正，结论维持。free 1340 实跑9轮、1341 实跑11轮，audit 1342 超13分钟 OVERTIME。
- 控制：正控 0x7eee74 六表符号/TD 全匹配、三间接调用字节命中；负控 0x7eee7c/0x7eee78、r16、0x7fffffff 零。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。
- 证据：_r293/r293cf/EVIDENCE_R293CF.md。
'''
assert read(FILES['STATUS_BOARD']).count(b'\n')==251, read(FILES['STATUS_BOARD']).count(b'\n')
res=[]
res.append(append('R14_COMMON',r14,1081))
res.append(append('LEDGER',led,337))
res.append(append('LEAD_LOCK',lock,137))
res.append(append('STATUS_BOARD',board,0))
print(json.dumps({'ok':True,'writes':res,'board_lines':read(FILES['STATUS_BOARD']).count(b'\n')},ensure_ascii=False,indent=2))
