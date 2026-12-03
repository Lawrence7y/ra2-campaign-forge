#!/usr/bin/env python3
import os, hashlib, datetime, json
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
    bak=os.path.join(BASE,stamp+'_'+key+'_R293CE.bak')
    with open(bak,'xb') as f: f.write(old)
    assert read(bak)==old
    new=old+text.encode('utf-8')
    assert new.count(b'\r')==expect_cr, (key,'new CR',new.count(b'\r'))
    with open(path,'wb') as f: f.write(new)
    back=read(path)
    assert back==new and back.startswith(old) and back.count(b'\r')==expect_cr
    return {'key':key,'bak':bak,'old_sha':sha(old),'new_sha':sha(back),'cr':back.count(b'\r'),'bytes':len(back)}
r14='''
## 2.426 · R293CC/CE 0x5d7590 入参 EDX 构造物 vptr 链与 0x7eee74 槽位清查

- 问题：0x5d7590 的六个直接 E8 调用者传入的 EDX 是否为已构造、具有可恢复 vptr 的对象；区分观察为规一化 ESP 槽位上 vptr 常量写与调用点 EDX lea 槽位的相等性。
- 实测 H1：六个调用点全在函数 0x5d7d3c..0x5d7e4a。六对 vptr 写与 EDX lea 槽位完全匹配：0x5d7d45 c7442410bcee7e00/0x7eeebc → 0x5d7d52 lea [esp+0xc] → call 0x5d7d5a；0x5d7d6c 0x7eeeb0 → [esp+0x10] → 0x5d7d86；0x5d7d98 0x7eeea4 → [esp+0x14] → 0x5d7db2；0x5d7dc4 0x7eee98 → [esp+0x18] → 0x5d7dde；0x5d7df0 0x7eee8c → [esp+0x1c] → 0x5d7e0a；0x5d7e1c 0x7eee80 → [esp+0x20] → 0x5d7e36。symbols.json 分别属于 VMultiplayerBattle/ManBattle/Siege/UnholyAlliance/FreeForAll/MPCooperative 的 Initializer。前置调用 0x7b4630 在 0x7b468b 为 c20400 ret 4，与 0x5d7d3c push 相消，ESP 规一化有效。这把上轮 H2 PARAMETER 收紧为已构造物，但不证运行期分派目标。
- 独立问 Q2 H2：0x7eee74 为 InitializerBase@MultiplayerGameMode vtable，2 槽（0x5d7fd0/0x4c9150）；.text 原始 imm32 扫描得 9 处 vptr 存储（0x5d7582/0x5d7cd0/0x5d7fd9/0x5d7ff9/0x5d8019/0x5d8039/0x5d8059/0x5d8079/0x5d8099）；全 .text disasm_lite 扫描对两个 vfunc 的 E8/E9 直接入边均 0，.rdata 中 dword 0x7eee74 出现 0；函数 0x5d7589..0x5d7cc8 内间接槽调用仅 0x5d79d0 ff5204、0x5d7b16 ff5008、0x5d7bcc ff5208，无静态绑定。正控 0x5d7582 c70074ee7e00 检测到，负控 0x7eee78 零命中。运行期 vptr 值与目标留 win-main。
- 子代理：free 1336 卡 A 以 esp+8（ECX）为检查槽，交付 H2 但 h1_writes 空，主会话独立 ESP 跟踪改为 EDX 槽后判 H1，卡 A 原始 vptr 写数据可复算一致；free 1337 卡 B 交付 H2，9 处 vptr 存储与零直接入边经主会话复算确认。规则 D 全通过，未启动 gamemd.exe，无整段 detail 扫描。证据 _r293/r293ce/EVIDENCE_R293CE.md。
'''
led='''
## §1479 · R293CC/CE 0x5d7590 入参 EDX 构造物 vptr 链与 0x7eee74 槽位清查

- 上轮留下问题：六个 0x5d7590 调用者传入的 EDX 对象是否可静态追溯到构造点。本轮规一化 ESP 跟踪完成 H1：六对 vptr 写与 EDX lea 槽位全部相等，分别对应六种 MultiplayerGameMode Initializer 子类，且 0x7b4630 为 ret 4 使栈计算成立。此前的 H2 PARAMETER 只能说明来自调用者，现在进一步确认其已被构造且 vptr 已知。
- 另一问 Q2 结果为只有 vptr 存储与符号元数据：0x7eee74 有九处 vptr 存储、两个 vfunc 零直接 E8/E9 入边、.rdata 零 dword 命中，相关函数三处间接槽调用无静态绑定，运行期目标留 win-main。证据 _r293/r293ce/EVIDENCE_R293CE.md。
'''
lock='''

**BB · R293CC/CE 收口.** 静态本体两问：① 0x5d7590 六个 E8 调用点均在 0x5d7d3c..0x5d7e4a，六对 vptr 写与 EDX lea 槽位完全匹配（0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80），分属六种 MultiplayerGameMode Initializer，0x7b4630 ret 4 使栈计算成立，上轮 H2 PARAMETER 收紧为已构造物；② 0x7eee74 九处 vptr 存储、两 vfunc 零直接入边、.rdata 零命中，相关函数三处间接槽调用无静态绑定，只有 vptr 存储与符号元数据。运行期 vptr 值与目标留 win-main。free 1336 H2 卡面按 ECX 槽检查由主会话订正为 H1；free 1337 H2 与九处存储经主会话复算确认。证据 _r293/r293ce/EVIDENCE_R293CE.md。
'''
board='''## R293CC/CE · 0x5d7590 入参 EDX 构造物 vptr 链
- 问题一 H1：六个 0x5d7590 调用点均在 0x5d7d3c..0x5d7e4a；六对 vptr 写 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 与 EDX lea 槽位完全相等，分属六种 Initializer；0x7b4630 为 ret 4 使栈规一化成立。
- 问题二 H2：0x7eee74 九处 vptr 存储、两 vfunc 零直接入边、.rdata 零命中，相关函数三处间接槽调用无静态绑定，运行期目标留 win-main。
- 子代理：free 1336（卡 A，ECX 槽口径 H2 由主会话按 EDX 槽订正为 H1）、free 1337（卡 B，H2 与九处存储经复算确认）；规则 D 全通过。
- 控制：正控 0x5d7d45/0x5d7582 命中，负控 0x5d7d4d/0x7eee78 零；CR 1081/337/137/0/2952 全绿，未启动游戏。
- 证据：_r293/r293ce/EVIDENCE_R293CE.md。
'''
assert read(FILES['STATUS_BOARD']).count(b'\n')==256
res=[]
res.append(append('R14_COMMON',r14,1081))
res.append(append('LEDGER',led,337))
res.append(append('LEAD_LOCK',lock,137))
res.append(append('STATUS_BOARD',board,0))
print(json.dumps({'ok':True,'writes':res,'board_lines':read(FILES['STATUS_BOARD']).count(b'\n')},ensure_ascii=False,indent=2))
