#!/usr/bin/env python3
import os,hashlib,datetime,json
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
    bak=os.path.join(BASE,stamp+'_'+key+'_R293CF_ERRATUM.bak')
    with open(bak,'xb') as f: f.write(old)
    assert read(bak)==old
    new=old+text.encode('utf-8')
    assert new.count(b'\r')==expect_cr, (key,'new CR',new.count(b'\r'))
    with open(path,'wb') as f: f.write(new)
    back=read(path)
    assert back==new and back.startswith(old) and back.count(b'\r')==expect_cr
    return {'key':key,'bak':os.path.basename(bak),'old_sha':sha(old),'new_sha':sha(back),'cr':back.count(b'\r'),'bytes':len(back)}
r14='''
## 2.428 · R293CF 订正：闭式 ESP 模型下 saved EDX 喂养 0x5d79d0 间接调用（Q2 改判 H1）

- 初始 free 1341 卡 B 报 H2，但其 ESP 模型只给 0x7b4630 记 ret 4，其余直接/间接 callee 不记弹栈，落到函数末尾 delta 为 -212 而非 0，故模型不闭合。deepseek 1342 最终审计（41 轮/16.0 分，OVERTIME）用控制流工作表按直接 callee 实际 ret 形态弹栈（30/30 同形，0x4739f0/0x473c50/0x7b4630 均以 c20400 ret 4），并对三处间接调用按闭合条件反解弹栈量，得唯一解 24/8/8，恰等于各自压栈数 6/2/2 的 4 倍；末态 delta 0、循环头 0x5d7659 与回边 0x5d7c7a 同为 -292。
- 该闭式模型下 0x5d759a 8954246c 写槽 -176，0x5d79b5 8b4c2478 读同槽 -176，其间无同槽写；0x5d79be 8b11 mov edx,[ecx] 后 0x5d79d0 ff5204 call [edx+4] 构成从保存 EDX 到间接分派基址的完整数据流，Q2 由 H2 改判 H1（仅此一处；0x5d7b16/0x5d7bcc 仍绑全局 0xabfda0，不连 saved EDX）。0x5d7655 仍非 saved 槽，但正确规一化值为 delta -292/槽 -184，旧卡 -312/-204 作废。审计最终报告 C1/C2/C3/C4/C7/C8 PASS，C5/C6 FAIL（均为卡 B 模型口径错，非审计错）。证据 _r293/r293cf/EVIDENCE_R293CF.md、_r293/r293cf/audit/audit.txt、_r293/r293cf/audit/r293_final.py。
'''
led='''
## §1481 · R293CF 订正：Q2 H2 改判 H1（闭式 ESP 与 saved EDX 分派链）

- 初次四件套按 free 1341 卡 B 的 H2 落盘；deepseek 1342 最终审计回收后（41 轮/16.0 分 OVERTIME）主会话复算其闭式 ESP 模型：delta@ret=0、间接弹栈唯一解 24/8/8 与压栈数 6/2/2 一致、循环平衡。0x5d759a 写槽 -176 与 0x5d79b5 读槽 -176 同槽且中间无写，接 0x5d79be 与 0x5d79d0 call [edx+4]。故 0x5d79d0 处 Q2 改判 H1；H2 只在另外两处间接调用成立。0x5d7655 规一化值订正为 -292/-184。证据 _r293/r293cf/EVIDENCE_R293CF.md。
'''
lock='''

**DD · R293CF Q2 订正.** 审计 1342 最终回收（41 轮/16.0 分 OVERTIME）带来闭式 ESP 模型：delta@ret=0、间接弹栈唯一解 24/8/8 与压栈数 6/2/2 一致。0x5d759a 写槽 -176 与 0x5d79b5 读槽 -176 同槽且中间无写，接 0x5d79be/0x5d79d0 ff5204 call [edx+4] 构成 saved EDX 到间接分派基址的数据流，Q2 由 H2 改判 H1（限 0x5d79d0；另两处仍不连）。0x5d7655 规一化值订正为 -292/-184，旧 -312/-204 作废。先前的「审计 C4 FAIL 为 lea 口径」说法作废，以最终审计 C5/C6 FAIL 为准。证据 _r293/r293cf/EVIDENCE_R293CF.md。
'''
board='''## R293CF ERRATUM · Q2 改判 H1 与闭式 ESP 模型
- 最终审计 1342（41 轮/16.0 分 OVERTIME）回收后，主会话复算闭式 ESP：delta@ret=0，间接弹栈唯一解 24/8/8 与压栈数 6/2/2 一致，循环平衡；卡 B 旧模型 delta@ret=-212 不闭合。
- 0x5d759a 8954246c 写槽 -176 与 0x5d79b5 8b4c2478 读同槽 -176，中间无同槽写；0x5d79be 8b11 → 0x5d79d0 ff5204 call [edx+4] 数据流成立，Q2 改判 H1；另两处间接调用仍不连 saved EDX。
- 0x5d7655 规一化值订正 -292/-184，旧 -312/-204 作废；先前「C4 FAIL 为 lea 口径订正」的说法作废，以最终审计 C1/C2/C3/C4/C7/C8 PASS、C5/C6 FAIL 为准。
- 证据：_r293/r293cf/EVIDENCE_R293CF.md、_r293/r293cf/audit/audit.txt、_r293/r293cf/audit/r293_final.py；CR 1081/337/137/0/2952 不变，未启动游戏。
'''
assert read(FILES['STATUS_BOARD']).count(b'\n')==257
res=[]
res.append(append('R14_COMMON',r14,1081))
res.append(append('LEDGER',led,337))
res.append(append('LEAD_LOCK',lock,137))
res.append(append('STATUS_BOARD',board,0))
print(json.dumps({'ok':True,'writes':res,'board_lines':read(FILES['STATUS_BOARD']).count(b'\n')},ensure_ascii=False,indent=2))
