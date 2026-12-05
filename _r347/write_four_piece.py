#!/usr/bin/env python3
import os, hashlib, time

ROOT='/home/t628/projects/ra2-campaign-forge'
STAMP=time.strftime('%Y%m%dT%H%M%S')
FILES={
 'COMMON':(ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md',1081),
 'LEDGER':(ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
 'LOCK':(ROOT+'/lead/LEAD_LOCK',137),
 'BOARD':(ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md',0),
}

def sha(b): return hashlib.sha256(b).hexdigest()

def read_assert(path,exp_cr):
    b=open(path,'rb').read()
    cr=b.count(b'\r')
    assert cr==exp_cr,(path,cr,exp_cr)
    return b

def wx_backup(tag,path,b):
    p=ROOT+'/R17_LEAD_BASELINE/20261205T'+STAMP+'_R347_'+tag+'_wx.bak'
    assert not os.path.exists(p),p
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return p,sha(b)

COMMON_APPEND='\n\n## 2.634\n- R347 static: the two direct call helpers reached from the 0x7c946e..0x7c94bb caller body are ret-bounded critical-section helpers, not allocator wrappers. 0x7cd9f5..0x7cda55 is 37 rows with IAT 0x7e11f4 InitializeCriticalSection hint 426 at 0x7cda32 and 0x7e11e8 EnterCriticalSection hint 102 at 0x7cda4d; 0x7cda56..0x7cda6a is 7 rows with IAT 0x7e11ec LeaveCriticalSection hint 449 at 0x7cda63. Both have zero references to 0xb78b88, 0xb78b90 and 0xb78b98 and zero vtable-like immediate writes. Entry edges: 55 into 0x7cd9f5 and 71 into 0x7cda56.\n- R347 branch: 0x7c947a ja 0x7c949d is runtime-dependent. The flag-setting instruction is 0x7c9473 cmp esi, dword ptr [0x87c584]; the static dword raw f8030000 is 0x3f8, but esi is loaded at 0x7c946f from [esp+8], so CF and ZF cannot be fixed. Fallthrough 0x7c947c..0x7c949c has three E8 calls including 0x7c9484 call 0x7cfb13; branch 0x7c949d..0x7c94bb has one IAT call 0x7c94b3 HeapAlloc slot 0x7e1278. H3.\n- Lead recompute _r347/lead/lead_recompute.txt: 51 of 51 assertions PASS, ALL_LEAD_ASSERTIONS_PASS=True. Evidence _r347/EVIDENCE_R347.md. Free HY4 tasks 2133 used 21 turns and 2134 used 28 turns, both requested 80, succeeded, no OVERTIME.\n'

LEDGER_APPEND='''

## §1681
- R347 Q1 H2 qualified: 0x7cd9f5 and 0x7cda56 are independent ret-bounded critical-section state helpers reached from 0x7c947e and 0x7c948d in the 0x7c946e..0x7c94bb caller body. The first initializes and enters (0x7e11f4 InitializeCriticalSection, 0x7e11e8 EnterCriticalSection) and indexes 0x87c2a8 by argument; the second leaves (0x7e11ec LeaveCriticalSection). Neither writes 0xb78b88/90/98 nor a vtable immediate; neither is an allocator or format helper by imported API.
- R347 Q2 H3: 0x7c947a ja 0x7c949d cannot be statically resolved because 0x7c9473 compares runtime esi against static dword 0x3f8 at 0x87c584; the immediately preceding instruction 0x7c9479 push edi does not set flags. The 0x7cfb13 path is fallthrough and the HeapAlloc path is the branch target, but neither is uniquely selected.
- Anchors: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, 0 parse failures; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; 0x7c9473 3b3584c58700, 0x7c947a 7721, 0x7cda32 ff15f4117e00, 0x7cda4d ff15e8117e00, 0x7cda63 ff15ec117e00, 0x7c94b3 ff1578127e00.
'''

LOCK_APPEND='''

## YN · R17 第 347 轮（2026-12-05）· 临界区 helper 角色与 ja 分支运行时依赖收口
- 问题：0x7c947e 与 0x7c948d 的两个调用目标是否为独立 ret 有界 helper，其 IAT 与跟踪全局引用能否区分分配器/格式/状态角色；0x7c947a ja 能否由 0x87c584 静态值唯一决定路径。区分观察：ret 边界、导入表解析、比较左操作数是否为运行时寄存器。
- 裁定 Q1 H2（限定）：0x7cd9f5..0x7cda55 共 37 行，含 0x7e11f4 InitializeCriticalSection 与 0x7e11e8 EnterCriticalSection，是按 0x87c2a8 索引的初始化并进入临界区状态 helper；0x7cda56..0x7cda6a 共 7 行，含 0x7e11ec LeaveCriticalSection，是配对的释放 helper。两体对 0xb78b88/0xb78b90/0xb78b98 引用与 vtable 立即数写入全 0，入口 E8 边分别 55 与 71，均非分配器或格式 helper。
- 裁定 Q2 H3：0x7c9473 cmp esi, dword ptr [0x87c584] 中 0x87c584 静态 dword 为 f8030000 即 0x3f8，但 esi 来自 0x7c946f 的运行时栈参数；紧邻 ja 的 0x7c9479 是 push edi 不设置标志。fallthrough 0x7c947c..0x7c949c 含三 E8 与 0x7c9484 call 0x7cfb13，branch 0x7c949d..0x7c94bb 含 0x7c94b3 HeapAlloc，静态不能唯一选路。
- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。0x7c9473/3b3584c58700、0x7c947a/7721、0x7cda32/ff15f4117e00、0x7cda4d/ff15e8117e00、0x7cda63/ff15ec117e00、0x7c94b3/ff1578127e00。
- 调度与复算：免费 HY4 任务 2133 申请 80 轮实际 21 轮、2134 申请 80 轮实际 28 轮，均成功无 OVERTIME；主会话 _r347/lead_recompute.txt 51/51 PASS，规则 D 独立复算与两卡结论一致。
- 卫生：无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r347/EVIDENCE_R347.md。
'''

BOARD_APPEND='''

## R347 · 2026-12-05 · 临界区 helper 角色与 ja 分支运行时依赖
- Q1 H2：0x7cd9f5..0x7cda55 37 行，InitializeCriticalSection 与 EnterCriticalSection；0x7cda56..0x7cda6a 7 行，LeaveCriticalSection。两体跟踪全局与 vtable 写全 0，入口边 55/71。
- Q2 H3：0x7c9473 cmp esi 对 0x87c584 静态 0x3f8，esi 是运行时参数，ja 不能静态选路；fallthrough 走 0x7cfb13，branch 走 HeapAlloc。
- 复算：_r347/lead_recompute.txt 51/51 PASS；免费 HY4 2133/2134 用 21/28 轮，无 OVERTIME；证据 _r347/EVIDENCE_R347.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。
'''

def append_once(tag,text):
    path,exp_cr=FILES[tag]
    b=read_assert(path,exp_cr)
    bak,oldsha=wx_backup(tag,path,b)
    nb=b+text.encode('utf-8')
    assert nb.count(b'\r')==exp_cr,(tag,'CR changed',nb.count(b'\r'))
    fd=os.open(path,os.O_WRONLY|os.O_TRUNC)
    with os.fdopen(fd,'wb') as f: f.write(nb)
    rb=read_assert(path,exp_cr)
    assert rb==nb,(tag,'readback mismatch')
    print(tag,'old',len(b),oldsha[:12],'new',len(rb),sha(rb)[:12],'cr',rb.count(b'\r'),'backup',os.path.basename(bak))

append_once('COMMON',COMMON_APPEND)
append_once('LEDGER',LEDGER_APPEND)
append_once('LOCK',LOCK_APPEND)
append_once('BOARD',BOARD_APPEND)

# final board line count
bb=open(FILES['BOARD'][0],'rb').read()
print('BOARD_LINES',bb.count(b'\n'))
assert bb.count(b'\n')<=300
print('FOUR_PIECE_WRITE_OK')
