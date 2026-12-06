#!/usr/bin/env python3
"""R296u guarded four-piece append: wx backups, sha/CR assertions, board 77 -> 81 lines."""
import os, hashlib, time

ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14'
COMMON=BASE+'/R14_COMMON.md'
LEDGER=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BOARD=BASE+'/STATUS_BOARD.md'
ARCH=BASE+'/BOARD_ARCHIVE.md'
BK=ROOT+'/R17_LEAD_BASELINE'
STAMP=time.strftime('%Y%m%dT%H%M%S')

def rd(p): return open(p,'rb').read()
def sha(b): return hashlib.sha256(b).hexdigest()
def bak(p,label):
    b=rd(p); dest='%s/%s_R296ULEAD_%s_%s.bak'%(BK,STAMP,label,sha(b)[:10])
    with open(dest,'xb') as f: f.write(b)
    assert sha(rd(dest))==sha(b),dest
    print('BAK',dest); return b
def wr(p,new,old,exp_cr,exp_lines=None):
    cur=rd(p); assert sha(cur)==sha(old),'changed before write: '+p
    assert old.count(b'\r')==exp_cr,'old CR: '+p
    assert new.count(b'\r')==exp_cr,'new CR: '+p
    if exp_lines is not None:
        assert len(new.decode('utf-8').splitlines())==exp_lines,'lines: '+p
    tmp=p+'.tmp_r296ulead'
    with open(tmp,'wb') as f: f.write(new)
    os.replace(tmp,p)
    got=rd(p); assert sha(got)==sha(new),'readback: '+p
    print('WR',p,'CR',got.count(b'\r'),'lines',len(got.decode('utf-8').splitlines()),'sha',sha(got)[:12])

common=("## 2.488 R296u static body: shared bridge 0x7c9442 and allocator-free boundary\n"
"R296u two questions. Q1 bridge 0x7c9442 is not a private helper of thunk 0x7c8e17: exact decoded E8/E9 hits are 0x7c8e1d e820060000 and an additional site 0x7c943a e803000000 whose first argument is literal 0 from the 0x7c9430 to 0x7c9441 body rather than literal 1. The 16-row ret body 0x7c9442 to 0x7c946d calls 0x7c946e and 0x7d06e8 once each, reads [esp+4] three times and [esp+8] once, and loops 0x7c9469 jne 0x7c9449, so H2 shared retry bridge holds. Q2 exact decoded direct caller sets for 0x7c8b3d and 0x7c8e17 are 4498 and 2832 addresses with zero intersection; their ret bodies call 0x7c93e8 and 0x7c9442 respectively with 1/1 versus 2/2 push-pop shape and no direct edge between them, so strict allocator-free pairing is not established statically, H1. Runtime allocation or free success, heap state and object identity stay with win-main. Free executors #1581 16 harness turns 181s no OVERTIME and #1582 18 turns 373s no OVERTIME both 80 requested; audit #1583 23 turns 220s no OVERTIME 50 requested P1-P8 PASS; lead rule-D 42/42 PASS sha256 0f6719aaef11d9dad9ff8f913ab08cda0cde724ebef04bdfd5debe95b778e6b3. Gate recheck still exactly C16 and C16b FAIL. No gamemd launch, no whole-text detail, no orphans; no gate or FACT_INDEX edit. Evidence _r296u/EVIDENCE_R296U.md.\n\n")

ledger=("## §1538 R296u static body: bridge 0x7c9442 shared callers and 0x7c8b3d boundary\n"
"Bridge 0x7c9442 has two exact direct call sites, 0x7c8e1d from thunk 0x7c8e17 and 0x7c943a from a second body whose first argument is literal 0, disproving the private-helper reading. Its 16-row ret body calls 0x7c946e and 0x7d06e8 once each, reuses [esp+4] three times, compares [esp+8] once and loops through 0x7c9469 jne 0x7c9449. Separately, 0x7c8b3d has 4498 exact direct callers and 0x7c8e17 has 2832, with zero intersection and different body targets 0x7c93e8 versus 0x7c9442, so no strict static allocator-free pairing exists. Free executors #1581 and #1582 used 16 and 18 harness turns with no OVERTIME both 80 requested, audit #1583 23 turns P1-P8 PASS, lead rule-D 42/42 PASS. Gate still C16 and C16b only; no FACT_INDEX change. Evidence _r296u/EVIDENCE_R296U.md.\n\n")

lock=("**VVV · R296U 收口.** 桥 0x7c9442 精确两直接调用者 0x7c8e1d 与新增 0x7c943a，后者首参 0 而非薄壳的 1；16 行 ret 体调用 0x7c946e 与 0x7d06e8 各一、[esp+4] 三读、[esp+8] 一读并有 0x7c9469 重试回路，共享重试桥 H2。0x7c8b3d 4498 调用者与 0x7c8e17 2832 调用者交集 0，体目标 0x7c93e8 与 0x7c9442、push/pop 形状 1/1 与 2/2 不同，静态不证配对。free #1581 16 轮 181 秒、#1582 18 轮 373 秒无 OVERTIME 均申请 80，audit #1583 23 轮 220 秒 P1-P8 PASS，lead 规则 D 42/42 PASS。门禁仍 C16/C16b 两 FAIL，未改门禁/FACT_INDEX；运行期分配释放与对象身份留 win-main。证据 _r296u/EVIDENCE_R296U.md。\n\n")

board=("## 第 296 轮 · R296U 静态本体：桥 0x7c9442 共享重试体与分配释放边界\n"
"- 待答：0x7c9442 是否仅由薄壳 0x7c8e17 调用；0x7c8b3d 与 0x7c8e17 是否静态配对。判词 H2/H1。\n"
"- A：精确解码两处调用 0x7c8e1d e820060000 与 0x7c943a e803000000；后者首参 0。体 16 行调用 0x7c946e 与 0x7d06e8 各一，[esp+4] 三读、[esp+8] 一读，0x7c9469 jne 0x7c9449 重试回路。\n"
"- B：0x7c8b3d 4498 调用者、0x7c8e17 2832 调用者，交集 0；ret 体分别调用 0x7c93e8 与 0x7c9442，push/pop 为 1/1 与 2/2，无直连。运行期配对留 win-main。\n"
"- free #1581 16 轮 181 秒、#1582 18 轮 373 秒无 OVERTIME，均申请 80；audit #1583 23 轮 220 秒 P1-P8 PASS；lead 规则 D 42/42 PASS，sha256 0f6719aaef11d9dad9ff8f913ab08cda0cde724ebef04bdfd5debe95b778e6b3。\n"
"- 门禁复测仍 C16/C16b 两 FAIL，未改门禁/FACT_INDEX；无动态取证、无整段 detail、无孤儿。证据 _r296u/EVIDENCE_R296U.md。\n\n")

bc=bak(COMMON,'R14_COMMON'); bl=bak(LEDGER,'LEDGER'); bk=bak(LOCK,'LEAD_LOCK'); bb=bak(BOARD,'BOARD'); ba=bak(ARCH,'ARCHIVE')
assert ba==rd(ARCH)
assert all('`' not in s for s in (common,ledger,lock,board))
wr(COMMON,bc+common.encode('utf-8'),bc,1081)
wr(LEDGER,bl+ledger.encode('utf-8'),bl,337)
wr(LOCK,bk+lock.encode('utf-8'),bk,137)
wr(BOARD,bb+board.encode('utf-8'),bb,0,len(bb.decode('utf-8').splitlines())+len(board.splitlines()))
assert len(rd(BOARD).decode().splitlines())<=300
print('FOUR_ARTIFACTS_OK')
