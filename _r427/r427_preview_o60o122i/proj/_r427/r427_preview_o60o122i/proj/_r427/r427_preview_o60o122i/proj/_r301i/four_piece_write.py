#!/usr/bin/env python3
"""R301I four-piece append with wx backups, sha256, CR assertions and readback."""
from pathlib import Path
import hashlib, os, time
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BAKDIR=ROOT/'R17_LEAD_BASELINE'
BAKDIR.mkdir(exist_ok=True)
stamp=time.strftime('%Y%m%dT%H%M%S')
tok=os.urandom(4).hex()
def sha(b): return hashlib.sha256(b).hexdigest()
def append(path,text,expect_cr,expect_lf,check_lines=None):
    old=path.read_bytes()
    assert old.count(b'\r')==expect_cr,(path,'old CR',old.count(b'\r'),expect_cr)
    assert old.count(b'\n')==expect_lf,(path,'old LF',old.count(b'\n'),expect_lf)
    if check_lines is not None: assert len(old.splitlines())==check_lines,(path,'old lines')
    old_sha=sha(old)
    bak=BAKDIR/(path.name+'.R301I.'+stamp+'.'+tok+'.wx.bak')
    with open(bak,'xb') as f: f.write(old)
    assert sha(bak.read_bytes())==old_sha,(path,'backup sha')
    new=old+text.encode('utf-8')
    assert new.count(b'\r')==expect_cr,(path,'new CR',new.count(b'\r'))
    assert b'`' not in new[len(old):],(path,'backtick')
    path.write_bytes(new)
    back=path.read_bytes()
    assert back==new and sha(back)==sha(new),(path,'readback')
    assert back.count(b'\r')==expect_cr and back[:len(old)]==old,(path,'post CR/prefix')
    return (str(path.relative_to(ROOT)),old_sha,sha(back),len(back.splitlines()))
CARDS=ROOT/'lead/next_re_20261117_r14'
r14='''

## 2.541 R301I static: global comparisons and bounded allocator chain
- Q1 the two exact 0xb782c4 reads at 0x7d1059 and 0x7d33d5 both decode to cmp dword ptr [0xb782c4], 0 with raw bytes 833dc482b70000, but the enclosing bodies are not a shared allocation chain. The 0x7d1059 body 0x7d0f45..0x7d107c has one direct E8 to 0x7c9430 at 0x7d0f55, while the 0x7d33d5 body 0x7d3374..0x7d33fc has zero calls to 0x7c9430, 0x7c9442 and 0x7c946e and uses the import call at 0x7d33c9. Neither body writes back to 0xb782c4 or 0xb782c8 and both call 0x7d06e8, so the shared mechanism is a flag and callback gate. The corpus has exactly three 0xb782c4 operands and four 0xb782c8 operands, all four in the 0x7d06ca..0x7d06e8 free/retry path. Verdict H2.
- Q2 0x7c9442..0x7c946d is a 16-row 44-byte bounded allocation retry body beginning with cmp dword ptr [esp+4], -0x20, pushing [esp+4] to 0x7c946e at 0x7c9449, testing eax at 0x7c9452 and calling 0x7d06e8 on the mismatch path before jumping back. The 0x7c946e body 0x7c946e..0x7c94bb is 30 rows and 78 bytes with a small-object path through 0x7cfb13 and a 16-byte-aligned path through dword ptr [0x7e1278]. Exact raw-rel32 E8 in-edges are 54 for 0x7c9430, 2 for 0x7c9442 from 0x7c8e1d and 0x7c943a, and 1 for 0x7c946e from 0x7c944d inside 0x7c9442 itself; no array index or object construction is visible, so the multiple-independent-caller claim is refuted. Verdict H2.
- Free executors 1786 25 turns and 1787 14 turns with no overtime, auditor 1788 5 turns with overtime 8.55 minutes against 8 minutes and C1 through C5 PASS after correcting the false requirement that comparison addresses be E8 targets. Lead rule-D recompute 29 of 29 PASS. Evidence _r301i/EVIDENCE_R301I.md.
'''
led='''

## §1591 R301I 静态本体：全局比较与有界分配链
- 0x7d1059 与 0x7d33d5 两处均原始字节 833dc482b70000 且解码为 cmp dword ptr [0xb782c4], 0，全语料只有三处 0xb782c4 操作数。0x7d1059 所在 0x7d0f45..0x7d107c 体有一条 0x7d0f55 到 0x7c9430 的 E8 边；0x7d33d5 所在 0x7d3374..0x7d33fc 体对 0x7c9430、0x7c9442、0x7c946e 零直接边，分配走 0x7d33c9 导入槽。两体都调 0x7d06e8，零写回两全局，共享的是标志与回调门，不是共享容量字段，判 H2。
- 0x7c9442..0x7c946d 为 16 行 44 字节有界分配重试体：cmp [esp+4], -0x20、推 [esp+4] 给 0x7c946e、test eax、常量 1 路径回跳，越界路径清零 eax 返回。0x7c946e..0x7c94bb 为 30 行 78 字节分配体，经 0x7cfb13 小对象路径与 0x7e1278 对齐路径返回指针。精确 E8 入边为 0x7c9430 54、0x7c9442 2、0x7c946e 1 且唯一来自 0x7c944d；多独立调用者子句被否，数组元素或对象用途无字节证据，判 H2。
- 免费执行 #1786 25 轮、#1787 14 轮均无 OVERTIME；审计 #1788 5 轮带 OVERTIME 8.55 分钟对 8 分钟，订正比较地址不必为 E8 目标的错误预期后 C1 到 C5 全 PASS；主会话规则 D 29/29 PASS。证据 _r301i/EVIDENCE_R301I.md。
'''
lock='''

AS-297 · R301I 静态本体收口. 0x7d1059 与 0x7d33d5 两处比较原始字节均为 833dc482b70000，全语料 0xb782c4 操作数恰三处、0xb782c8 恰四处且均在 0x7d06ca..0x7d06e8 释放重试路径；0x7d1059 所在体含 0x7d0f55 到 0x7c9430 的直接边，0x7d33d5 所在体对 0x7c9430、0x7c9442、0x7c946e 零直接边并走 0x7d33c9 导入槽，两体零写回，共享标志回调门而非共享容量字段，判 H2。0x7c9442..0x7c946d 为 16 行 44 字节有界分配重试体，0x7c946e..0x7c94bb 为 30 行 78 字节分配体，但 0x7c946e 唯一 E8 调用者来自 0x7c9442 自身，故多独立调用者与数组元素用途均被否，判 H2。免费执行 #1786 25 轮、#1787 14 轮无 OVERTIME，审计 #1788 5 轮带 OVERTIME 8.55 对 8 分钟且 C1 到 C5 全 PASS；主会话规则 D 29/29 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r301i/EVIDENCE_R301I.md。
'''
board='''

## R301I · 静态本体：全局比较与有界分配链
- 两问：0x7d1059 与 0x7d33d5 两处比较是否证明共享 0xb782c4 容量状态；0x7c9442 与 0x7c946e 是否为有界分配重试与多独立调用者分配器。判据为原始字节与操作数普查、严格体直接 E8 边、栈参数与返回传播、E8 入边计数。
- 结论：两比较字节相同且都读 0xb782c4，但只有 0x7d1059 所在体直接调 0x7c9430，0x7d33d5 所在体走导入槽，共享的是 0x7d06e8 标志回调门，判 H2；0x7c9442 确为有界分配重试体，0x7c946e 为分配体但唯一调用者来自 0x7c9442 自身，数组元素用途无字节证据，判 H2。
- 免费执行 #1786 25 轮、#1787 14 轮无 OVERTIME，审计 #1788 5 轮带 OVERTIME 8.55 对 8 分钟且 C1 到 C5 全 PASS；主会话规则 D 29/29 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r301i/EVIDENCE_R301I.md。
'''
res=[]
res.append(append(CARDS/'R14_COMMON.md',r14,1081,21212))
res.append(append(ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',led,337,52976))
res.append(append(ROOT/'lead/LEAD_LOCK',lock,137,12884))
res.append(append(CARDS/'STATUS_BOARD.md',board,0,249))
for r in res: print('WROTE',*r)
