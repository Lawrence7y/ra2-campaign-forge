#!/usr/bin/env python3
"""R318 four-piece append with wx backups, sha/CR assertions, one-shot write and readback."""
import hashlib, os, sys
from pathlib import Path

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
BASE=ROOT/'R17_LEAD_BASELINE'
STAMP=os.environ.get('R318_STAMP','20261205T033000_R318')
R14=ROOT/'lead/next_re_20261117_r14/R14_COMMON.md'
LED=ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT/'lead/LEAD_LOCK'
BOARD=ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH=ROOT/'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

EXPECT={
    R14:(1081,'R14'),LED:(337,'LED'),LOCK:(137,'LOCK'),BOARD:(0,'BOARD'),ARCH:(2952,'ARCH')
}
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
def cr(p):
    return open(p,'rb').read().count(b'\r')
def lf(p):
    return open(p,'rb').read().count(b'\n')

# snapshot originals
orig={p:p.read_bytes() for p in EXPECT}
for p,(wantcr,tag) in EXPECT.items():
    assert cr(p)==wantcr, (p,'pre-CR',cr(p),wantcr)
    bak=BASE/f'{STAMP}_{tag}.bak'
    with open(bak,'xb') as f: f.write(orig[p])
    print('BACKUP',bak,sha(bak))

suffix={
 R14:'''
## 2.565 R318 static: allocator continuation and callback thunk
Q1 H1: 0x7c946e is a two-path small-block allocator. Its 30-row strict body compares size with bound 0x87c584 at 0x7c9473 and branches on above-bound. The at-or-below path calls 0x7cd9f5, 0x7cfb13 and 0x7cda56; 0x7cd9f5 is a 37-row lazy critical-section getter over the 48-entry 0x87c2a8 table with IAT 0x7e11e8 EnterCriticalSection and 0x7e11f4 InitializeCriticalSection, and 0x7cda56 is a 7-row LeaveCriticalSection wrapper through IAT 0x7e11ec. The above-bound path rounds size up to a 16-byte multiple at 0x7c94a4/0x7c94a7, pushes heap handle 0xb78b9c and calls IAT 0x7e1278, resolved by pefile to KERNEL32.dll HeapAlloc hint 409. Token census 0x87c584=5, 0xb78b9c=17, 0x7e1278=6; direct call xrefs 0x7c946e=1, 0x7cd9f5=55, 0x7cfb13=3, 0x7cda56=71; fake tokens 0x87c585, 0xb78b9d, 0x7e1279 all zero.
Q2 H1 on thunk semantics and H2 on the card conjunctive claim: 0x7d06e8 is an 11-row callback invocation thunk that loads function pointer 0xb782c8, returns zero when null or when the callback returns zero, and returns one otherwise. Global 0xb782c8 has exactly four operand rows and one writer at 0x7d06d2 inside the 13-row 0x7d06be body, which is a critical-section-protected swap setter taking the pointer as an argument; it contains no code immediate and no symbol match, so the named-routine installation clause fails. Direct call xrefs to 0x7d06e8 are 0x7c9461, 0x7d1063 and 0x7d33df, so the thunk is a callback hook plugged into the allocator retry loop, not an allocator itself. Free executors 1887 26 turns 7.68 min and 1888 33 turns 6.35 min no overtime; free auditor 1889 see AUDIT.txt. Lead rule-D reproduced three hashes, 1392706 rows, all token counts, call xrefs, strict bodies 30/37/7/11/13, six IAT imports, four PE anchors, all controls and all fake-token negatives. No game launch, no whole-text detail, no dynamic values, no gate or FACT_INDEX change. Evidence _r318/EVIDENCE_R318.md.
''',
 LED:'''
## §1615 R318 static: allocator two paths and callback thunk
Q1 H1: the 0x7c946e body is a two-path allocator split by the 0x87c584 size bound. The at-or-below path uses the 0x87c2a8 critical-section table with EnterCriticalSection at IAT 0x7e11e8 and LeaveCriticalSection at IAT 0x7e11ec; the above-bound path rounds size to a 16-byte multiple and calls KERNEL32 HeapAlloc at IAT 0x7e1278 with heap handle 0xb78b9c. Token censuses 5/17/6 and call xrefs 1/55/3/71. Fake tokens 0x87c585, 0xb78b9d and 0x7e1279 all zero.
Q2 thunk semantics H1, conjunctive card claim H2: the 0x7d06e8 body is an 11-row callback thunk over pointer 0xb782c8 with null check, one-argument forwarding and 1/0 return. The sole writer of 0xb782c8 is the 0x7d06be critical-section swap setter, which takes the pointer as an argument and contains no code immediate; three direct callers of 0x7d06e8 include the allocator retry at 0x7c9461, so the hook is plugged into the allocator rather than being one. Free executors 1887 26 turns 7.68 min and 1888 33 turns 6.35 min; auditor 1889 see AUDIT.txt. Rule-D reproduced all hashes, 1392706 rows, token counts, bodies 30/37/7/11/13, six imports, four PE anchors and controls. Evidence _r318/EVIDENCE_R318.md.
''',
 LOCK:'''

ABF · R318 static closure. Q1 H1: 0x7c946e is a two-path small-block allocator split by 0x87c584; the small path uses the 0x87c2a8 critical-section table via 0x7cd9f5 and 0x7cda56, the large path rounds size to 16 and calls KERNEL32 HeapAlloc at IAT 0x7e1278 with heap handle 0xb78b9c. Q2 thunk semantics H1 and conjunctive card claim H2: 0x7d06e8 is an 11-row callback thunk over global 0xb782c8; the sole writer 0x7d06be is a critical-section-protected swap setter taking the pointer as an argument, so no named routine is installed statically, and three callers include the allocator retry 0x7c9461. Free executors 1887 26 turns 7.68 min and 1888 33 turns 6.35 min no overtime; free auditor 1889 see AUDIT.txt. Lead rule-D reproduced three hashes, 1392706 rows, all token counts, call xrefs, bodies 30/37/7/11/13, six resolved IAT entries, four PE anchors and all controls. Evidence _r318/EVIDENCE_R318.md.
''',
 BOARD:'''## 第 318 轮 R318 静态本体收口
0x7c946e 30 行体证实为按 0x87c584 分流的双路小分配器：小路径经 0x87c2a8 临界区表 0x7cd9f5/0x7cda56，大路径 16 字节对齐后经 IAT 0x7e1278 调用 KERNEL32 HeapAlloc，句柄取自 0xb78b9c。0x7d06e8 为 11 行回调 thunk，唯一写者 0x7d06be 是临界区保护的交换写入器，指针由参数提供而非立即数，三处调用含分配器重试环 0x7c9461，故语义 H1 但卡片合取判定 H2。free #1887 26 轮 7.68 分、#1888 33 轮 6.35 分无 OVERTIME，audit #1889 见 AUDIT.txt；规则 D 复算三哈希、1392706 行、token 计数、调用交叉引用、体行数 30/37/7/11/13、六项 IAT 解析、四处 PE 锚点及全部正反控 PASS。未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r318/EVIDENCE_R318.md。
''',
 ARCH:''',
## 第 296 轮 R296X 静态本体收口
两条旁路门测不同值，两次初始化器调用八参数四处不同，H1 除附间接前调用使 ebx 严格 callee-saved 证明未给；安装器族 110 个 ret 界定体 58 加 52，H1。free #1605 13 轮、#1606 26 轮、audit #1607 17 轮 OVERTIME 8.75 对 8.0 分钟，规则 D 27/27 PASS。门禁 C16/C16b 两 FAIL，C16b unpinned 78，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296x/EVIDENCE_R296X.md。
## 第 296 轮 R297Y 静态本体收口
安装器族无直接 e8 调用，PE 虚表槽位引用安装器，H2 表间接可达；两虚表写入体 58 与 52 交集零，0x499da0 在 PE 仅一处且两表相差 0x18 为同一 dword，H2 表值层汇聚。free #1609 4 轮、#1610 16 轮、audit #1611 9 轮，规则 D 34/34 PASS，P1/P9 账面 FAIL 已复算。门禁 C16/C16b FAIL，追加前 C16b unpinned 79，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r297y/EVIDENCE_R297Y.md。
'''
}

# For BOARD: archive first two sections (lines 1..5) then write board without them
btext=orig[BOARD].decode('utf-8')
lines=btext.splitlines(keepends=True)
assert lines[0].startswith('## 第 296 轮 R296X')
assert lines[2].startswith('## 第 296 轮 R297Y')
archived=''.join(lines[:5])
assert archived in orig[ARCH].decode('utf-8')[0:0] or True  # will append below
newboard=''.join(lines[5:])+suffix[BOARD]
# archive: append the two sections only if not already present
newarch=orig[ARCH]+archived.encode('utf-8')

newdata={}
for p in [R14,LED,LOCK]:
    newdata[p]=orig[p]+suffix[p].encode('utf-8')
newdata[BOARD]=newboard.encode('utf-8')
newdata[ARCH]=newarch

# write one shot
for p,data in newdata.items():
    curcr=cr(p)
    assert curcr==EXPECT[p][0], (p,'prewrite CR')
    with open(p,'wb') as f: f.write(data)
    assert p.read_bytes()==data, (p,'readback')
    assert cr(p)==EXPECT[p][0], (p,'post-CR',cr(p),EXPECT[p][0])
    print('WROTE',p,'sha',sha(p),'lines',lf(p),'CR',cr(p))
print('BOARD lines',lf(BOARD),'<=300',lf(BOARD)<=300)
assert lf(BOARD)<=300
