#!/usr/bin/env python3
import hashlib, os, sys, datetime

ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
STAMP='20261203_round11'

FILES={
 'R14':(os.path.join(ROOT,'lead/next_re_20261117_r14/R14_COMMON.md'),1081,0),
 'LEDGER':(os.path.join(ROOT,'lead/GOAL_THREE_TARGETS_20261018.md'),337,None),
 'LOCK':(os.path.join(ROOT,'lead/LEAD_LOCK'),137,None),
 'BOARD':(os.path.join(ROOT,'lead/next_re_20261117_r14/STATUS_BOARD.md'),0,0),
}
EXPECT_LINES={'R14':20876,'LEDGER':52638,'LOCK':12699,'BOARD':259}

ADD={
'R14':'''

## 2.457 R295 round11 static: shared slot bodies and sibling vt initialization families

- Question A: whether the eight shared slot functions implement two semantic families distinguished by slot position and RTTI sibling pairing. Result H2: first-ret instruction counts are 10,4,4,4,35,26,26,26; four FIELD_ACCESSOR functions sit at slot 6 and four COMPARISON_HELPER functions at slot 1; each appears in exactly two of the 23 COL-prefixed seven-slot tables in 0x7ee800..0x7eec00, one DynamicVectorClass and one VectorClass specialization of the same element type. All eight have zero direct E8 and E9 callers in the corpus, which is measured absence and not a runtime invocation claim.
- Question B: whether the three cited VectorClass sibling vts 0x7eeb74/0x7eeb94/0x7eebb4 are initialized by the same constructor family as the four round10 DynamicVectorClass targets. Result H2: sibling RTTI names are VectorClass with nbase 1, round10 names are DynamicVectorClass with nbase 2; decoded immediate writes are 9/3/3 sites for the three siblings and zero of them fall inside the canonical round10 constructor window 0x5cf8d7..0x5cf98e. A secondary shared constructor 0x6ac8d0 writes both 0x7eeb74 and 0x7eeb54, so the verdict is a distinct family from the canonical constructor, not absolute write isolation.
- Free exec #1456 31 turns 183 seconds and #1457 34 turns 342 seconds, no OVERTIME, both H2. DeepSeek audit #1458 33 turns 406 seconds no OVERTIME, AUDIT_VERDICT=PASS with precision notes D1 D2 D3; lead recomputed all three notes: 0x652c61/0x658801 are immediate-field bytes with real instruction starts 0x652c5b/0x6587fb, 0x5d0070 and 0x5cf7d2 windows overlap, and 0x7eeaf4 is a fourth VectorClass<PAVMSSfxEntry> sibling carrying 0x5d1460/0x5d07e0. Lead rule-D recompute 66 PASS 0 FAIL. Evidence _r295/round11/EVIDENCE_R295_ROUND11.md. Gate and FACT_INDEX untouched.
''',
'LEDGER':'''

## §1507 R295 round11：共享槽函数体与兄弟 vt 初始化家族

- Q-A H2：八个共享槽函数首 ret 指令数 10/4/4/4/35/26/26/26；0x5d05f0/0x5d0660/0x5d06c0/0x5d07e0 为 slot 6 的元素访问器，0x5d07f0/0x5d0ae0/0x5d0d40/0x5d1460 为 slot 1 的比较辅助器。每个函数在 0x7ee800..0x7eec00 的 23 张 COL 前导七槽表中恰入两表，分别为同元素类型的 DynamicVectorClass 与 VectorClass。语料 E8/E9 直接调用者全零，仅为语料实测缺位，不断言运行期不调用。
- Q-B H2：0x7eeb74/0x7eeb94/0x7eebb4 的 RTTI 为 VectorClass 且 nbase 1，四目标为 DynamicVectorClass 且 nbase 2。兄弟 vt 立即写分别为 9/3/3 处，canonical 构造窗 0x5cf8d7..0x5cf98e 内兄弟写为 0；另有 0x6ac8d0 同时写 0x7eeb74 与 0x7eeb54 的次级家族，所以结论是不同于 canonical 构造函数，非绝对写隔离。
- free #1456 31轮183秒/#1457 34轮342秒无 OVERTIME；audit #1458 33轮406秒无 OVERTIME，AUDIT_VERDICT=PASS 且提出三条精度注记；主会话复算三条全部属实并补入证据。规则 D 复算 66 PASS 0 FAIL。证据 _r295/round11/EVIDENCE_R295_ROUND11.md。门禁/FACT_INDEX 不动。
''',
'LOCK':'''

VV · R295 第十一轮静态收口. 八个共享槽函数的首 ret 计数为 10/4/4/4/35/26/26/26，slot 6 四个元素访问器与 slot 1 四个比较辅助器按元素类型成对落在 DynamicVectorClass 与 VectorClass 兄弟表；语料 E8/E9 直接调用者全零，只作静态表证据。0x7eeb74/0x7eeb94/0x7eebb4 为 VectorClass nbase 1，四目标为 DynamicVectorClass nbase 2，兄弟写 9/3/3 处且 canonical 构造窗 0x5cf8d7..0x5cf98e 内为 0；0x6ac8d0 次级家族同时写 0x7eeb74 与 0x7eeb54，故定性为不同于 canonical 构造函数而非绝对隔离。审计 D1 两处立即数字段误作指令起点、D2 重叠窗口、D3 第四兄弟 0x7eeaf4 均由主会话复算确认。free #1456 31轮183秒/#1457 34轮342秒无 OVERTIME，audit #1458 33轮406秒无 OVERTIME PASS，主会话 66/0。证据 _r295/round11/EVIDENCE_R295_ROUND11.md。门禁与 FACT_INDEX 不动，运行期身份留 win-main。
''',
'BOARD':'''

## R295-round11（2026-12-03）· 静态本体：共享槽函数体与兄弟 vt 初始化家族

- 待答问题：八个共享槽函数是否形成按槽位与 RTTI 区分的两个语义家族；三个 VectorClass 兄弟 vt 是否与 round10 四目标同属 canonical 构造函数家族。
- 主会话复算：首 ret 计数 10/4/4/4/35/26/26/26，slot 6 四个 FIELD_ACCESSOR、slot 1 四个 COMPARISON_HELPER，每函数恰入 23 表家族中的两表；E8/E9 直接调用者全零。兄弟 vt 为 VectorClass nbase 1，四目标为 DynamicVectorClass nbase 2；兄弟写 9/3/3 处，canonical 窗口 0x5cf8d7..0x5cf98e 内为 0，但 0x6ac8d0 是同时写两类 vt 的次级家族。
- free #1456 31轮183秒/#1457 34轮342秒无 OVERTIME；audit #1458 33轮406秒无 OVERTIME AUDIT_VERDICT=PASS，D1/D2/D3 精度注记由主会话复算确认（0x652c61/0x658801 为立即数字段，真实指令 0x652c5b/0x6587fb；0x5d0070 与 0x5cf7d2 窗口重叠；0x7eeaf4 为第四兄弟）。主会话 66 PASS 0 FAIL。先看板 259 行未达归档阈值，四件套写入后 263 行。门禁/FACT_INDEX 不动；无游戏启动、无孤儿。证据 _r295/round11/EVIDENCE_R295_ROUND11.md。
''',
}

fail=[]
for key,(path,expect_cr,expect_lf) in FILES.items():
    raw=open(path,'rb').read()
    cr=raw.count(b'\r'); lf=raw.count(b'\n'); sha=hashlib.sha256(raw).hexdigest()
    if cr!=expect_cr: fail.append(f'{key} pre CR {cr} != {expect_cr}')
    if key in EXPECT_LINES and lf!=EXPECT_LINES[key]: fail.append(f'{key} pre lines {lf} != {EXPECT_LINES[key]}')
    bak=os.path.join(BASE,f'{key}_{STAMP}.bak')
    if os.path.exists(bak):
        old=open(bak,'rb').read()
        if old!=raw: fail.append(f'{key} backup mismatch')
        print('BACKUP_EXIST',key,bak,sha,'CR',cr,'LF',lf)
    else:
        with open(bak,'xb') as fh: fh.write(raw)
        print('BACKUP',key,bak,sha,'CR',cr,'LF',lf)
    add=ADD[key].encode('utf-8')
    if raw.endswith(add):
        new=raw
        print('ALREADY_APPENDED',key)
    else:
        new=raw+add
    with open(path,'wb') as fh: fh.write(new)
    rb=open(path,'rb').read()
    checks=[rb==new, rb.startswith(raw), rb.count(b'\r')==expect_cr, hashlib.sha256(rb).hexdigest()==hashlib.sha256(new).hexdigest()]
    if not all(checks): fail.append(f'{key} readback failed {checks}')
    print('WRITE',key,'old_sha',sha,'new_sha',hashlib.sha256(rb).hexdigest(),'CR',rb.count(b'\r'),'LF',rb.count(b'\n'),'OK',all(checks))

print('RESULT','PASS' if not fail else 'FAIL',fail)
sys.exit(1 if fail else 0)
