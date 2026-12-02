from pathlib import Path
import hashlib, sys
base=Path('R17_LEAD_BASELINE')
files={
 'R14':Path('lead/next_re_20261117_r14/R14_COMMON.md'),
 'LED':Path('lead/GOAL_THREE_TARGETS_20261018.md'),
 'LOCK':Path('lead/LEAD_LOCK'),
 'BOARD':Path('lead/next_re_20261117_r14/STATUS_BOARD.md'),
}
EXPECT={'R14':(1081,'98d3c4c43087e4870e29cc19f6014736a2f2ee693e5c3c407613c063bf72feae'),
        'LED':(337,'491023cfbf126abcdbfb05765dc139a6cc4d50c74c48c6526af667a0d51b1988'),
        'LOCK':(137,'d6644dd81ceed182c53db79c4cacbef74e580cce092ddf023050f9ca398a87d0'),
        'BOARD':(0,'c17d5efba907f1892364349413ee2e17758d046cea8914902271ca35f83dd665')}
add={
'R14':"""

## 2.411（R293AK）

R293AK 静态本体：0x7e195c 表 slot18..31 的六个零 E8/E9 直接引用目标（0x6d0a20、0x4f45b0、0x5bdab0、0x565aa0、0x565bc0、0x693060）在 insn.tsv 裸字节与操作数文本均 0 命中，mov reg,imm32 装载六目标或 32 个槽地址 0 处；EXE 原始出现全部为 .rdata 中 dword 对齐指针（3/9/1/8/8/2 处），.text 内 0 处，静态仅能记为虚表数据用途，是否经表间接分派须 win-main 动态确认。0x87f7e8 与 0x87e8b8 的 mov ecx,imm 为 3691 vs 28，后 5 条内 ff /2 间接调用为 182 vs 0，全局 c705 写为 1（0x40d1b2）vs 0，.data 初值 0x310030 vs 0x409，静态引用画像可区分；但两组装载在 10 个 ret 近似函数边界内重合，不能声称函数级完全互斥。free 卡 1276/1277 申请80实跑13/14轮（1277 OVERTIME 10.2 分），审计 1278 申请50轮，主会话复算 50 PASS/0 FAIL + 审计复算 33 PASS/0 FAIL。证据 _r293/r293ak/EVIDENCE_R293AK.md。
""",
'LED':"""

## §1464（R293AK）

R293AK 静态本体收口：六个零直接引用扩展目标没有任何静态代码引用，只有 .rdata 虚表数据用途，ff /2 调用的 disp 是对象字段偏移（disp 0x84 单独 1130 处），不是表索引；cardA 24/24 正负控 PASS。两个 imm 0x87f7e8/0x87e8b8 在装载数、间接调用伴随、全局写点有无与 .data 初值上可区分，但函数级边界有 10 处重合，只能记为引用画像可区分，不能无条件判为两个独立对象族；cardB 的 P09 控制把“0x87e8b8 无全局写”误标 FAIL 并据此写 CANNOT_TYPE，经主会话复算订正。运行期类型与字段名留 win-main，F23/F35/F24/F29 禁止预估回填。
""",
'LOCK':"""

**ABE · R293AK 收口.** 静态本体：六个零 E8/E9 扩展目标（0x6d0a20、0x4f45b0、0x5bdab0、0x565aa0、0x565bc0、0x693060）在 TSV 裸字节/操作数文本 0 命中，mov reg,imm 装载槽地址 0 处，EXE 原始出现全部为 .rdata 对齐指针、.text 0 处；静态仅固化零代码引用与虚表数据用途。0x87f7e8/0x87e8b8 引用画像可区分（mov ecx 3691/28，ff /2 伴随 182/0，全局写 1/0，.data 初值 0x310030/0x409），但 10 个 ret 近似函数边界重合故不作完全互斥断言。free 1276/1277 实跑 13/14 轮（1277 OVERTIME），审计 1278 申请 50 轮，主会话 50 PASS/0 FAIL + 审计复算 33 PASS/0 FAIL。未取得：运行期类型/字段名/间接分派触发路径须 win-main，F23/F35/F24/F29 禁止预估。证据 _r293/r293ak/EVIDENCE_R293AK.md。

ABE short: R293AK proves six zero-direct extension targets have zero static code references and only .rdata pointer uses, while 0x87f7e8 and 0x87e8b8 have distinguishable reference profiles but overlapping function boundaries. Evidence _r293/r293ak/EVIDENCE_R293AK.md.
""",
'BOARD':"""

## R293AK · 静态本体：六目标零静态引用与两族 imm 引用画像

- 主攻：六个零 E8/E9 扩展目标在 TSV 裸字节/操作数文本 0 命中、槽地址 imm 装载 0 处、EXE .text 内 0 处，.rdata 对齐虚表指针命中 3/9/1/8/8/2；0x87f7e8/0x87e8b8 的 mov ecx 为 3691/28、ff /2 伴随 182/0、全局写 1/0、.data 初值 0x310030/0x409，函数边界重合 10 处。cardB 把无全局写误标 FAIL 并写 CANNOT_TYPE，主会话复算订正为引用画像可区分但非函数级互斥。
- 子代理：free 1276/1277 申请80实跑13/14轮（1277 OVERTIME 10.2'），审计 1278 申请50轮；主会话 lead_recalc 50 PASS/0 FAIL、audit_recalc 33 PASS/0 FAIL。
- 写入：四件套 2.411/§1464/ABE/R293AK；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 255 行，归档 CR=2952。证据 _r293/r293ak/EVIDENCE_R293AK.md。
""",
}
# preflight: verify backups and expected sha/CR
for k,p in files.items():
    b=p.read_bytes(); cr=b.count(b'\r'); sha=hashlib.sha256(b).hexdigest()
    ecr,esha=EXPECT[k]
    assert (cr,sha)==(ecr,esha), (k,cr,sha)
    baks=list(base.glob(f'*_R293AK_{k}_*.bak'))
    assert baks, k
print('PREFLIGHT OK')
for k,p in files.items():
    b=p.read_bytes()
    with p.open('wb') as f:
        f.write(b); f.write(add[k].encode('utf-8'))
    nb=p.read_bytes(); cr=nb.count(b'\r'); sha=hashlib.sha256(nb).hexdigest()
    print('WRITE',k,'CR',cr,'sha',sha[:12],'lines',nb.count(b'\n'))
