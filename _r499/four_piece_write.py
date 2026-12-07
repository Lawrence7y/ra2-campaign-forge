#!/usr/bin/env python3
"""R499 four-piece append with exclusive backups, old sha/CR assertions, single write, readback."""
import hashlib,json,os,time
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
SET=ROOT/'lead/next_re_20261117_r14'
BASE=ROOT/'R17_LEAD_BASELINE'
additions={
 'R14_COMMON.md':('''## 2.787 R17 第 499 轮静态主攻（2026-12-07）
- 两张 HY4-free 执行卡：2641（请80/实15轮4.23分 succeeded，无 OVERTIME）A、2642（请80/实18轮2.33分 succeeded，无 OVERTIME）B；产物在 _r499/cardA/ 与 _r499/cardB/ 四件套。
- A 卡：0x822cf1 文件偏移 0x422cf1、.data 原始字节 0x01；四处分界正确指令均为 a0 f1 2c 82 00 即 mov al,[0x822cf1]，直接写 0；相邻 0x822cf2 为独立字节标志，字面 41 处且 41/41 为正确边界引用，不与 0x822cf1 混淆。判 H1 装入初值成立、H3 运行期外部覆写不能排除。
- 0x4aed70 入口至首 ret 0x4af292 共 368 条，xor eax,eax 0、mov eax,imm 0、mov eax,mem 29、lea eax 4，尾部 call [eax]；判 H_POINTER 倾向，但 166 个 E8 站点中 6 条内读 eax/al 76、未读直通 44、未读遇 ret/jmp 46，返回值消费混合，不能简化成单一状态码。
- B 卡：0x4d18ed 至 0x4d2331 共 2629 字节线性 detail 连续 760 条，唯一 ret 在 0x4d2331；jt5 五目标全在区间内，索引 0004040404，0x4d2332 为 8bff 填充、0x4d2334 起为表数据。三个长 case 块判同属宿主函数，入口仅称 0x4d18ed 附近，真实栈帧仍缺动态/Ghidra 确认。
- 0x4d255c 四连写 [edi+0/+4/+8/+c] 常量 0x7e8b38/0x7e8b1c/0x7e8b14/0x7e8b0c；全段 E8 与 jcc/jmp 扫描直接入站 0，宿主区间 29 个 E8 目标无该地址，判与 jt5 宿主无静态直接控制流边。
- 主会话复算：_r499/main_recompute.json 51/51 PASS；_r499/ruleD_recompute.json 50/50（全局 lite 线性 104 与局部边界 166 口径差异、0x705e14 伪重叠已注明，不影响结论）。
'''),
 'GOAL_THREE_TARGETS_20261018.md':('''## §1833 R17 第 499 轮（2026-12-07）
- task 2641（HY4-free，请80/实15轮4.23分 succeeded）交付 _r499/cardA/ 四件套；task 2642（HY4-free，请80/实18轮2.33分 succeeded）交付 _r499/cardB/ 四件套。
- 主会话独立复算：main_recompute 51/51 PASS；ruleD_recompute 50/50（边界口径与伪重叠差异已注明，核心结论一致）。
- 静态数字：0x822cf1 原始字节 0x01、四处 A0 读、写 0；0x822cf2 字面 41 且 41 处真实独立引用；0x4aed70 共 166 个 E8 入站、函数体 368 条到 ret 0x4af292；0x4d18ed 至 0x4d2331 连续 760 条、唯一 ret、jt5 五目标全在区间内；0x4d255c 与宿主直接边 0。
'''),
 'LEAD_LOCK':('''## AEJ · R17 第 499 轮（2026-12-07）· 0x822cf1 装入初值与 jt5 单宿主函数静态边界
- 基准：R14 §2.786 / 台账 §1832 / AEI 轮号基准 / 看板 257 行；CR 1081/337/137/0/2952。
- 交付：HY4-free 2641 A（请80/实15轮4.23分 succeeded）与 2642 B（请80/实18轮2.33分 succeeded），产物 _r499/cardA/ 与 _r499/cardB/ 四件套。
- A 卡：0x822cf1 是 .data 原始装入标志字节 0x01，文件偏移 0x422cf1；全 .text 四处 A0 绝对读、写入 0；相邻 0x822cf2 为独立字节标志，41 处字面全部是正确边界引用，不能混判。0x4aed70 倾向指针返回但返回值消费混合，不能简化成状态码。
- B 卡：0x4d18ed 至 0x4d2331 连续线性解码到唯一 ret，jt5 五目标全在该区间，0x4d2332 后为对齐与表数据，三个长 case 块同属宿主函数获本机静态支持；0x4d255c 相邻表写入与宿主无静态直接边。
- 主会话复算：_r499/main_recompute.json 51/51 PASS；_r499/ruleD_recompute.json 50/50（口径差异已注明）。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
'''),
 'STATUS_BOARD.md':('''## R499（2026-12-07）静态主攻：0x822cf1 装入初值 + jt5 宿主边界
- 2641 A（HY4-free，请80/实15轮4.23分 succeeded）：_r499/cardA/ 四件套；2642 B（HY4-free，请80/实18轮2.33分 succeeded）：_r499/cardB/ 四件套。
- 主会话 _r499/main_recompute.json 51/51 PASS；ruleD_recompute.json 50/50（全局 lite 104 与局部边界 166、0x705e14 伪重叠口径差异已注明）。
- A：0x822cf1 为 .data 原始字节 0x01，四处 A0 读、写 0；0x4aed70 倾向指针返回，返回值消费混合。B：0x4d18ed 至 0x4d2331 连续 760 条到唯一 ret，jt5 五目标在区间内；0x4d255c 与宿主无直接边。
- 看板 257 行低于 260，未归档；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
'''),
}
plain={'R14_COMMON.md':('lead/next_re_20261117_r14',1081),'GOAL_THREE_TARGETS_20261018.md':('lead',337),'LEAD_LOCK':('lead',137),'STATUS_BOARD.md':('lead/next_re_20261117_r14',0)}
assert len(plain)==4
checks=[]
for name,(rel,expcr) in plain.items():
    p=ROOT/rel/name; b=p.read_bytes(); cr=b.count(b'\r'); assert cr==expcr,(name,cr)
    base=hashlib.sha256(b).hexdigest(); stamp=time.strftime('%Y%m%d_%H%M%S')
    bak=BASE/f'R499_{name}_{stamp}.bak'
    with open(bak,'xb') as f: f.write(b)
    assert hashlib.sha256(bak.read_bytes()).hexdigest()==base
    add=additions[name]
    if chr(96) in add: raise SystemExit('backtick in addition: '+name)
    if name=='STATUS_BOARD.md': assert b.count(b'\n')<260,'board archival required first'
    new=b+add.encode('utf-8')
    with open(p,'wb') as f: f.write(new)
    rb=p.read_bytes(); ncr=rb.count(b'\r')
    assert ncr==expcr,(name,'CR drift',ncr)
    assert rb.startswith(b) and rb.endswith(add.encode('utf-8')),(name,'readback mismatch')
    assert hashlib.sha256(bak.read_bytes()).hexdigest()==base
    checks.append(dict(file=str(p.relative_to(ROOT)),old_sha=base,bak=str(bak.relative_to(ROOT)),cr_before=cr,cr_after=ncr,lf_before=b.count(b'\n'),lf_after=rb.count(b'\n'),added_bytes=len(rb)-len(b)))
    print('PASS',name,'cr',cr,'->',ncr,'lf',b.count(b'\n'),'->',rb.count(b'\n'),'bak',bak.name)
(ROOT/'_r499/four_piece_write.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2))
