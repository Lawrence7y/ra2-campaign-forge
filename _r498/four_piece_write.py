#!/usr/bin/env python3
"""R498 four-piece append with exclusive backups, old sha/CR assertions, single write, readback."""
import hashlib,json,os,time
from pathlib import Path
ROOT=Path('/home/t628/projects/ra2-campaign-forge')
SET=ROOT/'lead/next_re_20261117_r14'
BASE=ROOT/'R17_LEAD_BASELINE'
additions={
 'R14_COMMON.md':('''## 2.786 R17 第 498 轮静态主攻（2026-12-07）
- 两张 HY4-free 执行卡：2638（请80/实52轮13.43分 succeeded，OVERTIME）A、2639（请80/实11轮2.53分 succeeded）B，产物分别在 _r498/cardA/ 与 _r498/cardB/ 四件套。
- A 卡：全 .text 字面 0x822cf1 共 4 处，按正确指令边界均为 a0 f1 2c 82 00 即 mov al,[0x822cf1]，写入 0、寄存器别名 0；.data 装入初值 0x01，64 dword 0 个 .text 指针，判 H2 装入即有的全局标志，静态无法指认运行期写入者。
- 三处 call 0x4aed70 后接 mov al,[0x822cf1]、test al,al、je（0x4d1c00→0x4d2311、0x71c304→0x71c353、0x71c477→0x71c4c3），JE 由全局标志决定，不是 0x4aed70 返回值；E8→0x4aed70 精确 166 站，0x4aed70 体长 368 条、尾部 ret 0x38。
- B 卡：jt5 三个长 case 块 0x4d1c4a/0x4d19c4/0x4d1ad9 前方 64 字节 jcc/jmp 落点 0，全段 E8 直接入站 0；0x4d1c4a 首次 ret 0x4d2331（第 519 条、偏移 1767），另两个 2048 字节窗口内未遇 ret；0x4d2300 至 0x4d2331 共 13 条直接分支汇聚，判共享尾块但宿主函数边界静态不足。
- 主会话独立复算：_r498/main_recompute_B.py 23/23 PASS；_r498/ruleD_recompute_A.py 31/32 PASS（唯一差异为错误地址 0x822cf2 的二次解码计数 36 对 37，不影响 A 卡结论）。
'''),
 'GOAL_THREE_TARGETS_20261018.md':('''## §1832 R17 第 498 轮（2026-12-07）
- task 2638（HY4-free，请80/实52轮13.43分 succeeded，OVERTIME）交付 _r498/cardA/ 四件套；task 2639（HY4-free，请80/实11轮2.53分 succeeded）交付 _r498/cardB/ 四件套。
- 主会话独立复算：main_recompute_B 23/23 PASS、ruleD_recompute_A 31/32 PASS（唯一差异为错误 disp 0x822cf2 解码计数 36/37 的统计口径，核心结论一致）。
- 静态数字：0x822cf1 字面 4 处全为 A0 绝对读取、写入 0；初值 0x01；E8→0x4aed70=166；三处 call 后 mov al/test al/je 分支；jt5 三长 case 块 E8 入站 0、尾块 13 条汇聚、0x4d2331 ret c3。
'''),
 'LEAD_LOCK':('''## AEI · R17 第 498 轮（2026-12-07）· 绝对标志字节写入者排除与 jt5 case 尾块汇聚
- 基准：R14 §2.785 / 台账 §1831 / AEH 轮号基准 / 看板 252 行；CR 1081/337/137/0/2952。
- 交付：HY4-free 2638 A（请80/实52轮13.43分 succeeded，OVERTIME）与 2639 B（请80/实11轮2.53分 succeeded），产物 _r498/cardA/ 与 _r498/cardB/ 四件套。
- A 卡：0x822cf1 全段 4 处均为 a0 绝对读取、静态写 0，判装入即有的全局标志（具体写入者仍缺）；三处 call 0x4aed70 后分支由该标志而非返回值决定。B 卡：三个长 case 块 E8 直接入站 0、前方 64 字节无直接落点、共享 0x4d2331 尾块（13 条直接分支汇聚），宿主函数边界未能由静态唯一判定。
- 主会话复算：_r498/main_recompute_B.py 23/23、ruleD_recompute_A.py 31/32 PASS；唯一差异为错误 disp 0x822cf2 的二次解码计数口径 36/37，不影响结论。未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
'''),
 'STATUS_BOARD.md':('''## R498（2026-12-07）静态主攻：0x822cf1 写入者排除 + jt5 case 尾块汇聚
- 2638 A（HY4-free，请80/实52轮13.43分 succeeded，OVERTIME）：_r498/cardA/ 四件套；2639 B（HY4-free，请80/实11轮2.53分 succeeded）：_r498/cardB/ 四件套。
- 主会话 _r498/main_recompute_B.py 23/23 PASS；ruleD_recompute_A.py 31/32 PASS（唯一差异为错误 disp 0x822cf2 二次解码计数口径 36/37，不影响结论）。
- A：0x822cf1 字面 4 处全为 A0 绝对读取、写入 0，装入初值 0x01；三处 call 0x4aed70 后 mov al/test al/je 的分支由全局标志决定。B：三个长 case 块 E8 入站 0、共享 0x4d2331 尾块（13 条汇聚），宿主边界静态不足。
- 看板 252 行低于 260，未归档；未改 EXE/FACT_INDEX/check_disc.py/判据；未启动 gamemd.exe；无整段 detail，无孤儿。
'''),
}
plain={'R14_COMMON.md':('lead/next_re_20261117_r14',1081),'GOAL_THREE_TARGETS_20261018.md':('lead',337),'LEAD_LOCK':('lead',137),'STATUS_BOARD.md':('lead/next_re_20261117_r14',0)}
checks=[]
for name,(rel,expcr) in plain.items():
    p=ROOT/rel/name; b=p.read_bytes(); cr=b.count(b'\r'); assert cr==expcr,(name,cr)
    base=hashlib.sha256(b).hexdigest(); stamp=time.strftime('%Y%m%d_%H%M%S')
    bak=BASE/f'R498_{name}_{stamp}.bak'
    with open(bak,'xb') as f: f.write(b)
    assert hashlib.sha256(bak.read_bytes()).hexdigest()==base
    add=additions[name]
    if '`' in add: raise SystemExit('backtick in addition: '+name)
    if name=='STATUS_BOARD.md':
        assert b.count(b'\n')<260, 'board archival required first'
    new=b+add.encode('utf-8')
    with open(p,'wb') as f: f.write(new)
    rb=p.read_bytes(); ncr=rb.count(b'\r')
    assert ncr==expcr,(name,'CR drift',ncr)
    assert rb.startswith(b) and rb.endswith(add.encode('utf-8')),(name,'readback mismatch')
    assert hashlib.sha256(bak.read_bytes()).hexdigest()==base
    checks.append(dict(file=str(p.relative_to(ROOT)),old_sha=base,bak=str(bak.relative_to(ROOT)),cr_before=cr,cr_after=ncr,lf_before=b.count(b'\n'),lf_after=rb.count(b'\n'),added_bytes=len(rb)-len(b)))
    print('PASS',name,'cr',cr,'->',ncr,'lf',b.count(b'\n'),'->',rb.count(b'\n'),'bak',bak.name)
(ROOT/'_r498/four_piece_write.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2))
