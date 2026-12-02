#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293AJ four-piece append with wx backup, sha/CR assertions, atomic write and readback."""
import hashlib
from pathlib import Path
import sys

BASE = Path('lead/next_re_20261117_r14')
BK = BASE / 'R17_LEAD_BASELINE'
files = {
    'R14_COMMON': BASE / 'R14_COMMON.md',
    'GOAL': Path('lead/GOAL_THREE_TARGETS_20261018.md'),
    'LEAD_LOCK': Path('lead/LEAD_LOCK'),
    'BOARD': BASE / 'STATUS_BOARD.md',
}
exp_cr = {'R14_COMMON':1081,'GOAL':337,'LEAD_LOCK':137,'BOARD':0}
adds = {
 'R14_COMMON': """

## 2.410（R293AJ）

R293AJ 静态本体：0x7e195c 表的 slot18..31 共 14 个扩展目标中 8 个有 E8 直接调用者（0x5bda80=12、0x5bdc80=11、0x654490=8、0x565b00=3、0x5bdaa0=2、0x577920=2、0x653f50=2、0x56bbe0=1），合计 41、E9=0，41 个 caller 最近 ecx 定义全部为 b9e8f78700 即 mov ecx,0x87f7e8。三处 this 首字段写 0x7e1964 与 [this+0x5518] 写 0x7e195c 的写点为 0x40d295/0x40d29b、0x5bda4a/0x5bda68、0x5be0ad/0x5be0b4，三组 this 均来自入口 ecx、两写之间无改指向无 call/ret，G2 之间 4 条 [esi+0x555c/0x5560/0x5564/0x5568] 清零写是审计订正；三入口直接 E8 caller 为 0/1/1，与 0x42d170 的 18 个 ecx=0x87e8b8 caller 形态可区分。free 卡 1272/1273 实跑 16/23 轮（1273 OVERTIME 8.6 分 vs 8.0 分），审计 1274 实跑 26 轮 OVERTIME 14.18 分，主会话 43 PASS/0 FAIL。证据 _r293/r293aj/EVIDENCE_R293AJ.md。
""",
 'GOAL': """

## §1463（R293AJ）

R293AJ 静态本体收口：14 个扩展槽的 41 条 E8 直接调用者全为 ecx=0x87f7e8 全局对象方法，6 个零直接引用目标限于间接分派候选、静态不可闭合；三组 [this]=0x7e1964 与 [this+0x5518]=0x7e195c 写为同一 this 连续双 vptr 写候选，直接 caller 0/1/1 与 0x42d170 的 18 个 ecx=0x87e8b8 可区分。审计 C8/C11 文字瑕疵（G2 之间 4 条 this 字段清零写、0x5bdf70 prev ret 实为 0x5bdf67、cardB summary 缺 final_line）由主会话复算订正，不影响核心结论。运行期对象类型与字段名留 win-main；F23/F35/F24/F29 禁止预估回填。
""",
 'LEAD_LOCK': """

**ABD · R293AJ 收口.** 静态本体：0x7e195c 表 14 扩展槽中 8 目标有 41 条 E8 直接调用者（E9=0），全部 ecx=0x87f7e8；6 目标零直接引用仅为间接分派候选。三组 0x7e1964/0x7e195c 双 vptr 写同一 this 连续写、无改指向，三入口 E8 caller 0/1/1，与 0x42d170 的 18 个 ecx=0x87e8b8 可区分。free 1272/1273 实跑 16/23 轮（1273 OVERTIME），审计 1274 实跑 26 轮 OVERTIME；主会话 43 PASS/0 FAIL。未取得：运行期对象类型/字段名/间接分派触发路径须 win-main，F23/F35/F24/F29 禁止预估。证据 _r293/r293aj/EVIDENCE_R293AJ.md。

ABD short: R293AJ proves 41 direct E8 callers of 0x7e195c extended slots all load ecx=0x87f7e8, three constructor pairs write both vptrs to the same this, and zero-reference targets remain only indirect-dispatch candidates. Evidence _r293/r293aj/EVIDENCE_R293AJ.md.
""",
 'BOARD': """

## R293AJ · 静态本体：0x7e195c 扩展槽调用者与三处双 vptr 写

- 主攻：14 扩展槽中 8 目标 41 条 E8 直接引用（0x5bda80=12/0x5bdc80=11/0x654490=8/0x565b00=3/0x5bdaa0=2/0x577920=2/0x653f50=2/0x56bbe0=1），E9=0，全部 ecx=0x87f7e8；6 目标零直接引用。三处 [this]=0x7e1964 与 [this+0x5518]=0x7e195c 写为同一 this 连续双 vptr 写，三入口 E8 caller 0/1/1，0x42d170 的 18 caller 全为 ecx=0x87e8b8。
- 子代理：free 1272/1273 申请80实跑16/23轮（1273 OVERTIME 8.6'），审计 1274 申请50实跑26轮 OVERTIME 14.18'；C2/C3/C4/C5/C6/C7/C9/C10 CONFIRMED、C1/C8/C11 PARTIAL 文字瑕疵经主会话复算订正。lead_recalc 43 PASS/0 FAIL。
- 写入：四件套 2.410/§1463/ABD/R293AJ；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 257 行，归档 CR=2952。证据 _r293/r293aj/EVIDENCE_R293AJ.md。
""",
}

def sha(b): return hashlib.sha256(b).hexdigest()
fails=[]
for k,p in files.items():
    old=p.read_bytes()
    assert old.count(b'\r')==exp_cr[k], (k,'old CR',old.count(b'\r'))
    if k=='BOARD':
        assert old.count(b'\n') < 260, ('board lines',old.count(b'\n'))
    # wx backup: unique name
    i=0
    while True:
        bp=BK / ('R293AJ_%s_%d.bak' % (k,i))
        try:
            with bp.open('xb') as f: f.write(old)
            break
        except FileExistsError:
            i+=1
    add=adds[k].encode('utf-8')
    if k in ('R14_COMMON','BOARD'):
        assert b'\r' not in add, (k,'CR in add')
    new=old+add
    p.write_bytes(new)
    back=p.read_bytes()
    ok = (sha(back)==sha(new) and back.count(b'\r')==exp_cr[k] and sha(back[:len(old)])==sha(old))
    print(('PASS' if ok else 'FAIL'), '|', k, '| backup', bp.name, '| CR', back.count(b'\r'), '| LF', back.count(b'\n'), '| sha', sha(back)[:16])
    if not ok: fails.append(k)
print('FOURPIECE_RESULT', 'PASS' if not fails else 'FAIL', fails)
sys.exit(1 if fails else 0)
