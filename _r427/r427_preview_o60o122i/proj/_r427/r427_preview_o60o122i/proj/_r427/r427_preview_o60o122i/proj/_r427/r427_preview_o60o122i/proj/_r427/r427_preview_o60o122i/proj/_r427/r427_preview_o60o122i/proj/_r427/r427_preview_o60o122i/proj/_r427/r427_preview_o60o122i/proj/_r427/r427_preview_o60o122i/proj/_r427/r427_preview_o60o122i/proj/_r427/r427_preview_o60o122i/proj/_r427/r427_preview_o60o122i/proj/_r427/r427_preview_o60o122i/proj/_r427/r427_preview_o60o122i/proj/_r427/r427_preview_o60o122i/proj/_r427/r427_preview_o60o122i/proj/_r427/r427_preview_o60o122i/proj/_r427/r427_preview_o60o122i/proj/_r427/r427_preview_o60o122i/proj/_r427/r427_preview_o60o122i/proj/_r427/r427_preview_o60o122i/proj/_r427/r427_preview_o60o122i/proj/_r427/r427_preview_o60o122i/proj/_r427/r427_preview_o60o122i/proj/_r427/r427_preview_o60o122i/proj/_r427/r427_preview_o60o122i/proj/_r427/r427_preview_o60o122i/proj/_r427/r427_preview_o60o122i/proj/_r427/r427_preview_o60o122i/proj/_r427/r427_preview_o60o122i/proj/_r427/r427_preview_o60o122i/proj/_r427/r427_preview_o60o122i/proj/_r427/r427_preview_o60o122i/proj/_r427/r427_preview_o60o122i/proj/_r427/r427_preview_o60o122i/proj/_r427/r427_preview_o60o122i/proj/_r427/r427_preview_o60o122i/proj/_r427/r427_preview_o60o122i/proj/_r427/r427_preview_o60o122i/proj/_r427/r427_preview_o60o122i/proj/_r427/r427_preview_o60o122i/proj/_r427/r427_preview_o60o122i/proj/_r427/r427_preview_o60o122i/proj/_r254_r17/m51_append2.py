# -*- coding: utf-8 -*-
"""R254: append the rule-D reconciliation result to the four ledgers (second append, same round)."""
import os, hashlib, json
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
TIER=ROOT+'/lead/next_re_20261117_r14'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r254_%s'%(BASE,os.path.basename(path),tag)
    for i in range(20):
        dst=base+(('_%d'%i) if i else '')+'.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b:
                return {'sha':hashlib.sha256(b).hexdigest(),'bytes':len(b)}
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return {'dst':dst,'sha':hashlib.sha256(b).hexdigest(),'bytes':len(b)}
    raise SystemExit('bak exhausted '+tag)

R14ADD=('\n**J · 规则 D 复算：审计的 4051 是规范指令边界口径，我的 4053 含 2 条假站点（采纳）。**\n\n'
 '审计 A10 报 **4051** 条存点 / **3735** 条命中，我报 **4053** / **3737**，差 **2**。'
 '主会话按 §2.12 规则 D 亲自复算：改用 **canonical 指令边界**（`disasm_lite` 逐字节滑动重启，'
 '得 **1394120** 条规范指令、覆盖 .text **4063166/4063232 = 100.00%**）后，'
 '寄存器形存点恰为 **4051**、覆盖 **1073** 表、命中 **3735**、比率 **92.1995%** —— 与审计**逐数精确相等**。'
 '差集是 **2 条**「在 `push`/`pop` 操作码内部被误读」的假站点：\n'
 '- `0x535a60`：字节 `c7 01 68 16 7e 00 e9 15`，其真实覆盖指令是 0x535a5f 的 `add bh,al`（2 字节），'
 '即 `53`(push ebx) `00`(pop 链) 被当成了 `c7 01`；\n'
 '- `0x556510`：字节 `c7 01 a4 d0 7e 00 e9 e5`，真实覆盖指令同理为 0x55650f 的 `add bh,al`。\n'
 '两条的 imm 分别是 0x7e1668 / 0x7ed0a4（两表 voff 均为 0），因此**修正后不影响 954/260 的主分割**，'
 '但 **85.05% → 92.20%** 这个比率必须以 **4051/3735** 为准（我先前写入正文的 3737/4394 混用了含栈与含假阳的分母）。'
 '**最终口径**：寄存器形存点 **4051**（canonical）、覆盖 **1073** 表、命中 **3735 = 92.1995%**；'
 '非栈存点（含绝对形 341）**4394 - 2 = 4392**、解释率 **4105/4392 = 93.47%**（内部指针 29 条不变）。'
 '**审计本项 CONFIRMED 且我原先的 4053/3737 作废。**\n')

GOALADD=('\n**⑪ 规则 D 复算（审计 A10 采纳）.** 审计报 4051/3735，我报 4053/3737，差 2。'
 '改用 canonical 指令边界（`disasm_lite` 逐字节滑动重启，1394120 条规范指令、覆盖 .text 100.00%）后得 '
 '**4051 条存点 / 1073 表 / 3735 命中 / 92.1995%**，与审计**逐数精确相等**。'
 '差集是 **2 条在 `push`/`pop` 操作码内部被误读的假站点**：`0x535a60` 与 `0x556510`（字节 `c7 01 …`，'
 '真实覆盖指令为 2 字节 `add bh,al`）。两条的两表 voff 均为 0 ⇒ 954/260 主分割不受影响，'
 '但**比率须以 4051/3735 为准**，我先前正文的 3737/4394 混用了含栈与含假阳分母，**作废**。'
 '非栈存点修正为 **4392**、解释 **4105/4392 = 93.47%**。\n')

LOCKADD=('\n**规则 D 复算（采纳审计）. **审计 A10 报 **4051/1073/3735（92.1995%）**，我报 **4053/1073/3737**，差 **2**。'
 '主会话改用 **canonical 指令边界**（`disasm_lite` 逐字节滑动重启：**1394120** 条规范指令、覆盖 .text **100.00%**）复算，'
 '得 **4051 / 1073 / 3735 / 92.1995%**，与审计**逐数精确相等**。'
 '两条假站点：**0x535a60**（字节 `c7 01 68 16 7e 00 e9 15`，真实覆盖指令是 0x535a5f 的 2 字节 `add bh,al`）与 '
 '**0x556510**（字节 `c7 01 a4 d0 7e 00 e9 e5`，同形）。两条的表 voff 均为 0 ⇒ **954/260 主分割不变**；'
 '但比率必须以 **4051/3735** 为准，我先前写的 3737/4394 混用含栈与含假阳分母，**作废**。'
 '修正后非栈存点 **4392**、解释 **4105/4392 = 93.47%**。\n')

BOARDADD=('\n**⑬ 规则 D 复算（审计 A10 采纳，我原先的 4053/3737 作废）.** 审计报 **4051 / 1073 / 3735 / 92.1995%**，'
 '我报 4053 / 1073 / 3737。主会话改用 **canonical 指令边界**（`disasm_lite` 逐字节滑动重启，'
 '**1394120** 条规范指令、覆盖 .text **100.00%**）复算后得 **4051 / 1073 / 3735 / 92.1995%**，与审计**逐数精确相等**。'
 '差集是 **2 条在 `push`/`pop` 操作码内部被误读的假站点**：`0x535a60`（字节 `c7 01 68 16 7e 00 e9 15`，'
 '真实覆盖指令是 0x535a5f 的 2 字节 `add bh,al`）与 `0x556510`（字节 `c7 01 a4 d0 7e 00 e9 e5`，同形）。'
 '两表的 voff 均为 0 ⇒ **954/260 主分割不变**，但**比率以 4051/3735 为准**；'
 '非栈存点修正为 **4392**、解释率 **4105/4392 = 93.47%**（内部指针 29 条不变）。\n')

TARGETS=[(TIER+'/R14_COMMON.md',1081,R14ADD),
         (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337,GOALADD),
         (ROOT+'/lead/LEAD_LOCK',137,LOCKADD),
         (TIER+'/STATUS_BOARD.md',0,BOARDADD)]
for p,cr,txt in TARGETS:
    b=bak(p,'append2')
    old=open(p,'rb').read()
    ck('sha pre %s'%os.path.basename(p), hashlib.sha256(old).hexdigest()==b['sha'])
    ck('CR pre %s'%os.path.basename(p), old.count(b'\r')==cr, (old.count(b'\r'),cr))
    sep=b'' if old.endswith(b'\n') else b'\n'
    new=old+sep+txt.encode('utf-8')
    ck('CR post %s'%os.path.basename(p), new.count(b'\r')==cr, new.count(b'\r'))
    open(p,'wb').write(new)
    ck('readback %s'%os.path.basename(p), open(p,'rb').read()==new, len(new))
json.dump(dict(ok=not fails,fails=fails),open(ROOT+'/_r254_r17/m/append2.json','w'),indent=1)
print('RESULT:', 'ALL PASS' if not fails else fails)
