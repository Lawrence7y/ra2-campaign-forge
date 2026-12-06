#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：把收尾负控的实测结果补进 §2.91 与看板（不新增节，追加到既有节内）。"""
import os, io, json, hashlib, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
HERE=os.path.dirname(os.path.abspath(__file__))
f=0
def ck(n,c,d=''):
    global f
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: f+=1

ADD_COMMON = '''
### 八 · 收尾负控（证明新增的两条不是「永远通过」子项）
R59 Q4 曾认定门禁有 5 处「看似在查、实则永过」。新增断言必须逐条给出「存在具体输入使它 FAIL」的实证，否则就是又造了一个。实测：

- **T1 能 FAIL**：注入 `GARBAGE-CRITERION-OTHER` ⇒ `C9 id 3 judge-column empty/placeholder (ascii-prefix garbage)`，恰 1 条；不注入时 0 条（零误伤）。
- **T2 能 FAIL**：给冻结纪律 **1 / 20 / 25** 各补 1 条合规行 ⇒ T2 类 FAIL **恰好 3 条**，且 `ok` 计数**未因摘帽而增加**（`(0,8,9,13)`）。其中纪律 20 的产物**就是 `check_disc.py` 自身**（须用三引号块保持语法合法才不被 SyntaxError 挡住）。
- **T2 的边界**：`conclusion=MAYBE` 的不合规行**不触发** T2（R6 闭集合先挡），T2 FAIL = 0。⇒ 两件事没有被混成一件。

**R59 那 5 处的现状（如实）**：① C7 `bytes=N` 死分支 —— **未修**（实测仍 0 处使用）；② C11 冻结类无 FAIL 出口 —— **本 T2 已修**；③ C11 claims-none 写「无」即免检 —— **未修**；④ C9 占位精确匹配 —— **本 T1 已修**；⑤ C10 门自检同改常量即可过 —— **未修**（`GATE_VER` 从 R58 升到 R87，机制未变）。**⇒ 5 处已修 2 处、未修 3 处。**
'''
p=os.path.join(R14,'R14_COMMON.md')
raw=open(p,'rb').read(); sha=hashlib.sha256(raw).hexdigest(); cr=raw.count(b'\r\n')
ck('R14_COMMON CR 仍 1081', cr==1081, cr)
t=io.open(p,encoding='utf-8',newline='').read()
ck('尚未含第八节', '### 八 · 收尾负控' not in t)
io.open(p,'w',encoding='utf-8',newline='').write(t.rstrip('\n')+'\n'+ADD_COMMON)
raw2=open(p,'rb').read()
ck('R14_COMMON 回读 CR 仍 1081', raw2.count(b'\r\n')==1081, raw2.count(b'\r\n'))
print('  §2.91 +%d B'%(len(raw2)-len(raw)))

ADD_BOARD = '''
**收尾负控（证明新增两条不是「永远通过」）**：T1 注入 `GARBAGE-CRITERION-OTHER` ⇒ C9 FAIL 恰 1 条；T2 给冻结纪律 **1/20/25** 各补 1 条合规行 ⇒ T2 FAIL 恰 **3** 条且 `ok` 不增（`(0,8,9,13)`），其中纪律 20 的产物**就是门禁自身**；`conclusion=MAYBE` 的不合规行**不触发** T2（R6 先挡）。**R59 那 5 处永过子项，本轮修 2（C11 frozen 出口 / C9 精确匹配）、未修 3（C7 bytes 死分支 / claims-none 免检 / C10 门自检），如实记。**
'''
b=os.path.join(R14,'STATUS_BOARD.md')
raw=open(b,'rb').read()
ck('看板 CR 仍 0', raw.count(b'\r\n')==0)
t=io.open(b,encoding='utf-8',newline='').read()
ck('尚未含收尾负控段', '收尾负控（证明新增两条' not in t)
io.open(b,'w',encoding='utf-8',newline='').write(t.rstrip('\n')+'\n'+ADD_BOARD)
raw2=open(b,'rb').read()
ck('看板 回读 CR 仍 0', raw2.count(b'\r\n')==0)
n=raw2.count(b'\n'); ck('看板行数 <= 300', n<=300, n)
print('\nFAIL=%d'%f)
sys.exit(1 if f else 0)
