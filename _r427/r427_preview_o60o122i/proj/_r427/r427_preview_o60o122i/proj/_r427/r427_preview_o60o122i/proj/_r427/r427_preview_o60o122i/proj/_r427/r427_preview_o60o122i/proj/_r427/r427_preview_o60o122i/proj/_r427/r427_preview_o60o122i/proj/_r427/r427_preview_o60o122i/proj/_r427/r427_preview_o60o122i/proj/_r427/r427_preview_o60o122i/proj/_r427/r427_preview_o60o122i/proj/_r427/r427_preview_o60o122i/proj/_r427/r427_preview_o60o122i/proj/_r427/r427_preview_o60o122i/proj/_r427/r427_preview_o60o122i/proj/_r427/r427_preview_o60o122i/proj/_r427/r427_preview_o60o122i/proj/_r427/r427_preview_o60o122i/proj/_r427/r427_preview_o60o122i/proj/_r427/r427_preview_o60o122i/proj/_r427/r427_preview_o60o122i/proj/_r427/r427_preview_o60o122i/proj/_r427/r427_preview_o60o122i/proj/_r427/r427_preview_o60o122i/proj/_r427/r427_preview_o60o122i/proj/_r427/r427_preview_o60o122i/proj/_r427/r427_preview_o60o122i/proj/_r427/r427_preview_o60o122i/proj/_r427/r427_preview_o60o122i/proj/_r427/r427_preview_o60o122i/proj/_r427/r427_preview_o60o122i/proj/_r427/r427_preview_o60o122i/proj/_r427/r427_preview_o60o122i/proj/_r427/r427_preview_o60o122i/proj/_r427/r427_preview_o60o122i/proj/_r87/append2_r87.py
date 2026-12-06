#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：把「同一攻击输入在 T2 前后的计数翻转」补进 §2.91 第八节与看板收尾段。"""
import os, io, hashlib, sys
R14='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
f=0
def ck(n,c,d=''):
    global f
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: f+=1

ADD='''
**修复前后同一攻击输入的计数翻转（本轮最强的一条交叉佐证）**：对**纪律 20**（其产物就是 `check_disc.py` 自身，故须用三引号块保持语法合法）做同一份摘帽攻击 ——
- **T2 落地前**：`C11 = (ok=1, fail=5, frozen=11, none=13)` ⇒ **ok 增加、frozen 减少 = 摘帽成功**；
- **T2 落地后**：`C11 = (ok=0, fail=6, frozen=11, none=13)` ⇒ **ok 不增、fail 增加 = 摘帽失败**。

同一输入、同一产物、同一时刻，**唯一的差别是那条断言** ⇒ 这是 T2 确实改变行为的独立佐证，不依赖任何自述。而「语法合法即可插入自述行」这一点**没有变**（纪律 20 的产物是门禁自身也拦不住插入），变的只是「插入后不再被算作通过」。
'''
p=os.path.join(R14,'R14_COMMON.md')
raw=open(p,'rb').read(); ck('CR 前置 1081', raw.count(b'\r\n')==1081)
t=io.open(p,encoding='utf-8',newline='').read()
ck('尚未含翻转段', '修复前后同一攻击输入的计数翻转' not in t)
io.open(p,'w',encoding='utf-8',newline='').write(t.rstrip('\n')+'\n'+ADD)
raw2=open(p,'rb').read()
ck('R14_COMMON CR 仍 1081', raw2.count(b'\r\n')==1081, raw2.count(b'\r\n'))
print('  §2.91 +%d B'%(len(raw2)-len(raw)))

ADDB='''
**同一攻击输入在 T2 前后的计数翻转（最强佐证）**：对纪律 20（产物=门禁自身，须三引号块保语法）做同一份摘帽攻击 —— **T2 前** `(ok=1, fail=5, frozen=11)` ⇒ 摘帽成功；**T2 后** `(ok=0, fail=6, frozen=11)` ⇒ 摘帽失败。同一输入、同一产物，**唯一差别是那条断言**。
'''
b=os.path.join(R14,'STATUS_BOARD.md')
raw=open(b,'rb').read(); ck('看板 CR 前置 0', raw.count(b'\r\n')==0)
t=io.open(b,encoding='utf-8',newline='').read()
ck('尚未含', 'T2 前后的计数翻转' not in t)
io.open(b,'w',encoding='utf-8',newline='').write(t.rstrip('\n')+'\n'+ADDB)
raw2=open(b,'rb').read()
ck('看板 CR 仍 0', raw2.count(b'\r\n')==0)
n=raw2.count(b'\n'); ck('看板 <=300 行', n<=300, n)
print('\nFAIL=%d'%f)
sys.exit(1 if f else 0)
