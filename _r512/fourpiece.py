#!/usr/bin/env python3
import os, hashlib, json
BASE='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/'
BK='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE/'
TARGETS=[
 ('R14_COMMON.md','\n## 2.800\n\nR512 静态主攻：0x69e580 11 目标块逐条字节实证（5 ret、三全局 5/3/3），四个消费函数共享 lea 成对 24 字节 stride 加 8 偏移；0x6d3f7c je 门控来自 esp+0x10c 字节而非第三栈参，0x6d4556..0x6d455e 为 0x887314 真实消费，0x4f4480 一层入站 26、二层 22。主会话复算 16/16 PASS，并纠正审计 C 的 ret=4 与读写极性反转。\n',1081),
]
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r512/fourpiece.json','w'),indent=2)
for r in out: print(r['file'],'CR',r['old_cr'],'->',r['new_cr'],'lines',r['old_lines'],'->',r['new_lines'])
