# -*- coding: utf-8 -*-
"""R214 p2：FACT_INDEX_CURRENT.md 指针 V622 -> V623（先写目录后改指针，顺序不可反）。"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
C=TIER+'/FACT_INDEX_CURRENT.md'
NEWDIR='R17_R131_FACTINDEX_V623'
raw=open(C,'rb').read()
print('before sha=%s bytes=%d CR=%d'%(hashlib.sha256(raw).hexdigest()[:12],len(raw),raw.count(b'\r')))
t=raw.decode('utf-8')
oldsha='5f4758d3f4538c75e118ff6e450febb72edcd803d9ba96a8c9ef2e6fc8067170'
newsha='e66b99fb72bfae4daae49dca9bf7466b8ff8415e32aefb00048d5c772c146831'
assert t.count('R17_R131_FACTINDEX_V622')==2
assert t.count(oldsha)==0, t.count(oldsha)
assert t.count('399160')==1
# 先校验目标实物
p=TIER+'/'+NEWDIR+'/FACT_INDEX.tsv'
assert os.path.exists(p)
b=open(p,'rb').read()
assert hashlib.sha256(b).hexdigest()==newsha and len(b)==401275
t=t.replace('43421941bb503144669fcf634bd63764fa5bf90f85e59209e6f11949fe0b1bdf',newsha)
t=t.replace('| 行数 | 62（1 表头 + 61 数据行） |','| 行数 | 63（1 表头 + 61 数据行 + 1 空行） |')
t=t.replace('声明轮次 | R211（V622','声明轮次 | R214（V623（在 F61 末尾追加 R214 locale 证据组 ⑩：分类表基址订正 0x87c480、0x7d9729/0x7d10c2 三态缓存槽与 IAT 调用全表、0x7d6aa2 GetLocaleInfo/GetCPInfo/word 步长分类循环、以及 CFG 口径 vs 线性口径不可互代声明）；历史：R211（V622')
open(C,'wb').write(t.encode('utf-8'))
r=open(C,'rb').read()
print('after  sha=%s bytes=%d CR=%d'%(hashlib.sha256(r).hexdigest()[:12],len(r),r.count(b'\r')))
assert r.count(b'\r')==0
assert r.count(NEWDIR.encode())==2 and r.count(newsha.encode())==1
print('OK pointer ->',NEWDIR)
