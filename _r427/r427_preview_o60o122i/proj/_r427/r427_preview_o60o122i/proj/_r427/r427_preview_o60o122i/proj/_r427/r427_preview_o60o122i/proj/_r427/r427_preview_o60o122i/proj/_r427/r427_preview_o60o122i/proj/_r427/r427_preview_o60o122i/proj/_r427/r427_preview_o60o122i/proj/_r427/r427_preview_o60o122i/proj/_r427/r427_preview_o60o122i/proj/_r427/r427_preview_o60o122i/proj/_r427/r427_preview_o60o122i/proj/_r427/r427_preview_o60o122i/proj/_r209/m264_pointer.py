# -*- coding: utf-8 -*-
"""R209S18 m264：FACT_INDEX_CURRENT.md V618 -> V619（先写版本目录后改指针）"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
P=os.path.join(TIER,'FACT_INDEX_CURRENT.md')
BK=os.path.join(ROOT,'lead','R17_LEAD_BASELINE','FACT_INDEX_CURRENT.md.before_r209_s18_20261129.bak')
NEWTSV=os.path.join(TIER,'R17_R131_FACTINDEX_V619','FACT_INDEX.tsv')
raw=open(NEWTSV,'rb').read(); SHA=hashlib.sha256(raw).hexdigest(); BYTES=len(raw); ROWS=raw.decode().rstrip('\n').count('\n')
src=open(P,encoding='utf-8',newline='').read()
with open(BK,'xb') as f: f.write(src.encode())
print('before: 含 V618 %d 次、旧 sha %d 次、旧 bytes %d 次'%(src.count('V618'),src.count('fde29e58dcc18e13'),src.count('377293')))
src=src.replace('| 版本目录 | R17_R131_FACTINDEX_V618 |','| 版本目录 | R17_R131_FACTINDEX_V619 |',1)
src=src.replace('| 相对路径 | lead/next_re_20261117_r14/R17_R131_FACTINDEX_V618/FACT_INDEX.tsv |',
                '| 相对路径 | lead/next_re_20261117_r14/R17_R131_FACTINDEX_V619/FACT_INDEX.tsv |',1)
src=src.replace('| sha256 | fde29e58dcc18e134aa4a372a73f25e6815a3d21e1e8f699291edbfd6155a714 |',
                '| sha256 | %s |'%SHA,1)
src=src.replace('| 字节数 | 377293 |','| 字节数 | %d |'%BYTES,1)
src=src.replace('| 行数 | 59（1 表头 + 58 数据行） |','| 行数 | %d（1 表头 + %d 数据行） |'%(ROWS+1,ROWS),1)
src=src.replace('| 声明轮次 | R209S17（V618） |','| 声明轮次 | R209S18（V619） |',1)
open(P,'w',encoding='utf-8',newline='').write(src)
chk=open(P,encoding='utf-8',newline='').read()
assert 'V619' in chk and SHA in chk and str(BYTES) in chk
print('after : V618 剩 %d 次（历史叙述保留）、V619 %d 次、新 sha %d 次、新 bytes %d 次'
      %(chk.count('V618'),chk.count('V619'),chk.count(SHA),chk.count(str(BYTES))))
