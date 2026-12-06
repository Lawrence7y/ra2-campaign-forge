#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：现行 _ROUND_ROWS 的端点是否可回溯到具体快照文件名（_sf/_ef 字段）。
这是「重映射 vs 放宽」的机械分界线：放宽出来的端点找不到源文件。只读。"""
import os, re, glob, sys, io
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(R14,'R17_LEAD_BASELINE')
sys.path.insert(0,R14)
import recheck_verify as rv

names=set(os.path.basename(p) for p in glob.glob(os.path.join(BASE,'STATUS_BOARD.before_*.md')))
print('基线目录 STATUS_BOARD.before_* 文件数 %d'%len(names))
print()
print('%-4s %-7s %-7s  %-42s %-42s'%('r','start','end','start 源文件','end 源文件'))
bad=[]
for no,s,e,sf,ef in rv._ROUND_ROWS:
    def chk(fn, hh):
        if fn.startswith('('):   # 占位串
            return 'PLACEHOLDER'
        if fn not in names: return 'FILE_MISSING'
        m=re.search(r'_(\d{6})\.md$',fn)
        if not m: return 'NO_TIME_IN_NAME'
        return 'OK' if m.group(1)==hh else 'TIME_MISMATCH(%s)'%m.group(1)
    rs,re_=chk(sf,s),chk(ef,e)
    flag='' if (rs=='OK' and re_=='OK') else '  <<<'
    print('%-4d %-7s %-7s  %-42s %-42s%s'%(no,s,e,rs,re_,flag))
    if rs!='OK' or re_!='OK': bad.append((no,rs,re_,sf,ef))
print()
print('不可回溯端点数 %d / %d'%(len(bad),len(rv._ROUND_ROWS)*2))
for b in bad: print('   r%d start=%s end=%s  (%s | %s)'%(b[0],b[1],b[2],b[3],b[4]))
print()
# 窗口重叠/递增检查
ws=[(no,rv._hhmmss(s),rv._hhmmss(e)) for no,s,e,_,_ in rv._ROUND_ROWS]
ov=[(a[0],b[0]) for a,b in zip(ws,ws[1:]) if not (a[2]<=b[1])]
print('窗口互相重叠/逆序对: %s'%(ov or 'none'))
print('窗口内部 start<end: %s'%all(a<b for _,a,b in ws))
