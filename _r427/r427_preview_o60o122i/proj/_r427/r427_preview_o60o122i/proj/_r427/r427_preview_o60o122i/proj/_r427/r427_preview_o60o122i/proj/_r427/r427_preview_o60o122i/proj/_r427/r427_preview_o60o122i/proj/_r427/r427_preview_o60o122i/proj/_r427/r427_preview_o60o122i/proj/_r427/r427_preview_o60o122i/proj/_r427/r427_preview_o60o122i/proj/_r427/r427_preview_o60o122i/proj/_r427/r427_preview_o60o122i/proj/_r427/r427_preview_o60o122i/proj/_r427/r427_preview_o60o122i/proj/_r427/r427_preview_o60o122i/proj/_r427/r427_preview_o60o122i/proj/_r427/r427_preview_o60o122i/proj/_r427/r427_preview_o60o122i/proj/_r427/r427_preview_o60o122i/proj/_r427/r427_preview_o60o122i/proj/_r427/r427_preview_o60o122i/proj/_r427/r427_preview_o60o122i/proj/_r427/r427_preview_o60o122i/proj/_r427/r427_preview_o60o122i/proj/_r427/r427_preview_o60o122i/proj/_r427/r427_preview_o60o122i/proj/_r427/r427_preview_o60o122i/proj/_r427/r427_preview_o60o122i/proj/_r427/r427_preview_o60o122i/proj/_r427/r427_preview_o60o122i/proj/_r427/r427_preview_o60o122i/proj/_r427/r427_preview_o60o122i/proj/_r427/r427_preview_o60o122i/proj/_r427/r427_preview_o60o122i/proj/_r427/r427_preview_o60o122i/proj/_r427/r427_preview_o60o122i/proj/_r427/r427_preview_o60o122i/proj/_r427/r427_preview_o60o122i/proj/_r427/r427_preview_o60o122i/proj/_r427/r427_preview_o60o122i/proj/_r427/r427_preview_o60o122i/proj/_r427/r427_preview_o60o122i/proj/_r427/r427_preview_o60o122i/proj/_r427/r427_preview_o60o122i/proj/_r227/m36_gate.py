# -*- coding: utf-8 -*-
"""R227 m36：把 R227 交付内容写成 p1..p6 落盘脚本所需的常量级预检 —— 记录现盘 sha/字节/CR，
供后续 p1-p6 断言使用（不做任何写入）。"""
import hashlib, os
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=ROOT+'/lead/next_re_20261117_r14'
for name,path,cr,exp in (('R14',TIER+'/R14_COMMON.md',1081,None),
                         ('GOAL',ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337,None),
                         ('LOCK',ROOT+'/lead/LEAD_LOCK',137,None),
                         ('BOARD',TIER+'/STATUS_BOARD.md',0,None),
                         ('ARCH',TIER+'/BOARD_ARCHIVE.md',2952,None)):
    b=open(path,'rb').read()
    print("%-6s bytes=%-8d cr=%-5d sha=%s"%(name,len(b),b.count(b'\r'),hashlib.sha256(b).hexdigest()[:16]))
b=open(TIER+'/STATUS_BOARD.md','rb').read()
print("BOARD lines=%d (>=260 triggers archive)"%b.count(b'\n'))
b=open(TIER+'/R17_R131_FACTINDEX_V607/FACT_INDEX.tsv','rb').read()
print("FACT V607 bytes=%d sha=%s cr=%d"%(len(b),hashlib.sha256(b).hexdigest()[:16],b.count(b'\r')))
