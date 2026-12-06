# -*- coding: utf-8 -*-
"""R215 四件套写入：R14_COMMON §2.261 / GOAL §1311 / LEAD_LOCK QZAD / STATUS_BOARD 第215轮
纪律：wx 独占备份 -> 断言旧 sha256 与 CR -> 一次性写入 -> 回读校验 CR 不变。
本脚本只做备份+CR 断言，正文写入在 p2/p3/p4/p5 分步执行。"""
import os,sys,hashlib,datetime
BASE='/home/t628/projects/ra2-campaign-forge'
F={'R14':BASE+'/lead/next_re_20261117_r14/R14_COMMON.md',
   'GOAL':BASE+'/lead/GOAL_THREE_TARGETS_20261018.md',
   'LOCK':BASE+'/lead/LEAD_LOCK',
   'BOARD':BASE+'/lead/next_re_20261117_r14/STATUS_BOARD.md',
   'ARCH':BASE+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'}
EXP_CR={'R14':1081,'GOAL':337,'LOCK':137,'BOARD':0,'ARCH':2952}
def stat(p):
    b=open(p,'rb').read()
    return dict(cr=b.count(b'\r'),lf=b.count(b'\n'),bytes=len(b),sha=hashlib.sha256(b).hexdigest())
s={k:stat(p) for k,p in F.items()}
print('== 当前状态 ==')
for k,v in s.items():
    print('  %-6s CR=%d(exp %d) LF=%d bytes=%d sha=%s'%(k,v['cr'],EXP_CR[k],v['lf'],v['bytes'],v['sha'][:12]))
bad=[k for k in F if s[k]['cr']!=EXP_CR[k]]
print('CR 断言:', 'PASS' if not bad else 'FAIL '+str(bad))
if bad: sys.exit(1)
print('\nBOARD 行数=%d  (>=260 需归档: %s)'%(s['BOARD']['lf'], s['BOARD']['lf']>=260))
print('\n== 备份 sha 记账（供后续逐步断言）==')
for k in F: print('  %s_SHA=%s'%(k,s[k]['sha']))
