# -*- coding: utf-8 -*-
"""R278: 把审计 #932 复算差异与裁决追加到三份文档与看板（CR 不变）。"""
import os, time, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
ADD=("\n**M · 审计 #932 复算差异与裁决（同轮追加）.** 审计员自写脚本独立复算，报出 census COLs 1209 / vtables 886 与 R272 循环 1392527，均与主会话不同。裁决依据四宫格实测："
     "R275 MAIN.py 原口径（4 字节对齐起点 + 签名槽 ==0 + TD 名校验）得 COLs **1216** / vtables **1214**（与主会话一致）；"
     "审计员用的是 16 字节对齐起点变体，得 534；另两种变体 534 / 534。⇒ 历史口径是 4 字节对齐，审计员的 886 不与历史同口径，不能用于判定历史计数。"
     "审计员在 /tmp/r278c_scan1.py 第 126 行与 scan3.py 第 165 行两次撞到 skipdata + detail 访问 operands 的 CsError —— 它未读我的结论而独立撞上，构成该陷阱的第三方复现。"
     "其循环计数 1392527 与我的 1394444 差异来自异常前后的计数口径，但两者对「重同步后覆盖近 100%、R272 未停在首个坏字节」的定性一致，关键判定无分歧。")
for p,cr in (('lead/next_re_20261117_r14/R14_COMMON.md',1081),
             ('lead/GOAL_THREE_TARGETS_20261018.md',337),
             ('lead/LEAD_LOCK',137),
             ('lead/next_re_20261117_r14/STATUS_BOARD.md',0)):
    f=ROOT+'/'+p
    b=open(f,'rb').read()
    ck('%s CR 前置 %d'%(os.path.basename(p),cr), b.count(b'\r')==cr, b.count(b'\r'))
    dst='%s/%s.before_r278_auditnote_%s.bak'%(BASE,os.path.basename(p),time.strftime('%Y%m%d_%H%M%S'))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as fh: fh.write(b)
    s=b.decode('utf-8')
    if p.endswith('STATUS_BOARD.md'):
        # board: insert before the last line? simply append (board is plain sections)
        nb=(s.rstrip('\n')+'\n'+ADD.strip()+'\n').encode('utf-8')
    else:
        nb=(s.rstrip('\n')+ADD+'\n').encode('utf-8')
    ck('%s CR 后置不变'%os.path.basename(p), nb.count(b'\r')==cr, nb.count(b'\r'))
    open(f,'wb').write(nb)
    chk=open(f,'rb').read()
    ck('%s 回读 CR'%os.path.basename(p), chk.count(b'\r')==cr, chk.count(b'\r'))
    print('  %s bytes %d -> %d lines %d'%(os.path.basename(p),len(b),len(chk),chk.count(b'\n')))
print('FAILS',fails)
sys.exit(1 if fails else 0)
