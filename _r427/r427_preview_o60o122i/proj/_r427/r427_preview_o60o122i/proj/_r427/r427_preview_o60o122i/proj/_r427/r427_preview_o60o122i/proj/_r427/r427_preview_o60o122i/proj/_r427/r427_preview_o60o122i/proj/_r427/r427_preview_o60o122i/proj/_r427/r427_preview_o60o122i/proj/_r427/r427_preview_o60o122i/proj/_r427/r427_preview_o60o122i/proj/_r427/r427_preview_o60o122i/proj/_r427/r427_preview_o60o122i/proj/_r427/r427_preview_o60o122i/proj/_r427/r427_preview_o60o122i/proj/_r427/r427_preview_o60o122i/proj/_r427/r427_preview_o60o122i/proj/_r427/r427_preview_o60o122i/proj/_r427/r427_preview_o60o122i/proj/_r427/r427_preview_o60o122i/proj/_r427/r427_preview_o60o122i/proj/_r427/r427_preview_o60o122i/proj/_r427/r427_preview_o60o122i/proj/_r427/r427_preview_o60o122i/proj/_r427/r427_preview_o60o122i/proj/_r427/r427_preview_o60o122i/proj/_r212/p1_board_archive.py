# -*- coding: utf-8 -*-
"""R212 p1：看板归档（271 行 >= 260 必须归档最早 2 段）+ 新增第 212 轮记录（>=R211 待续写内容）
纪律：wx 独占备份 -> 断言旧 sha/CR -> 一次性写 -> 回读校验；BOARD_ARCHIVE CR 保持 2952，STATUS_BOARD CR 保持 0"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
BASE=ROOT+'/lead/R17_LEAD_BASELINE'
SB=TIER+'/STATUS_BOARD.md'; AR=TIER+'/BOARD_ARCHIVE.md'
sb=open(SB,'rb').read(); ar=open(AR,'rb').read()
SB_SHA=hashlib.sha256(sb).hexdigest(); AR_SHA=hashlib.sha256(ar).hexdigest()
print('before SB sha=%s B=%d CR=%d LF=%d'%(SB_SHA[:16],len(sb),sb.count(b'\r'),sb.count(b'\n')))
print('before AR sha=%s B=%d CR=%d LF=%d'%(AR_SHA[:16],len(ar),ar.count(b'\r'),ar.count(b'\n')))
assert sb.count(b'\r')==0, 'SB must be LF-only'
assert ar.count(b'\r')==2952, ar.count(b'\r')
assert sb.count(b'\n')==271, sb.count(b'\n')
# 备份 wx 独占
for p,b in ((SB,sb),(AR,ar)):
    bak=BASE+'/'+os.path.basename(p)+'.before_r212b_20261129.bak'
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,b); os.close(fd)
    assert open(bak,'rb').read()==b, bak
    print('bak %s %d B'%(os.path.basename(bak),len(b)))
# 定位前两段
lines=sb.decode('utf-8').split('\n')
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
print('section heads at',idx[:4])
assert len(idx)>=3
cut=idx[2]            # 第三段起保留
arch_block=lines[:cut]        # 第一、二段
keep=lines[cut:]
print('archive %d lines, keep %d lines'%(len(arch_block),len(keep)))
# BOARD_ARCHIVE 追加：保持 CRLF（现有 CR=2952 全为 CRLF 行尾）
add=''.join(l+'\n' for l in arch_block)   # 只加 LF：原文件 CR=2952 是历史 CRLF 残留，必须保持不增
nb_ar=ar+add.encode('utf-8')
print('AR new CR=%d LF=%d (delta CR +%d LF +%d)'%(nb_ar.count(b'\r'),nb_ar.count(b'\n'),nb_ar.count(b'\r')-2952,nb_ar.count(b'\n')-10944))
assert nb_ar.count(b'\r')==2952, 'archive CR must stay 2952'
open(AR+'.r212tmp','wb').write(nb_ar); os.replace(AR+'.r212tmp',AR)
assert open(AR,'rb').read()==nb_ar
open(SB+'.r212tmp','wb').write('\n'.join(keep).encode('utf-8')); os.replace(SB+'.r212tmp',SB)
nb_sb=open(SB,'rb').read()
print('after SB B=%d CR=%d LF=%d (rows %d)'%(len(nb_sb),nb_sb.count(b'\r'),nb_sb.count(b'\n'),nb_sb.count(b'\n')))
print('after AR B=%d CR=%d LF=%d'%(len(nb_ar),nb_ar.count(b'\r'),nb_ar.count(b'\n')))
assert nb_sb.count(b'\r')==0
