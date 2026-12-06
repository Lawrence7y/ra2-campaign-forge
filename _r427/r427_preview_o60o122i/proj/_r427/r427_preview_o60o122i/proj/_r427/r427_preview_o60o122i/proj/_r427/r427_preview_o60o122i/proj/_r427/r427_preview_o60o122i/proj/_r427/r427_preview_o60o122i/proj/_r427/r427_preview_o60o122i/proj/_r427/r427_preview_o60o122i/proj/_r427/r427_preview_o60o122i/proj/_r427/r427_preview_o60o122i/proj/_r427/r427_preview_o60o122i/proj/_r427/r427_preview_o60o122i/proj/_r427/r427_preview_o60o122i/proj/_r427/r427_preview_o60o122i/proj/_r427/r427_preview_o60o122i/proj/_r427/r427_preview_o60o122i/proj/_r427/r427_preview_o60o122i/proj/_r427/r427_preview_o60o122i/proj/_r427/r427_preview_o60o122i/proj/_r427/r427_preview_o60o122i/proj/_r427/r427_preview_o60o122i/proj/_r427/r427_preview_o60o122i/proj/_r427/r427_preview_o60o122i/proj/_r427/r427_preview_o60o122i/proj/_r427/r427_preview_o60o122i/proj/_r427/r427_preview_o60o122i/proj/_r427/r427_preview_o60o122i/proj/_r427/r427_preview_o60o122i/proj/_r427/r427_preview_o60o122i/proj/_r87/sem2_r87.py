#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87 自否：判据 A（快照正文最大段 == N-1）到底能不能区分 H_OLD 与 H_NEW？
若两套语义都预测同一观测，则它**不是**语义证据 —— 必须自己否掉。只读。"""
print('假设 before_rNN 含正文段至 N-1（实测 35/35 成立）。两套语义各自的预测：')
print()
rows=[
 ('H_OLD  before_rNN = 第N轮【开始】前的板', '第N轮开始时第N轮段尚未写', '含至 N-1', '一致'),
 ('H_NEW  before_rNN = 第N轮【段追加前】的板（写作备份）', '追加前第N轮段尚未写', '含至 N-1', '一致'),
]
for a,b,c,d in rows:
    print('  %-46s %-34s 预测正文=%s  => %s'%(a,b,c,d))
print()
print('结论：判据 A 的两行预测**完全相同** ⇒ 它对 H_OLD vs H_NEW 的判别力 = 0。')
print('      R87 若不自己否掉它，就会把它当成「支持 H_OLD 的证据」—— 那是错的。')
print()
print('真正有判别力的观测必须让两套语义给出【互斥】预测。已知唯一的这类观测：')
print('  * 卡 mtime（派发在轮次开始）：H_OLD 预测 卡 >= before_rN，H_NEW 预测 卡 < before_rN')
print('  * 快照文件名时分秒 vs 卡 mtime 的相对次序（同一件事的两种读法）')
print()
print('因此判据 A 只能当【一致性检查】（表与快照体例不矛盾），不能当语义定论。')
