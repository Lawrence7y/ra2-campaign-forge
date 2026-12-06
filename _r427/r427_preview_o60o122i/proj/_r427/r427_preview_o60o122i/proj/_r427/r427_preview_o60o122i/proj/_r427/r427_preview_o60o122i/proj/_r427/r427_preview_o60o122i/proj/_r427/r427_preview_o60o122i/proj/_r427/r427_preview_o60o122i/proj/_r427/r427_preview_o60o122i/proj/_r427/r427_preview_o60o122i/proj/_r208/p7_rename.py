# -*- coding: utf-8 -*-
"""R208 p7：本轮新脚本改名为 r208 前缀（避免与历史轮同名文件混淆；不删除历史文件）
映射只覆盖本轮我创建的 M/P 系列；目标存在则跳过并报告。"""
import os, json, glob
BASE='/home/t628/projects/ra2-campaign-forge/_r208'
MINE=['m1_recon.py','m2_sites.py','m3_main.py','m4_bodies.py','m5_enclose.py','m6_rtti.py','m7_keys.py',
      'm8_readers.py','m9_class.py','m10_class2.py','m11_class3.py','m12_attr.py','m13_near.py','m14_owner.py',
      'm15_final.py','m16_recheck.py','m17_enclose2.py','m18_final.py','m19_entries.py','m20_reg.py','m21_callers.py',
      'p1_write.py','p2_write.py','p3_dedup.py','p4_board.py','p5_pin.py','p6_board_fix.py']
rep=[]
for f in MINE:
    src=os.path.join(BASE,f)
    if not os.path.exists(src): rep.append((f,'MISSING')); continue
    dst=os.path.join(BASE,'r208_'+f)
    if os.path.exists(dst): rep.append((f,'EXISTS_SKIP')); continue
    os.rename(src,dst); rep.append((f,'->'+os.path.basename(dst)))
print(json.dumps(rep,ensure_ascii=False,indent=1))
print('r208_ 前缀文件数',len(glob.glob(BASE+'/r208_*')))
