"""R248 m23: the terminal line carried a byte count computed from the un-substituted template
(shorter than the real numbers).  Regenerate it by FIXED POINT from the pre-line backup."""
import hashlib, os, time, glob
BASE='/home/t628/projects/ra2-campaign-forge'
L=BASE+'/lead/next_re_20261117_r14'; BL=L+'/R17_LEAD_BASELINE'; P=L+'/STATUS_BOARD.md'
bak=sorted(glob.glob(BL+'/SUPERSEDED.r248_board_finalline.*.bak'))[-1]
old=open(bak,'rb').read()
assert len(old)==56649 and old.count(b'\r')==0
tmpl=('\n**本轮终态（收口实测，非预估）.** R14_COMMON §2.294 **{rcy} B / CR 1081 / {rcl} 行**；'
 'GOAL §1345 **{gly} B / CR 337**；LEAD_LOCK **QZBK / {lky} B / CR 137**；本文件写本行后 **{bl} 行 / {bb} B / CR 0**'
 '（≤300，开局 254 行 < 260 故未归档，BOARD_ARCHIVE 保持 **2030974 B / CR 2952**）；门禁 `check_disc.py` '
 '**0 FAIL / exit 0**（live checks 31），C16 地板由 **281 → 282 节**（新增 `294: 3382` = 实测正文 6764 B 的一半），'
 '表 sha `3e7e4bdd7da3f350` → `3686b624c956d7f5` 已重钉；负控：把 §2.294 正文截成标题行后门禁 exit 1 并点名 '
 '`(294, 328, 3382)`，从备份恢复后 sha 精确回到 `f8cff04e03a5`、正控 exit 0。防 OOM：无 `detail=True`、'
 '无全段 `md.disasm`，E1 与主会话 s11 各自 `disasm_lite` 64KB 分块跑完 1150117 条指令；'
 '收口 `pgrep -f _r248_r17` 为 0；并发峰值 2 ≤ MAX_SUBAGENTS。\n')
opt=dict(rcy=2635331,rcl=18418,gly=5864377,lky=1990962,bl=280)
bb=0
for _ in range(10):
    out=tmpl.format(bb=bb,**opt); nb=len(old)+len(out.encode())
    if nb==bb: break
    bb=nb
out=tmpl.format(bb=bb,**opt)
assert len(old)+len(out.encode())==bb
assert ('/ %d B / CR 0**'%bb) in out
line=out.encode(); assert b'\r' not in line
new=old+line
assert new.count(b'\n')<=300
assert new.count(b'\n')==280
stamp=time.strftime('%Y%m%d_%H%M%S')
b2='%s/SUPERSEDED.r248_board_fixline.%s.bak'%(BL,stamp)
cur=open(P,'rb').read()
fd=os.open(b2, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
with os.fdopen(fd,'wb') as f: f.write(cur)
open(P,'wb').write(new)
back=open(P,'rb').read()
assert back==new
print('FIXED: board %d B / %d lines / cr %d ; claimed %d B ; self-consistent %s'
      %(len(back),back.count(b'\n'),back.count(b'\r'),bb,('/ %d B / CR 0**'%len(back)) in back.decode()))
