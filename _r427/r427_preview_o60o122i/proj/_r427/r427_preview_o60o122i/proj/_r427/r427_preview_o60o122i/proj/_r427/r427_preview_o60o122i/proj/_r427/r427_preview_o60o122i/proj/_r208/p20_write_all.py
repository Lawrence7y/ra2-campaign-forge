# -*- coding: utf-8 -*-
"""R208 第三段落盘：四件套一次性写入 + 回读校验。
纪律：R17_LEAD_BASELINE/ 内 wx 独占建备份 -> 断言旧 sha256 与 CR -> 一次性写 -> 回读校验。
"""
import io,os,sys,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/R17_LEAD_BASELINE'
R14=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=ROOT+'/lead/LEAD_LOCK'
BRD=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
def rb(p): return open(p,'rb').read()
def txt(p): return io.open(p,encoding='utf-8',newline='').read()
def sha(b): return hashlib.sha256(b).hexdigest()
EXP={R14:('2.240',1081),GOAL:('§1290',337),LOCK:('QZI',137),BRD:('208 轮',0),ARCH:('',2952)}
def preflight():
    for p,(tok,cr) in EXP.items():
        b=rb(p); s=sha(b)
        assert b.count(b'\r')==cr, (p,'CR',b.count(b'\r'),cr)
        if tok: assert tok in b.decode('utf-8'), (p,'missing anchor',tok)
        print('PRE OK %-58s CR=%-4d sha=%s'%(os.path.basename(p),cr,s[:12]))
    return {p:sha(rb(p)) for p in EXP}
def backup(p,tag):
    b=rb(p); base=os.path.basename(p)
    dst='%s/R208q_%s_%s_%s.bak'%(BASE,tag,base,sha(b)[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    assert sha(rb(dst))==sha(b), 'backup mismatch'
    print('BAK %-62s -> %s'%(base,os.path.basename(dst)))
    return dst
if __name__=='__main__':
    preflight()
