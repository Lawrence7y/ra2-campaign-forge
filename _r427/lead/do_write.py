#!/usr/bin/env python3
"""R427 disciplined one-shot write. wx backup -> sha/CR assert -> write -> readback."""
import os,hashlib,datetime,sys
BASE='/home/t628/projects/ra2-campaign-forge'
BAK=os.path.join(BASE,'R17_LEAD_BASELINE')
D=os.path.join(BASE,'lead/next_re_20261117_r14')
TARGETS={
 'R14':(os.path.join(D,'R14_COMMON.md'),1081),
 'LED':(os.path.join(BASE,'lead/GOAL_THREE_TARGETS_20261018.md'),337),
 'LOCK':(os.path.join(BASE,'lead/LEAD_LOCK'),137),
 'BOARD':(os.path.join(D,'STATUS_BOARD.md'),0),
 'GATE':(os.path.join(D,'check_disc.py'),0),
}
def sha(b):return hashlib.sha256(b).hexdigest()
STAMP=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
new={k:open(os.path.join(BASE,'_r427/lead/final_'+k+'.bin'),'rb').read() for k in TARGETS}
# Phase 1: wx backups + old sha/CR assertions (GATE/BOARD restored sha known)
expect_sha={'R14':'a3e68ebf4cec074c971c09f3c7f5067cd8407c18f0c3eb3d060ffaff0280fed6',
            'LED':'fa9206eff3032117c59502aadc069aef4a80e92cd1838c3fbee273d6fa6bbce0',
            'LOCK':'4be04c244098e2c91e346bd9cf16baffc79254cf9d5d03676c7bacd2bcecd92f',
            'BOARD':'f58a0d00ef6f','GATE':'701a374fea34'}
for k,(p,cr) in TARGETS.items():
    old=open(p,'rb').read()
    assert old.count(b'\r')==cr,(k,'old CR',old.count(b'\r'),cr)
    assert sha(old).startswith(expect_sha[k]),(k,'old sha',sha(old)[:16],expect_sha[k])
    bp=os.path.join(BAK,'%s_R427_%s_%s.bak'%(STAMP,k,sha(old)[:12]))
    with open(bp,'xb') as f:f.write(old)
    print('BACKUP',k,os.path.basename(bp),sha(old)[:16])
# Phase 2: one-shot writes
for k,(p,cr) in TARGETS.items():
    b=new[k]
    assert b.count(b'\r')==cr,(k,'new CR',b.count(b'\r'),cr)
    with open(p,'wb') as f:f.write(b)
# Phase 3: readback
for k,(p,cr) in TARGETS.items():
    b=open(p,'rb').read()
    assert b==new[k],(k,'readback mismatch')
    print('WRITE OK',k,'sha',sha(b)[:16],'CR',b.count(b'\r'),'bytes',len(b))
print('ALL WRITES DONE')
