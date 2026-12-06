#!/usr/bin/env python3
"""R429 disciplined one-shot write. wx backup -> old sha/CR assert -> write -> readback."""
import os,hashlib,datetime,json,sys
BASE='/home/t628/projects/ra2-campaign-forge';BAK=os.path.join(BASE,'R17_LEAD_BASELINE');D=os.path.join(BASE,'lead/next_re_20261117_r14')
TARGETS={'R14':(os.path.join(D,'R14_COMMON.md'),1081),'LED':(os.path.join(BASE,'lead/GOAL_THREE_TARGETS_20261018.md'),337),
         'LOCK':(os.path.join(BASE,'lead/LEAD_LOCK'),137),'BOARD':(os.path.join(D,'STATUS_BOARD.md'),0),
         'ARCHIVE':(os.path.join(D,'BOARD_ARCHIVE.md'),2952),'GATE':(os.path.join(D,'check_disc.py'),0)}
def sha(b):return hashlib.sha256(b).hexdigest()
prep=json.load(open(os.path.join(BASE,'_r429/lead/prep.json')))
new={k:open(os.path.join(BASE,'_r429/lead/final_'+k+'.bin'),'rb').read() for k in TARGETS}
assert {k:sha(v) for k,v in new.items()}==prep['final_sha']
STAMP=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
for k,(p,cr) in TARGETS.items():
 old=open(p,'rb').read()
 assert sha(old)==prep['old_sha'][k],(k,'old sha',sha(old)[:16],prep['old_sha'][k][:16])
 assert old.count(b'\r')==cr,(k,'old CR',old.count(b'\r'),cr)
 bp=os.path.join(BAK,'%s_R429_%s_%s.bak'%(STAMP,k,sha(old)[:12]))
 with open(bp,'xb') as f:f.write(old)
 print('BACKUP',k,os.path.basename(bp),sha(old)[:16])
for k,(p,cr) in TARGETS.items():
 b=new[k];assert b.count(b'\r')==cr,(k,'new CR',b.count(b'\r'),cr)
 with open(p,'wb') as f:f.write(b)
for k,(p,cr) in TARGETS.items():
 b=open(p,'rb').read();assert b==new[k],(k,'readback mismatch')
 print('WRITE OK',k,'sha',sha(b)[:16],'CR',b.count(b'\r'),'bytes',len(b))
print('ALL WRITES DONE')
