#!/usr/bin/env python3
"""R426 disciplined one-shot write. wx backup -> sha/CR assert -> write -> readback."""
import os,hashlib,datetime,sys
BASE="/home/t628/projects/ra2-campaign-forge"
BAK=os.path.join(BASE,"R17_LEAD_BASELINE")
D=os.path.join(BASE,"lead/next_re_20261117_r14")
TARGETS={
 "R14":(os.path.join(D,"R14_COMMON.md"),1081),
 "LED":(os.path.join(BASE,"lead/GOAL_THREE_TARGETS_20261018.md"),337),
 "LOCK":(os.path.join(BASE,"lead/LEAD_LOCK"),137),
 "BOARD":(os.path.join(D,"STATUS_BOARD.md"),0),
 "GATE":(os.path.join(D,"check_disc.py"),0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
STAMP=datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
# read prepared new bytes
new={}
for k in TARGETS:
    new[k]=open(os.path.join(BASE,"_r426/lead/final_"+k+".bin"),"rb").read()
# ---- phase 1: create wx backups and assert old state ----
for k,(p,cr) in TARGETS.items():
    old=open(p,'rb').read()
    assert old.count(b'\r')==cr, (k,"old CR mismatch",old.count(b'\r'),cr)
    tag={"R14":"R14","LED":"LED","LOCK":"LOCK","BOARD":"BOARD","GATE":"GATE"}[k]
    bp=os.path.join(BAK,"%s_%s_%s_%s.bak"%(STAMP,"R426A" if k=="GATE" else "R426",tag,sha(old)[:12]))
    with open(bp,'xb') as f: f.write(old)
    print("BACKUP",k,"->",os.path.basename(bp),"sha",sha(old)[:16],"CR",cr)
# ---- phase 2: one-shot writes ----
for k,(p,cr) in TARGETS.items():
    b=new[k]
    assert b.count(b'\r')==cr, (k,"new CR mismatch",b.count(b'\r'),cr)
    with open(p,'wb') as f: f.write(b)
# ---- phase 3: readback verify ----
for k,(p,cr) in TARGETS.items():
    b=open(p,'rb').read()
    assert b==new[k], (k,"readback mismatch")
    print("WRITE OK",k,"sha",sha(b)[:16],"CR",b.count(b'\r'),"bytes",len(b))
print("ALL WRITES DONE")
