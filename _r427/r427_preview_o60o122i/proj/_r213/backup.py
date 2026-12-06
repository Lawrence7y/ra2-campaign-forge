# -*- coding: utf-8 -*-
"""R213 写入前 wx 独占备份 + 断言旧 sha256/CR"""
import sys,os,hashlib,shutil,datetime
BK='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
tag=sys.argv[1]
files={
 'R14':'/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md',
 'GOAL':'/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md',
 'LOCK':'/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK',
 'BOARD':'/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/STATUS_BOARD.md',
 'ARCH':'/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/BOARD_ARCHIVE.md',
}
exp={'R14':(1081,'7dd96363faf7a96e'),'GOAL':(337,'2fe3086504e76889'),'LOCK':(137,'ec83639d54fea581'),
     'BOARD':(0,'73276220bc936a75'),'ARCH':(2952,None)}
ok=True
for k,p in files.items():
    b=open(p,'rb').read()
    cr=b.count(b'\r'); sha=hashlib.sha256(b).hexdigest()
    ecr,esha=exp[k]
    good=(cr==ecr) and (esha is None or sha.startswith(esha))
    dst=os.path.join(BK,'%s.before_%s_%s.bak'%(os.path.basename(p),tag,datetime.date.today().strftime('%Y%m%d')))
    if os.path.exists(dst):
        print('EXISTS %s'%dst); ok=False; continue
    with open(dst,'xb') as f: f.write(b)
    rb=open(dst,'rb').read()
    print('%-6s cr=%d(%s) sha=%s backup=%s verify=%s'%(k,cr,'OK' if cr==ecr else 'BAD',sha[:16],os.path.basename(dst),hashlib.sha256(rb).hexdigest()==sha))
    ok = ok and good and hashlib.sha256(rb).hexdigest()==sha
print('BACKUP_OK=%s'%ok)
