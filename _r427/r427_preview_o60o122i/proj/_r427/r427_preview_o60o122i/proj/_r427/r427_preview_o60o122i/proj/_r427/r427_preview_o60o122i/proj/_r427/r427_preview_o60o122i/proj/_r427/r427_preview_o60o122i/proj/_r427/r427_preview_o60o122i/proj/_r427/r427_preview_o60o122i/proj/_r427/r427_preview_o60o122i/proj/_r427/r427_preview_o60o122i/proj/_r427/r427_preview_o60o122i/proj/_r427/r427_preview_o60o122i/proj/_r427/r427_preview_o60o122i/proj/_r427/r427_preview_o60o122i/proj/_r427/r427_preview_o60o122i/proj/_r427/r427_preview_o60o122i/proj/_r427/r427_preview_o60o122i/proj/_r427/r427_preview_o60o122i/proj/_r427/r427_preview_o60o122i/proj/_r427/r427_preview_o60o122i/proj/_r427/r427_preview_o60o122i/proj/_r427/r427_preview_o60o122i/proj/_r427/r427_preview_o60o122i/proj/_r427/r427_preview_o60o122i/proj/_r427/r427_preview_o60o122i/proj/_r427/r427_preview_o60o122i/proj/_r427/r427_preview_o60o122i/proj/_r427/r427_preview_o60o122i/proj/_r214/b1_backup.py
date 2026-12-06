# -*- coding: utf-8 -*-
"""R214 写入前 wx 独占备份 + 断言旧 sha256/CR"""
import sys,os,hashlib,datetime
BK='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
tag=sys.argv[1] if len(sys.argv)>1 else 'r214'
files={
 'R14':'/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md',
 'GOAL':'/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md',
 'LOCK':'/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK',
 'BOARD':'/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/STATUS_BOARD.md',
 'ARCH':'/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/BOARD_ARCHIVE.md',
}
exp={'R14':1081,'GOAL':337,'LOCK':137,'BOARD':0,'ARCH':2952}
ok=True
for k,p in files.items():
    b=open(p,'rb').read(); cr=b.count(b'\r'); sha=hashlib.sha256(b).hexdigest()
    dst=os.path.join(BK,'%s.before_%s_%s.bak'%(os.path.basename(p),tag,datetime.date.today().strftime('%Y%m%d')))
    if os.path.exists(dst): print('EXISTS %s'%dst); ok=False; continue
    with open(dst,'xb') as f: f.write(b)
    rb=open(dst,'rb').read()
    v=hashlib.sha256(rb).hexdigest()==sha
    print('%-6s cr=%d(%s) bytes=%d sha=%s backup_ok=%s'%(k,cr,'OK' if cr==exp[k] else 'BAD',len(b),sha[:16],v))
    ok = ok and cr==exp[k] and v
print('BACKUP_OK=%s'%ok)
