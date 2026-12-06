#!/usr/bin/env python3
"""In-place gate preview: temporarily swap prepared bytes, run gate, ALWAYS restore.
No permanent writes. Asserts old sha before restore."""
import os,hashlib,subprocess,sys
BASE='/home/t628/projects/ra2-campaign-forge'
D=os.path.join(BASE,'lead/next_re_20261117_r14')
P={'R14':os.path.join(D,'R14_COMMON.md'),'LED':os.path.join(BASE,'lead/GOAL_THREE_TARGETS_20261018.md'),
   'LOCK':os.path.join(BASE,'lead/LEAD_LOCK'),'BOARD':os.path.join(D,'STATUS_BOARD.md'),
   'GATE':os.path.join(D,'check_disc.py')}
old={k:open(p,'rb').read() for k,p in P.items()}
new={k:open(os.path.join(BASE,'_r427/lead/final_'+k+'.bin'),'rb').read() for k in P}
try:
    for k,p in P.items():
        open(p,'wb').write(new[k])
    r=subprocess.run([sys.executable,P['GATE']],capture_output=True,text=True,cwd=BASE,timeout=180)
    out=r.stdout+r.stderr
    print('PREVIEW exit',r.returncode)
    for l in out.split('\n'):
        if any(x in l for x in ('FAIL','[exit','C16d','C16 per-section','C19 fact','C20 three','C10 self-check')):
            print(' ',l)
    ok=(r.returncode==0 and 'FAIL' not in out)
finally:
    for k,p in P.items():
        open(p,'wb').write(old[k])
        assert open(p,'rb').read()==old[k],('restore failed',k)
print('RESTORED all',[(k,hashlib.sha256(old[k]).hexdigest()[:12]) for k in P])
sys.exit(0 if ok else 1)
