#!/usr/bin/env python3
"""R427 main-session independent recompute. All numbers measured, never guessed.
Run once; prints PASS/FAIL lines and writes JSON summary.
"""
import os,hashlib,struct,sys,json,subprocess
BASE='/home/t628/projects/ra2-campaign-forge'
D=os.path.join(BASE,'lead/next_re_20261117_r14')
EXE=os.path.join(BASE,'ra2bench/gamemd.exe')
GATE=os.path.join(D,'check_disc.py')
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')
P=[]; F=[]
def ok(n,cond,detail=''):
    (P if cond else F).append((n,detail))
    print(('PASS' if cond else 'FAIL'),n,detail)
# --- 1. EXE identity and sections ---
ex=open(EXE,'rb').read()
ok('EXE sha256',sha(ex)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(ex)[:16])
try:
    import pefile
    pe=pefile.PE(data=ex)
    ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+ib,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
    ok('section count',len(secs)==5,str(len(secs)))
    txt=[s for s in secs if s[0]=='.text'][0]
    rda=[s for s in secs if s[0]=='.rdata'][0]
    ok('.text range',txt[1]==0x401000 and txt[2]==0x3df38d,'%x %x'%(txt[1],txt[2]))
    ok('.rdata range',rda[1]==0x7e1000 and rda[2]==0x30074,'%x %x'%(rda[1],rda[2]))
    def off(va):
        for nm,v,vs,ptr,rs in secs:
            if v<=va<v+vs: return ptr+(va-v)
        return None
except Exception as e:
    ok('pefile',False,str(e)); off=lambda va:None
# --- 2. 0x7e1668 20-dword table ---
expected=[0x00401950,0x00401940,0x0047ae10,0x0065d150,0x0065d190,0x00431f10,0x00431f30,0x0047aab0,0x0047af10,0x004322a0,0x004324b0,0x004325a0,0x00432050,0x004325c0,0x0065d1f0,0x0065d240,0x0065ca70,0x007fa590,0x004019a0,0x00401940]
tab=[]
for i in range(20):
    o=off(0x7e1668+4*i)
    tab.append(struct.unpack_from('<I',ex,o)[0] if o is not None else None)
ok('20 dwords',tab==expected,'mismatch at %s'%[i for i,(a,b) in enumerate(zip(tab,expected)) if a!=b])
ok('table +8 = 0x47ae10',tab[2]==0x47ae10)
ok('table +0x20 = 0x47af10',tab[8]==0x47af10)
ok('table index2 (+8) = 0x47af10 (NO: af10 is index8/+0x20)',tab[8]==0x47af10)  # correct index
ok('table +0x40 (index 16) = 0x65ca70',tab[16]==0x65ca70)
# --- 3. byte anchors ---
ok('0x47af22 8b06',ex[off(0x47af22):off(0x47af22)+2]==b'\x8b\x06')
ok('0x47af2a ff5040',ex[off(0x47af2a):off(0x47af2a)+3]==b'\xff\x50\x40')
ok('0x47af3d 8b16',ex[off(0x47af3d):off(0x47af3d)+2]==b'\x8b\x16')
ok('0x47af42 ff5208',ex[off(0x47af42):off(0x47af42)+3]==b'\xff\x52\x08')
ok('write vptr c70668167e00 @0x47a9e3',ex[off(0x47a9e3):off(0x47a9e3)+6]==bytes.fromhex('c70668167e00'))
ok('wrong anchor 0x47a9d1 not c706',ex[off(0x47a9d1):off(0x47a9d1)+2]!=bytes.fromhex('c706'))
# --- 4. invariants baseline (post-archive) ---
expect={'R14':(os.path.join(D,'R14_COMMON.md'),1081),'LED':(os.path.join(BASE,'lead/GOAL_THREE_TARGETS_20261018.md'),337),
        'LOCK':(os.path.join(BASE,'lead/LEAD_LOCK'),137),'BOARD':(os.path.join(D,'STATUS_BOARD.md'),0),
        'ARCHIVE':(os.path.join(D,'BOARD_ARCHIVE.md'),2952)}
for k,(p,c) in expect.items():
    b=open(p,'rb').read()
    ok(k+' CR',cr(b)==c,'%d'%cr(b))
sb=open(expect['BOARD'][0],'rb').read()
ok('board lines <=260',sb.count(b'\n')<=260,'%d'%sb.count(b'\n'))
# --- 5. gate baseline ---
g=open(GATE,'rb').read()
ok('gate CR 0',cr(g)==0)
r=subprocess.run([sys.executable,GATE],capture_output=True,text=True,cwd=BASE,timeout=180) if '--no-gate' not in sys.argv else None
if r:
    ok('gate baseline exit 0',r.returncode==0,'exit %d'%r.returncode)
    ok('gate baseline FAIL 0',r.returncode==0,'[exit 0] in output: %s'%('[exit 0]' in r.stdout))
    for needle in ('C16d floor-table pin','C16 per-section floors','C19 fact-layer link','C20 three-way ledger path'):
        ok('gate note '+needle.split()[0],needle in r.stdout,'')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({'pass':len(P),'fail':len(F),'failures':F,'table':tab},open(os.path.join(BASE,'_r427/lead/recompute.json'),'w'),indent=2)
sys.exit(1 if F else 0)
