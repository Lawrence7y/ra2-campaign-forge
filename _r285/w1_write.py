#!/usr/bin/env python3
import hashlib, os, sys, time
BASE='/home/t628/projects/ra2-campaign-forge/'
BK=BASE+'R17_LEAD_BASELINE/'
R14=BASE+'lead/next_re_20261117_r14/R14_COMMON.md'
LED=BASE+'lead/GOAL_THREE_TARGETS_20261018.md'
LCK=BASE+'lead/LEAD_LOCK'
BRD=BASE+'lead/next_re_20261117_r14/STATUS_BOARD.md'
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(('PASS ' if c else 'FAIL ')+n+('  '+str(d) if d!='' else ''),flush=True)
def sha(b): return hashlib.sha256(b).hexdigest()
TS=str(int(time.time()))

R14_TXT = open(BASE+'_r285/sec_r14.txt').read()
LED_TXT = open(BASE+'_r285/sec_led.txt').read()
LOCK_TXT = open(BASE+'_r285/sec_lock.txt').read()
BOARD_TXT = open(BASE+'_r285/sec_board.txt').read()

def backup(path):
    b=open(path,'rb').read(); h=sha(b)
    dst=BK+os.path.basename(path)+'.r285.'+TS+'.bak'
    fd=os.open(dst, os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    os.write(fd,b); os.close(fd)
    chk('backup wx '+os.path.basename(path), sha(open(dst,'rb').read())==h, dst)
    return dst

def append(path, txt, cr_before, lf_before):
    b0=open(path,'rb').read()
    chk('pre sha/CR/LF '+os.path.basename(path),
        b0.count(b'\r')==cr_before and b0.count(b'\n')==lf_before,
        'CR=%d LF=%d bytes=%d'%(b0.count(b'\r'),b0.count(b'\n'),len(b0)))
    backup(path)
    assert '\r' not in txt and '`' not in txt
    new=b0+txt.encode()
    tmp=path+'.r285tmp'
    fd=os.open(tmp, os.O_WRONLY|os.O_CREAT|os.O_TRUNC); os.write(fd,new); os.close(fd)
    os.replace(tmp, path)
    b1=open(path,'rb').read()
    chk('readback ident '+os.path.basename(path), b1==new)
    chk('CR preserved '+os.path.basename(path), b1.count(b'\r')==cr_before, 'CR=%d'%b1.count(b'\r'))
    chk('LF delta '+os.path.basename(path), b1.count(b'\n')==lf_before+txt.count('\n'), 'LF=%d'%(b1.count(b'\n')))

append(R14, R14_TXT, 1081, 20049)
append(LED, LED_TXT, 337, 51944)
append(LCK, LOCK_TXT, 137, 12103)
append(BRD, BOARD_TXT, 0, 219)
print('TOTAL PASS=%d FAIL=%d'%(sum(1 for _,c in res if c), sum(1 for _,c in res if not c)))
sys.exit(0 if all(c for _,c in res) else 1)
