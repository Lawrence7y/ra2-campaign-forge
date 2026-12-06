"""R230 落盘：四件套 + 备份 + CR 断言 + sha256 回读。"""
import hashlib, os, shutil, sys, time

BASE='/home/t628/projects/ra2-campaign-forge'
B15=BASE+'/R17_LEAD_BASELINE'
R14=BASE+'/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL=BASE+'/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK=BASE+'/lead/LEAD_LOCK'
BOARD=BASE+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH=BASE+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'

def stat(p):
    b=open(p,'rb').read()
    return len(b), b.count(b'\r'), b.count(b'\n'), hashlib.sha256(b).hexdigest()

def backup(p, tag):
    ts=time.strftime('%Y%m%d_%H%M%S')
    dst='%s/%s.before_%s_%s.bak'%(B15, os.path.basename(p), tag, ts)
    fd=os.open(dst, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    return dst

def expect(p, cr):
    n,c,lf,sha=stat(p)
    assert c==cr, '%s CR=%d expected %d'%(p,c,cr)
    return n,c,lf,sha

def append(p, text, cr_expect):
    n0,c0,lf0,sha0=expect(p, cr_expect)
    bk=backup(p,'r230')
    assert stat(bk)[3]==sha0, 'backup sha mismatch'
    with open(p,'ab') as f: f.write(text.encode('utf-8'))
    n1,c1,lf1,sha1=stat(p)
    assert c1==cr_expect, 'CR changed %d->%d'%(c0,c1)
    assert n1==n0+len(text.encode('utf-8')), 'size %d+%d != %d'%(n0,len(text.encode('utf-8')),n1)
    print('OK %s  bytes %d->%d  CR %d  lf %d->%d  sha %s->%s  bak=%s'%(
        os.path.basename(p), n0,n1,c1,lf0,lf1,sha0[:12],sha1[:12],os.path.basename(bk)))
    return bk, sha0, sha1
