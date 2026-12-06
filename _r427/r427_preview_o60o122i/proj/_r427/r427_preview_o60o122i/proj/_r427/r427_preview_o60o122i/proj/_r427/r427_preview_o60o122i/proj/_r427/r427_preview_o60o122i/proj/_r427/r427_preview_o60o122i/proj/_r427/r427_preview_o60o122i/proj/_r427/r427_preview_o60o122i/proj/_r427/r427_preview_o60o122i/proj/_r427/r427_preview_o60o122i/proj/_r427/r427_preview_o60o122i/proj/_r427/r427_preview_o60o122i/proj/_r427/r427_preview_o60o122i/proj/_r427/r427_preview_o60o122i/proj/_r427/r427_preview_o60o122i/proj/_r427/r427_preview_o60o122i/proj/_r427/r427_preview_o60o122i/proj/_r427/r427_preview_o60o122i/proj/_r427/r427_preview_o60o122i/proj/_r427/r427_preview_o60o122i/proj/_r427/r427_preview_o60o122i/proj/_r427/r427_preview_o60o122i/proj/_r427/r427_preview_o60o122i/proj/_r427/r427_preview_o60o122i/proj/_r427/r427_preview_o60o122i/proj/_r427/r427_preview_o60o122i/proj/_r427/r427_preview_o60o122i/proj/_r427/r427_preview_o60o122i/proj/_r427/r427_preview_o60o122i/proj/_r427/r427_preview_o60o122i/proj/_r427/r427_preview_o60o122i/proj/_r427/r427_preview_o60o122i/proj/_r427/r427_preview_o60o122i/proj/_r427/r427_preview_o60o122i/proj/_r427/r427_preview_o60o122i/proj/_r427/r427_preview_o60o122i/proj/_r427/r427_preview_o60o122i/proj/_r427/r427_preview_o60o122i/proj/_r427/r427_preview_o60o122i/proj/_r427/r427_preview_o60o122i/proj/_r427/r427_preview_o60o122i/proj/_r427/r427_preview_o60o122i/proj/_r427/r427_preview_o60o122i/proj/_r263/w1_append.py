import os,io,hashlib,datetime,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path,tag):
    b=open(path,'rb').read()
    if b.count(b'\r')>0 and not path.endswith('R14_COMMON.md'):
        pass
    dst=os.path.join(BASE, os.path.basename(path)+'.before_r263_%s_%s.bak'%(tag,datetime.datetime.now().strftime('%Y%m%d_%H%M%S')))
    fd=os.open(dst, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return dst, b
def append(path, text, want_cr, tag):
    old=open(path,'rb').read(); old_sha=sha(old); old_cr=old.count(b'\r')
    assert old_cr==want_cr, 'CR pre %d != %d for %s'%(old_cr,want_cr,path)
    dst,_=backup(path,tag)
    assert sha(open(dst,'rb').read())==old_sha, 'backup sha mismatch'
    assert open(dst,'rb').read().count(b'\r')==want_cr
    new=old+text.encode('utf-8')
    open(path,'wb').write(new)
    rb=open(path,'rb').read()
    assert rb.count(b'\r')==want_cr, 'CR post %d != %d'%(rb.count(b'\r'),want_cr)
    assert rb.startswith(old), 'prefix changed'
    assert sha(rb)==sha(new)
    print('OK %-22s sha %s -> %s  bytes %d -> %d  CR=%d  bak=%s'%(
        os.path.basename(path), old_sha[:12], sha(rb)[:12], len(old), len(rb), rb.count(b'\r'), os.path.basename(dst)))
    return old_sha, sha(rb)
if __name__=='__main__':
    print('helper ready')
