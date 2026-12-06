# -*- coding: utf-8 -*-
import sys,os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
def upd(path, old_sha, old_cr, text, must_end='\n\n'):
    b=open(path,'rb').read()
    sha=hashlib.sha256(b).hexdigest(); cr=b.count(b'\r')
    assert sha.startswith(old_sha), 'SHA MISMATCH %s %s'%(path,sha[:16])
    assert cr==old_cr, 'CR MISMATCH %s %d!=%d'%(path,cr,old_cr)
    assert b'\r' not in text.encode('utf8'), 'TEXT HAS CR'
    nb=b+text.encode('utf8')
    with open(path,'wb') as f: f.write(nb)
    rb=open(path,'rb').read()
    assert rb.count(b'\r')==old_cr, 'POST CR DRIFT'
    assert hashlib.sha256(rb).hexdigest()==hashlib.sha256(nb).hexdigest()
    print('%s OK bytes %d->%d cr=%d sha=%s'%(os.path.basename(path),len(b),len(nb),rb.count(b'\r'),hashlib.sha256(rb).hexdigest()[:16]))
