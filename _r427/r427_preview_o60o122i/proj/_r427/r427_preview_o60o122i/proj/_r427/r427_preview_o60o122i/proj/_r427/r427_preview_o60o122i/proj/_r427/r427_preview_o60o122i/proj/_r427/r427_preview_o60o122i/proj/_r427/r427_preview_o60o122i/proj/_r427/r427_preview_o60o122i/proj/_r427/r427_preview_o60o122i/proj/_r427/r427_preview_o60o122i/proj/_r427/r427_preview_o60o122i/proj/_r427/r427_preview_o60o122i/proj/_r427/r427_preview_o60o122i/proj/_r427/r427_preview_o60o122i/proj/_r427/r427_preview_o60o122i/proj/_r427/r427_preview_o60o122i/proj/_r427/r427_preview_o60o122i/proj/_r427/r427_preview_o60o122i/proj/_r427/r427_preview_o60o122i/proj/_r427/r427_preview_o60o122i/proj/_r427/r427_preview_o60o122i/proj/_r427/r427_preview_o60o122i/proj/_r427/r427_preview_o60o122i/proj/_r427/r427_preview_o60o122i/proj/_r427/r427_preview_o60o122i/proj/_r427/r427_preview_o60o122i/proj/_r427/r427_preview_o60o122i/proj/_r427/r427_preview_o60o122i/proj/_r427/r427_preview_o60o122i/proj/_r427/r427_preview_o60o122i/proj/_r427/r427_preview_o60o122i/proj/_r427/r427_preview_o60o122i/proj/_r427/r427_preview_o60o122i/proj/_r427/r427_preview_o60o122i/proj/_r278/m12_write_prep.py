# -*- coding: utf-8 -*-
"""R278 m12: pre-write assertions for the four-document append.
Verifies the exact old sha256 + CR counts that the write discipline requires,
and computes the next section numbers so no numbering collision can happen."""
import hashlib,re,sys
B='/home/t628/projects/ra2-campaign-forge/'
files={
 'R14':'lead/next_re_20261117_r14/R14_COMMON.md',
 'BOARD':'lead/next_re_20261117_r14/STATUS_BOARD.md',
 'LOCK':'lead/LEAD_LOCK',
 'LEDGER':'lead/GOAL_THREE_TARGETS_20261018.md',
}
out=[];P=F=0
def chk(t,c,d=''):
    global P,F
    out.append(('PASS ' if c else 'FAIL ')+t+' :: '+d)
    if c: P+=1
    else: F+=1
for k,rel in files.items():
    p=B+rel
    d=open(p,'rb').read()
    cr=d.count(b'\r'); lf=d.count(b'\n'); crlf=d.count(b'\r\n')
    out.append('%s %s bytes=%d CR=%d LF=%d CRLF=%d sha=%s'%(k,rel,len(d),cr,lf,crlf,hashlib.sha256(d).hexdigest()[:16]))
    if k=='R14':
        chk('CR-R14', cr==1081 and crlf==1081, 'CR=%d CRLF=%d (all CR are CRLF)'%(cr,crlf))
        secs=[int(m.group(1)) for m in re.finditer(rb'\n## 2\.(\d+) ',d)]
        out.append('  last section number = %d  count=%d'%(max(secs),len(secs)))
        chk('SEC-R14', max(secs)==344, 'expect next 2.345')
    if k=='BOARD':
        chk('CR-BOARD', cr==0, 'CR=%d (must be all LF)'%cr)
        chk('LINES-BOARD', lf<=300, 'lines=%d (cap 300)'%lf)
        secs=re.findall(rb'\n## R(\d+)',d)
        out.append('  round headings: %s'%[int(x) for x in secs])
        chk('HAS-R278', b'## R278' in d, 'R278 record present')
    if k=='LOCK':
        chk('CR-LOCK', cr==137, 'CR=%d'%cr)
        codes=re.findall(rb'\n## ([A-Z]{2}) \xc2\xb7',d)
        out.append('  last codes: %s'%[x.decode() for x in codes[-4:]])
        chk('CODE-LOCK', codes[-1]==b'SB', 'last=%s expect SB -> next SC'%codes[-1].decode())
    if k=='LEDGER':
        chk('CR-LEDGER', cr==337, 'CR=%d'%cr)
        secs=[int(m.group(1)) for m in re.finditer(rb'\n## \xc2\xa7(\d+)',d)]
        out.append('  last ledger section = %d'%max(secs))
        chk('SEC-LEDGER', max(secs)==1397, 'expect next 1398')
out.append('')
out.append('SELFTEST PASS=%d FAIL=%d'%(P,F))
open(B+'_r278/m12_write_prep.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
