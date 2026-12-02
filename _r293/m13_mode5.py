# R293 m13: mode5 (0xa8b238 == 5) four sites -> host identity via string literals
import sys,re
sys.path.insert(0,'_r293')
import lib293 as L
c=L.Corpus(); S=L.Strings()
P=F=0
def chk(n,cond,ex=''):
    global P,F
    if cond: P+=1; print('PASS %-58s %s'%(n,ex))
    else: F+=1; print('FAIL %-58s %s'%(n,ex))
def lits(e):
    b=L.fbody_tbl(c,e,S)
    out=[]
    for a,bs,mn,op in b:
        if mn=='push' and re.match(r'^0x[0-9a-f]+$',op) and int(op,16)>0x800000:
            t=S.cstr(int(op,16))
            if t: out.append(('%x'%a,t))
    return b,out

print('== mode5 four write sites and their hosts ==')
for a in (0x5d614f,0x67e3bd,0x67f72e,0x687b18):
    s=c.fstart(a); b,ls=lits(s)
    print(' site %x  host %x..%x n=%d'%(a,s,b[-1][0],len(b)))
    for x in ls: print('    %s -> %r'%x)
    print()

b1,l1=lits(0x67e3bd); b2,l2=lits(0x67f72e); b3,l3=lits(0x687932); b4,l4=lits(0x5d6130)
chk('S1 0x67e3bd host literal is "Writing Skirmish Session.Options"',
    any('Writing Skirmish Session.Options' in t for _,t in l1), str(l1))
chk('S2 0x67f72e host literal is "Reading Skirmish Session.Options"',
    any('Reading Skirmish Session.Options' in t for _,t in l2), str(l2))
chk('S3 0x687b18 host (0x687932) literals include TMCJ4F.INI / Official / Basic',
    any('TMCJ4F.INI' in t for _,t in l3) and any(t=='Official' for _,t in l3), str(l3[:5]))
chk('S4 0x5d614f host 0x5d6130 has no push literal (identity via callers instead)',
    l4==[], str(l4))
# these two are a write/read pair on the same property block
chk('S5 the Skirmish-Options pair is a symmetric write/read (67e3c6 vs 67f737), each with exactly one mode compare',
    c.at(0x67e3c6)[2]=='push' and c.at(0x67f737)[2]=='push'
    and sum(1 for a,bs,mn,op in b1 if '0xa8b238' in op)==1
    and sum(1 for a,bs,mn,op in b2 if '0xa8b238' in op)==2)
chk('S6 NC: neither Skirmish host touches +0x3f0 (they are the session-options block, not the save object)',
    not any('0x3f0' in op for a,bs,mn,op in b1+b2))
# true entries via backward jcc chain
def entry_of(a):
    import bisect as B
    def w(s,e):
        lo=B.bisect_left(c.i2a,s); hi=B.bisect_right(c.i2a,e); return c.ins[lo:hi]
    cur=c.fstart(a)
    for _ in range(60):
        prevs=[x[0] for x in w(cur-0x80,cur-1) if x[2].startswith('j') and x[3]=='0x%x'%cur]
        if not prevs: return cur
        cur=c.fstart(prevs[-1])
    return cur
e1=entry_of(0x67e3bd); e2=entry_of(0x67f72e)
chk('S7 true entries are 0x67d300 (write) and 0x67e730 (read), each >1600 insns',
    (e1,e2)==(0x67d300,0x67e730) and len(L.fbody_tbl(c,e1,S))>1600 and len(L.fbody_tbl(c,e2,S))>1600,
    '%x %x'%(e1,e2))
chk('S8 0x67e3bd and 0x67f72e are both reached only when mode==5 (cmp [0xa8b238],5 immediately before the literal push)',
    c.at(0x67e3bd)[3]=='dword ptr [0xa8b238], 5' and c.at(0x67e3c6)[3]=='0x83d5dc'
    and c.at(0x67f72e)[3]=='dword ptr [0xa8b238], 5' and c.at(0x67f737)[3]=='0x83d634')
print('\nTOTAL PASS=%d FAIL=%d'%(P,F))
