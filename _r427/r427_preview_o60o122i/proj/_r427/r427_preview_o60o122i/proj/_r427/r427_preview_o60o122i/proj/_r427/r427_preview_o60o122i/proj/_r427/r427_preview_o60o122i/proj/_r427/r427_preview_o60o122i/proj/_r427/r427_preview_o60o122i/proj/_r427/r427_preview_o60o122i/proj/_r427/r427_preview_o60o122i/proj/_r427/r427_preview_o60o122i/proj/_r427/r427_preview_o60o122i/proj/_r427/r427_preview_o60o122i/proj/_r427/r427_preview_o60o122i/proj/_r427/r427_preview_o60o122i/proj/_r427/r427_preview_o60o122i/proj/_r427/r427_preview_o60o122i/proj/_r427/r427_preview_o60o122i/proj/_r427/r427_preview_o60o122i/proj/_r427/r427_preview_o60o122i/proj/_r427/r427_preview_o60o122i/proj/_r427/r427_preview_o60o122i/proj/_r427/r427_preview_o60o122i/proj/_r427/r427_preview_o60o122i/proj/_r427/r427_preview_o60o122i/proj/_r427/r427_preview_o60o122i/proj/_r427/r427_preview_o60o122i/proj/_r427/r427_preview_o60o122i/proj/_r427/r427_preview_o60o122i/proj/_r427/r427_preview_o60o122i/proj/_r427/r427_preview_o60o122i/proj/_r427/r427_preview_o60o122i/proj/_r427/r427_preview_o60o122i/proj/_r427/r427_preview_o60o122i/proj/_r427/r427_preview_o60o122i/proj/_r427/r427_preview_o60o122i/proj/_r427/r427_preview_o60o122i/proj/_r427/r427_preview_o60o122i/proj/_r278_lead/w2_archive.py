import os, re, hashlib, time
D='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
B=D+'/R17_LEAD_BASELINE'
BR=D+'/STATUS_BOARD.md'; AR=D+'/BOARD_ARCHIVE.md'
STAMP=time.strftime('%Y%m%d_%H%M%S')
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def cnt(p):
    d=open(p,'rb').read(); return d.count(b'\r'), d.count(b'\n'), len(d)
def bk(p,tag):
    b=B+'/'+os.path.basename(p)+'.before_r282b_'+tag+'_'+STAMP+'.bak'
    fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    assert sha(b)==sha(p)
    return b

br=open(BR,'rb').read().decode('utf-8')
lines=br.split('\n')
idx=[i for i,l in enumerate(lines) if re.match(r'^#{2,3} ',l)]
assert len(idx)>=3, idx
cut=idx[2]
head='\n'.join(lines[:cut])         # two earliest sections
tail='\n'.join(lines[cut:])         # rest
assert head.startswith('## R278') and '## R279' in head and '## R280' not in head
assert tail.startswith('## R280')

# append head to ARCHIVE, preserving CR count (archive uses CRLF: CR==2952, LF==12904)
arc_cr,arc_lf,arc_n=cnt(AR)
assert (arc_cr,arc_lf)==(2952,12904), (arc_cr,arc_lf)
b1=bk(AR,'ARCHIVE')
a=open(AR,'rb').read()
# archive is a MIXED-ending file (2952 CRLF + many LF-only, from earlier LF appends).
# Keep CR count invariant: append LF-only bytes, never a CR.
payload=head.replace('\r\n','\n')
if not payload.endswith('\n'): payload+='\n'
pay=payload.encode('utf-8')
assert b'\r' not in pay
fd=os.open(AR,os.O_WRONLY|os.O_APPEND)
with os.fdopen(fd,'wb') as f: f.write(pay)
cr2,lf2,n2=cnt(AR)
assert cr2==2952, ('archive CR changed',cr2)
print('ARCHIVE ok cr=%d lf=%d bytes=%d dLF=%d'%(cr2,lf2,n2,lf2-arc_lf))

# rewrite board with tail (CR must remain 0)
b_cr,b_lf,b_n=cnt(BR)
assert b_cr==0
b2=bk(BR,'BOARD')
out=tail.encode('utf-8')
fd=os.open(BR,os.O_WRONLY|os.O_TRUNC)
with os.fdopen(fd,'wb') as f: f.write(out)
cr3,lf3,n3=cnt(BR)
assert cr3==0, cr3
back=open(BR,'rb').read()
assert back==out
print('BOARD ok cr=%d lf=%d bytes=%d dLF=%d'%(cr3,lf3,n3,lf3-b_lf))
