# R283 w1: archive the 2 oldest board sections (R278, R279) into BOARD_ARCHIVE, preserving CR counts.
import hashlib,os,re,sys,time
BASE='/home/t628/projects/ra2-campaign-forge/'
BRD=BASE+'lead/next_re_20261117_r14/STATUS_BOARD.md'
ARC=BASE+'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BAK=BASE+'R17_LEAD_BASELINE/'
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
b=open(BRD,'rb').read(); a=open(ARC,'rb').read()
chk("W01 board CR==0 pre", b.count(b'\r')==0, b.count(b'\r'))
chk("W02 archive CR==2952 pre", a.count(b'\r')==2952, a.count(b'\r'))
chk("W03 board lines pre < 260", b.count(b'\n')<260, b.count(b'\n'))
txt=b.decode('utf8')
lines=txt.split('\n')
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
print("   headings:",[(i,lines[i][:12]) for i in idx])
# choose the two oldest by round number in the heading (R\d+)
secs=[]
for k,i in enumerate(idx):
    end=idx[k+1] if k+1<len(idx) else len(lines)
    m=re.match(r'## R(\d+)', lines[i])
    secs.append((int(m.group(1)) if m else 9999, i, end, lines[i]))
secs.sort()
oldest=secs[:2]
print("   oldest two:",[(r,lines[i][:16]) for r,i,e,_ in oldest])
keep=[True]*len(lines)
moved=[]
for r,i,e,h in oldest:
    for j in range(i,e): keep[j]=False
    moved.append('\n'.join(lines[i:e]).rstrip('\n')+'\n')
newboard='\n'.join(l for j,l in enumerate(lines) if keep[j])
newboard=newboard.lstrip('\n')
add='\n'+'\n'.join(moved)
# backups (wx exclusive)
os.makedirs(BAK,exist_ok=True)
ts=time.strftime("%H%M%S")
p1=BAK+f'STATUS_BOARD.md.r283a_{ts}.bak'; p2=BAK+f'BOARD_ARCHIVE.md.r283a_{ts}.bak'
for p,data in ((p1,b),(p2,a)):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(data)
    chk("W04 backup wx "+os.path.basename(p), os.path.getsize(p)==len(data), os.path.getsize(p))
open(BRD,'wb').write(newboard.encode('utf8'))
open(ARC,'ab').write(add.encode('utf8'))
nb=open(BRD,'rb').read(); na=open(ARC,'rb').read()
chk("W05 board CR still 0", nb.count(b'\r')==0, nb.count(b'\r'))
chk("W06 archive CR still 2952", na.count(b'\r')==2952, na.count(b'\r'))
chk("W07 archive grew by exactly the moved bytes", len(na)==len(a)+len(add.encode()), (len(a),len(na),len(add.encode())))
chk("W08 board shrank by moved bytes", len(nb)==len(b)-len(newboard.encode())+len(newboard.encode())-0 and len(nb)<len(b), (len(b),len(nb)))
chk("W09 board no longer contains R278/R279 headings", not any(l.startswith('## R278') or l.startswith('## R279') for l in nb.decode().split('\n')))
chk("W10 archive now ends with R279/R278 block", na.decode().rstrip().endswith(moved[-1].rstrip()) or na.decode().rstrip().endswith(moved[0].rstrip()))
chk("W11 both moved blocks present in archive", all(m.strip()[:40] in na.decode() for m in moved))
chk("W12 board lines now < 240", nb.count(b'\n')<240, nb.count(b'\n'))
print("   board lines %d -> %d ; archive bytes %d -> %d"%(b.count(b'\n'),nb.count(b'\n'),len(a),len(na)))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
sys.exit(0 if f==0 else 1)
