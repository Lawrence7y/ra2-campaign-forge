import glob,os,hashlib
sig=bytes.fromhex('ffa3d72e39338d4a805cd498153fc28f')
tot=0; hits=0
for p in sorted(glob.glob('ra2bench/*')):
    if not os.path.isfile(p): continue
    b=open(p,'rb').read(60_000_000)
    n=b.count(sig)
    tot+=1
    if n:
        hits+=1
        print('  HIT %-28s %d'%(os.path.basename(p),n))
print('files scanned %d, files containing sig %d'%(tot,hits))
print()
# in which section of ddraw?  .rdata 0x3e000..0x52200
print('ddraw offset 0x428a8 in .rdata (0x3e000..0x52200)?', 0x3e000<=0x428a8<0x52200)
# same constant in xwis offsets
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll','ra2bench/ddraw.dll'):
    b=open(p,'rb').read()
    i=b.find(sig)
    print('%-24s off %#x'%(p,i))
