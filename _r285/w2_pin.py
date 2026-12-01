# R285 w2: re-pin C16 floors for the new section 2.353.
import hashlib,os,re,sys,time
BASE='/home/t628/projects/ra2-campaign-forge/'
G=BASE+'lead/next_re_20261117_r14/check_disc.py'
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(('PASS ' if c else 'FAIL ')+n+('  '+str(d) if d!='' else ''),flush=True)
raw=open(G,'rb').read(); src=raw.decode('utf8')
chk('W01 GATE_VER R166', "GATE_VER = 'R166'" in src)
old_pin=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", src).group(1)
print('   old pin',old_pin[:16])
rc=open(BASE+'lead/next_re_20261117_r14/R14_COMMON.md','rb').read().decode('utf8')
blocks={}; cur=None; buf=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf8'))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf8'))
print('   measured 2.353 =',blocks.get(353),' 2.352 =',blocks.get(352))
mstart=src.index('C16_FLOORS = {'); mend=src.index('}',mstart)
table=src[mstart:mend]
chk('W02 table has 352 entry', '352:' in table)
t2=table+'    353: %d,\n'%blocks[353]
chk('W03 table gained 353', '353:' in t2, t2[-60:])
items=[(int(a),int(b)) for a,b in re.findall(r'^\s+(\d+):\s*(\d+),\s*$', t2, re.M)]
norm='\n'.join('%d:%d'%(k,v) for k,v in sorted(items))
new_pin=hashlib.sha256(norm.encode()).hexdigest()
print('   ids=%d new pin=%s'%(len(items),new_pin[:16]))
src2=src[:mstart]+t2+src[mend:]
src2=src2.replace("C16_FLOORS_SHA256 = '"+old_pin+"'","C16_FLOORS_SHA256 = '"+new_pin+"'")
chk('W04 pin replaced', "C16_FLOORS_SHA256 = '"+new_pin+"'" in src2)
bak=BASE+'R17_LEAD_BASELINE/check_disc.py.r285pin_'+time.strftime('%H%M%S')+'.bak'
fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
with os.fdopen(fd,'wb') as f: f.write(raw)
chk('W05 backup wx', os.path.getsize(bak)==len(raw))
open(G,'wb').write(src2.encode('utf8'))
back=open(G,'rb').read()
chk('W06 readback pin', new_pin.encode() in back)
chk('W07 no CR introduced', back.count(b'\r')==raw.count(b'\r'))
print('   bytes %d -> %d'%(len(raw),len(back)))
print('TOTAL %d PASS %d FAIL'%(len(res),sum(1 for _,c in res if c),sum(1 for _,c in res if not c)))
sys.exit(0 if all(c for _,c in res) else 1)
