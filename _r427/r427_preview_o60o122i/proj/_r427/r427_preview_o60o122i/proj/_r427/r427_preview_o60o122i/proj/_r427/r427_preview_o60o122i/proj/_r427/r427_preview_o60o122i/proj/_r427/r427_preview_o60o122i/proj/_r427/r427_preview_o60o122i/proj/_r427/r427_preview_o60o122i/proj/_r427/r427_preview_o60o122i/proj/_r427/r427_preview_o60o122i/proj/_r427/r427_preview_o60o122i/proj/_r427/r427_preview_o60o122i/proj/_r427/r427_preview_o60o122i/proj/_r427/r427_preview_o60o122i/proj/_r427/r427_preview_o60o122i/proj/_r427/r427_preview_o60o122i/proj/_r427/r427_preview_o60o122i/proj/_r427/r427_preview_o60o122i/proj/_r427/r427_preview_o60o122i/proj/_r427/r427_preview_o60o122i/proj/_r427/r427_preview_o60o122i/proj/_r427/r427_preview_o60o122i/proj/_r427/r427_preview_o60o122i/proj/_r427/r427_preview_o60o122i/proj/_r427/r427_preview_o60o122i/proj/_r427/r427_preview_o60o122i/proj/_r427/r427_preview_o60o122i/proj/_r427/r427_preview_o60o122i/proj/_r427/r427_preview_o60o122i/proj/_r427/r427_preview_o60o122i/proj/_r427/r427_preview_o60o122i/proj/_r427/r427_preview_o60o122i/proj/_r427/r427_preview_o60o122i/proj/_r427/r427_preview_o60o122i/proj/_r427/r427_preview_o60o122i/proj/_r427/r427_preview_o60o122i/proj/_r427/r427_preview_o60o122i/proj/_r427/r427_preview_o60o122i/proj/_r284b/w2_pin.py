# R284 w3: re-pin C16 floors for the new section 2.351 (append two entries, recompute sha, verify).
import hashlib,os,re,sys,time
BASE='/home/t628/projects/ra2-campaign-forge/'
G=BASE+'lead/next_re_20261117_r14/check_disc.py'
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ""),flush=True)
raw=open(G,'rb').read(); src=raw.decode('utf8')
chk("W01 GATE_VER is R166", "GATE_VER = 'R166'" in src)
old_pin=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", src).group(1)
print("   old pin",old_pin[:16])
# measure actual section byte sizes from R14_COMMON
rc=open(BASE+'lead/next_re_20261117_r14/R14_COMMON.md','rb').read().decode('utf8')
blocks={}; cur=None; buf=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf8'))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf8'))
print("   section 2.352 measured bytes =",blocks.get(352)," 2.351 =",blocks.get(351))
# locate the floor dict literal
mstart=src.index('C16_FLOORS = {')
mend=src.index('}',mstart)
table=src[mstart:mend]
assert '351:' in table
new_entry_351_old='    351: %d,\n'%blocks[352]
new_entry_352='    352: %d,\n'%blocks[352]
# replace the existing 350 line and add 351
t2=re.sub(r'    350: \d+,\n', new_entry_350+new_entry_351, table)
chk("W02 table gained 352 and refreshed 351", '352:' in t2, t2[-80:])
# compute new sha over normalized (id:floor) for all ids
items=[(int(a),int(b)) for a,b in re.findall(r'^\s+(\d+):\s*(\d+),\s*$', t2, re.M)]
norm='\n'.join('%d:%d'%(k,v) for k,v in sorted(items))
new_pin=hashlib.sha256(norm.encode()).hexdigest()
print("   ids=%d  new pin=%s"%(len(items),new_pin[:16]))
src2=src[:mstart]+t2+src[mend:]
src2=src2.replace("C16_FLOORS_SHA256 = '"+old_pin+"'","C16_FLOORS_SHA256 = '"+new_pin+"'")
chk("W03 pin constant replaced", "C16_FLOORS_SHA256 = '"+new_pin+"'" in src2)
os.makedirs(BASE+'R17_LEAD_BASELINE',exist_ok=True)
bak=BASE+'R17_LEAD_BASELINE/check_disc.py.r284pin_'+time.strftime("%H%M%S")+'.bak'
fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
with os.fdopen(fd,'wb') as f: f.write(raw)
chk("W04 backup wx "+os.path.basename(bak), os.path.getsize(bak)==len(raw), os.path.getsize(bak))
open(G,'wb').write(src2.encode('utf8'))
back=open(G,'rb').read()
chk("W05 readback pin", new_pin.encode() in back)
chk("W06 no CR introduced", back.count(b'\r')==raw.count(b'\r'), (raw.count(b'\r'),back.count(b'\r')))
print("   new file bytes %d (pre %d)"%(len(back),len(raw)))
f=sum(1 for _,c in res if not c)
print("\nTOTAL %d PASS %d FAIL %d"%(len(res),len(res)-f,f))
sys.exit(0 if f==0 else 1)
