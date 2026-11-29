import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
# 字符串起始 VA 列表（含前后 0 边界）
msgs=[]
for s in (b'not enough space for lowio initialization',b'not enough space for stdio initialization',
          b'not enough space for _onexit/atexit table',b'not enough space for thread data',
          b'not enough space for environment',b'not enough space for arguments'):
    fi=R.find(s); va=None
    for sec in X.SECS:
        if sec['rawptr']<=fi<sec['rawptr']+sec['rawsize']: va=sec['lo']+(fi-sec['rawptr'])
    msgs.append((va,s.decode()))
for va,t in msgs: print('  msg 0x%08x %s'%(va,t))
# 找 .rdata 中引用这些地址的指针数组
def sites(val):
    t=struct.pack('<I',val); i=R.find(t); out=[]
    while i>=0:
        va=None
        for sec in X.SECS:
            if sec['rawptr']<=i<sec['rawptr']+sec['rawsize']: va=sec['lo']+(i-sec['rawptr'])
        out.append((va,X.sec_of(va))); i=R.find(t,i+1)
    return out
for va,t in msgs:
    print('  %s -> %s'%(hex(va),[(hex(a),s) for a,s in sites(va)]))
# 尝试: 在 .data/.rdata 找半径内连续指针数组
base=None
for va,t in msgs:
    ss=[a for a,s in sites(va)]
    if ss: base=ss[0]; break
print('候选数组起点:',hex(base) if base else None)
if base:
    for k in range(-4,32):
        p=base+4*k
        v=X.dw(p)
        s=None
        o=X.r2o(v) if v else None
        if o: 
            e=R.find(b'\0',o); s=R[o:e].decode('latin1') if 0<e-o<80 else None
        print('  idx %3d 0x%08x -> 0x%08x %s'%(k,p,v or 0,(s or '')[:60]))
