import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def xref(tgt):
    out={'call':[],'jmp':[],'push':[]}
    t=struct.pack('<I',tgt); v=None; i=R.find(t)
    while i>=0:
        va=None
        for s in X.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr'])
        out['push'].append((va,X.sec_of(va))); i=R.find(t,i+1)
    CH=64*1024; va=lo
    while va<hi:
        end=min(va+CH,hi)
        for ins in X.md_l.disasm_lite(R[X.r2o(va):X.r2o(end-1)+1],va):
            if ins[2] in ('call','jmp'):
                m=re.fullmatch(r'0x([0-9a-f]+)',ins[3])
                if m and int(m.group(1),16)==tgt: out[ins[2]].append(ins[0])
        va=end
    out['push']=[p for p in out['push'] if p[1]=='.text']
    return out
for tgt,name in [(0x7c979c,'T2[1] mtinit'),(0x7cb33d,'T2[2] ioinit'),(0x7d386a,'T2[3] envp'),(0x7d9fac,'T2[4] setXcpt'),(0x7d9fbd,'unsetXcpt'),(0x7b86b0,'teardown'),(0x6be1c0,'shutdown')]:
    r=xref(tgt)
    print('%-16s 0x%08x call=%s jmp=%s push_imm_in_text=%d %s'%(name,tgt,[hex(x) for x in r['call']],[hex(x) for x in r['jmp']],len(r['push']),[hex(p[0]) for p in r['push']][:6]))
print('== 0x87bf60 记录（3 项）与 0x87bfc0 上界')
for va in (0x87bf60,0x87bf80,0x87bfa0): print('  %08x %s'%(va,R[X.r2o(va):X.r2o(va)+0x20].hex()))
print('== 表一/表二 是否包含 0x6be1c0 0x6bec60 0x7b86b0')
def inT(x):
    for base,cnt in ((0x812004,3944),):
        for k in range(cnt):
            if X.dw(base+4*k)==x: return k
    return None
for x in (0x6be1c0,0x6bec60,0x7b86b0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac,0x7d9fbd):
    print('   0x%08x -> idx %s'%(x,inT(x)))
