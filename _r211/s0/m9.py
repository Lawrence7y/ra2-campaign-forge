import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
for a in (0x7e1370,0x7e1374,0x7e15e0,0x87c2a0):
    print('IAT/data 0x%08x -> %s'%(a,X.iatn(a)))
def cfg(start,limit=6000):
    todo=[start]; done={}
    while todo and len(done)<limit:
        a=todo.pop()
        if a in done or not (lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+2048],a):
            if i.address in done: break
            done[i.address]=i
            m=i.mnemonic
            if m.startswith('ret'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t not in done: todo.append(t)
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t not in done: todo.append(t)
                continue
            if m in ('int3','hlt'): break
    return done
d=cfg(0x6be1c0); ks=sorted(d)
print('== 0x6be1c0 体界: %d 条, 末址 0x%08x, 体长 %d B'%(len(ks),ks[-1]+d[ks[-1]].size,ks[-1]+d[ks[-1]].size-0x6be1c0))
print('   ret:',[hex(k) for k in ks if d[k].mnemonic.startswith('ret')][:12])
reg=[k for k in ks if d[k].mnemonic=='call' and d[k].op_str in ('ebx',)] 
print('   call ebx 站点 %d'%len(reg))
# push rclsid 序列：push imm32 落 .rdata 且后跟 push 0x89a29c
seq=[]
for k in ks:
    i=d[k]
    if i.mnemonic=='push' and i.op_str.startswith('0x') :
        v=int(i.op_str,16)
        if X.sec_of(v)=='.rdata': seq.append(k)
print('   push .rdata 立即数 站点 %d 首10=%s'%(len(seq),[hex(x) for x in seq[:10]]))
# 内存写全局
gw=set()
for k in ks:
    i=d[k]
    if len(i.operands)>=1 and i.operands[0].type==3 and i.operands[0].mem.base==0 and i.operands[0].mem.index==0 and i.mnemonic in ('mov','and','or'):
        gw.add(i.operands[0].mem.disp)
print('   全局写访存:',['%08x'%x for x in sorted(gw)][:20])
# 0x6be1c0 调用者
h={'call':[],'jmp':[]}
CH=64*1024; va=lo
while va<hi:
    end=min(va+CH,hi)
    for ins in X.md_l.disasm_lite(R[X.r2o(va):X.r2o(end-1)+1],va):
        if ins[2] in ('call','jmp'):
            m=re.fullmatch(r'0x([0-9a-f]+)',ins[3])
            if m and int(m.group(1),16)==0x6be1c0: h[ins[2]].append(ins[0])
    va=end
print('   0x6be1c0 调用者:',{k:[hex(x) for x in v] for k,v in h.items()})
