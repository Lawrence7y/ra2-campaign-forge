import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def cfg(start,limit=6000):
    """jmp 只向前(回跳/环内)跟，向前 jmp 视为尾调用出口并记录"""
    todo=[start]; done={}; tails=[]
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
                if t and lo<=t<hi and t<i.address and t not in done: todo.append(t)
                else: tails.append((i.address,t))
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi and t not in done: todo.append(t)
                continue
            if m in ('int3','hlt'): break
    return done,tails
for nm,va in [('T2[1]',0x7c979c),('T2[2]',0x7cb33d),('T2[3]',0x7d386a),('T2[4]',0x7d9fac),('0x7b86b0',0x7b86b0),('0x6be1c0',0x6be1c0)]:
    d,t=cfg(va); ks=sorted(d); end=ks[-1]+d[ks[-1]].size
    print('== %-9s @%08x 条=%d 末=0x%08x 体长=%d ret=%s tail=%s'%(nm,va,len(ks),end,end-va,[hex(k) for k in ks if d[k].mnemonic.startswith('ret')],['%08x->%s'%(a,hex(x) if x else 'None') for a,x in t]))
    if va==0x6be1c0:
        seq=[]
        for k in ks:
            i=d[k]
            if i.mnemonic=='push' and i.op_str.startswith('0x'):
                v=int(i.op_str,16)
                if X.sec_of(v)=='.rdata': seq.append(k)
        print('   push .rdata 站点=%d  %s'%(len(seq),[hex(x) for x in seq[:12]]))
        cb=[k for k in ks if d[k].mnemonic in('call',) and d[k].op_str=='ebx']
        print('   call ebx 站点=%d %s'%(len(cb),[hex(x) for x in cb]))
        ials={}
        for k in ks:
            i=d[k]
            if i.mnemonic=='call' and i.op_str.startswith('dword ptr [0x'):
                a=int(i.op_str.split('[')[1].split(']')[0],16); ials[a]=ials.get(a,0)+1
        print('   call 间接:',{'%08x %s'%(k,X.iatn(k)):v for k,v in sorted(ials.items())})
