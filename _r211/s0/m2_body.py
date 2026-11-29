# -*- coding: utf-8 -*-
"""R211 m2：表二四函数 + 0x7b86b0 定体（CFG：jcc/jmp 目标在体内则继续，ret/无条件 jmp 出体则停）"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def cfg(start,limit=3000):
    todo=[start]; done={}; ins_by={}
    while todo and len(done)<limit:
        a=todo.pop()
        if a in done or not (lo<=a<hi): continue
        for i in X.md_d.disasm(X.RAW[X.r2o(a):X.r2o(a)+2048],a):
            if i.address in done: break
            done[i.address]=i
            m=i.mnemonic
            if m=='ret' or m=='retf': break
            if m.startswith('j'):
                if m=='jmp':
                    tgt=None
                    if i.operands and i.operands[0].type==2: tgt=i.operands[0].imm
                    if tgt and lo<=tgt<hi and tgt not in done: todo.append(tgt)
                    break
                tgt=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if tgt and lo<=tgt<hi and tgt not in done: todo.append(tgt)
                continue
            if m=='call':
                pass
            if m=='int3' or m=='hlt': break
    return done
def report(name,va,limit=3000):
    d=cfg(va,limit)
    ks=sorted(d)
    if not ks:
        print('== %s @%08x  NO DECODE'%(name,va)); return
    end=ks[-1]+d[ks[-1]].size
    calls={}; ials={}; globw=[]; globr=[]; consts=[]
    for k in ks:
        i=d[k]
        if i.mnemonic=='call':
            if i.op_str.startswith('dword ptr [0x'):
                a=int(i.op_str.split('[')[1].split(']')[0],16); ials[a]=ials.get(a,0)+1
            elif i.op_str.startswith('0x'):
                t=int(i.op_str,16); calls[t]=calls.get(t,0)+1
        for op in i.operands:
            if op.type==3:  # mem
                if op.mem.base==0 and op.mem.index==0:
                    a=op.mem.disp
                    if i.mnemonic in ('mov','movzx','movsx','and','or','add','sub','xor','inc','dec','cmp','test') and len(i.operands)>0 and i.operands[0].type==3 and i.operands[0].mem.disp==a:
                        globw.append((k,a,i.mnemonic))
                    else: globr.append((k,a,i.mnemonic))
            if op.type==2 and i.mnemonic in ('push','cmp','mov','add','sub','and','or','xor','test'):
                if abs(op.imm)>0x20 or op.imm<0: consts.append((k,op.imm,i.mnemonic))
    print('== %s @%08x  条目=%d  末址=0x%08x  体长=%d B  首字节=%s'%(name,va,len(ks),end,end-va,X.RAW[X.r2o(va):X.r2o(va)+12].hex()))
    print('   ret站点:',[hex(k) for k in ks if d[k].mnemonic.startswith('ret')])
    print('   call直接:',{hex(k):v for k,v in calls.items()})
    print('   call间接:',{'%08x %s'%(k,X.iatn(k) or '?'):v for k,v in sorted(ials.items())})
    print('   全局写:',[('%08x'%k,hex(a),m) for k,a,m in globw][:24])
    print('   全局读:',[('%08x'%k,hex(a),m) for k,a,m in globr][:24])
    print('   常量:',[('%08x'%k,hex(v&0xffffffff),m) for k,v,m in consts][:30])
for nm,va in [('T2[1]',0x7c979c),('T2[2]',0x7cb33d),('T2[3]',0x7d386a),('T2[4]',0x7d9fac),('0x7b86b0',0x7b86b0),]:
    report(nm,va)
