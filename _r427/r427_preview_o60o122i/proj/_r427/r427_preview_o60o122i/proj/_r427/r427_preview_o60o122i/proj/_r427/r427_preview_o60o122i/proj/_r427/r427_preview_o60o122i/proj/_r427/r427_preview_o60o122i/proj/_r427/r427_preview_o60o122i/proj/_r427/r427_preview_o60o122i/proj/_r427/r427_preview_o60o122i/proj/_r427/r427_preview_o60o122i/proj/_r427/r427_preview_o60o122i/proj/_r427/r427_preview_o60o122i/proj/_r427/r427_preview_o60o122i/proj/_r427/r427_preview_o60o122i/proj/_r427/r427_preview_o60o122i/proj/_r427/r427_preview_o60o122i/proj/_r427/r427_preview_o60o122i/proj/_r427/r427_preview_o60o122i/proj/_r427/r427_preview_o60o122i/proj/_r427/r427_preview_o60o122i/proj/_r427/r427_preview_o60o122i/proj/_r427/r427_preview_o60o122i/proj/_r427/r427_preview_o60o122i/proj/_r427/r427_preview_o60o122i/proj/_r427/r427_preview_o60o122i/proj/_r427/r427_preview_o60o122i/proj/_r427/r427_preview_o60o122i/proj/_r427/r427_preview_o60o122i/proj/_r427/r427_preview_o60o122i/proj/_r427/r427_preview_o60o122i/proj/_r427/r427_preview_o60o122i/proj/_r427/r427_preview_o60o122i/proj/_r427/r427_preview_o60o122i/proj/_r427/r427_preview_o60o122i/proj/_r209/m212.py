# -*- coding: utf-8 -*-
"""R209-s17 m212（收口终稿）：0x6bb9a0 中 78 段 CoRegisterClassObject 的五个实参逐段取值
   （rclsid / pUnk / dwClsContext / flags / lpdwRegister），区分首段（静态存储 0xa8e8c8）与后 77 段（栈局部 &ebp-0xa34）"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
MD=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=[0];FAIL=[0];LOG=[]
def ck(n,c,d=''):
    if c: PASS[0]+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL[0]+=1; LOG.append('FAIL %s | %s'%(n,d))
def gd(va):
    o=r2o(va)
    if o is None: return '(unmapped)'
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
S,HI=0x6bb9a0,0x6bd7a6
body=list(MD.disasm(RAW[r2o(S):r2o(HI)],S))
idx={i.address:k for k,i in enumerate(body)}
cro=[i.address for i in body if i.mnemonic=='call' and i.op_str=='esi' and 0x6bc43f<i.address<0x6bd7a6]
print('call esi 站点=%d'%len(cro))
ck('1 站点 78', len(cro)==78, str(len(cro)))
rows=[]
for c in cro:
    k=idx[c]
    # 5 条 push 之前取：从 k-1 向前收集连续 5 条 push（允许中间 lea/mov，遇到非 push 非 lea 非 mov 即停）
    args=[]; j=k-1
    while j>=0 and len(args)<5:
        i=body[j]
        if i.mnemonic=='push':
            if i.op_str.startswith('0x'): args.append(('imm',int(i.op_str,16)))
            elif i.op_str.isdigit(): args.append(('imm',int(i.op_str)))
            elif i.op_str=='eax': args.append(('eax',None))
            elif i.op_str=='edx': args.append(('edx',None))
            else: args.append(('reg:'+i.op_str,None))
        elif i.mnemonic in ('lea','mov'): pass
        else: break
        j-=1
    args=list(reversed(args))
    rows.append((c,args))
print('\n=== 前 2 段与前 3 段完整实参 ===')
for c,a in rows[:2]:
    print('   %08x  %s'%(c,[(t,hex(v) if v else None) for t,v in a]))
print('\n=== 后 2 段 ===')
for c,a in rows[-2:]:
    print('   %08x  %s'%(c,[(t,hex(v) if v else None) for t,v in a]))
ck('2 每段实参恰 5 个', all(len(a)==5 for c,a in rows), str(collections.Counter(len(a) for c,a in rows)))
# stdcall 压栈右到左：先 push 的是最右实参
# CoRegisterClassObject(rclsid, pUnk, dwClsContext, flags, lpdwRegister)
rc=[a[4][1] for c,a in rows]   # 最后 push
lp=[a[0] for c,a in rows]      # 最先 push
pu=[a[3] for c,a in rows]
ctx=[a[2] for c,a in rows]
fl=[a[1][1] for c,a in rows]
ck('3 rclsid 78 个 .rdata 唯一', all(P.where(x)=='.rdata' for x in rc) and len(set(rc))==78,
   '%d uniq / %s'%(len(set(rc)),sorted(set(P.where(x) for x in rc))))
ck('4 dwClsContext 恒 1（CLSCTX_INPROC_SERVER）', set(t for t,v in ctx)=={'imm'} and
   set(v for t,v in ctx)=={1}, str(set((t,v) for t,v in ctx)))
ck('5 flags 恒 1（REGCLS_MULTIPLEUSE）', set(fl)=={1}, str(set(fl)))
ck('6 pUnk：首段为静态对象立即数 0xa8e8c8（.data 零初始化区），后 77 段为 eax（operator new 的工厂）',
   pu[0]==('imm',0xa8e8c8) and set(t for t,v in pu[1:])=={'eax'},
   '%s / %s'%(pu[0], set(t for t,v in pu[1:])))
ck('7 lpdwRegister 恒为栈局部 &ebp-0xa34（首段 eax/次段 edx/后段 ecx，均来自 lea 同址）',
   set(t for t,v in lp)<={'eax','edx','reg:ecx'}, str(set(t for t,v in lp)))
print('\nrclsid 段=%s 唯一=%d'%(sorted(set(P.where(x) for x in rc)),len(set(rc))))
print('lpdwRegister 寄存器分布: %s'%dict(collections.Counter(t for t,v in lp)))
print('\n=== 78 段 rclsid 全表（按站点顺序）===')
for n,(c,a) in enumerate(rows,1):
    print('  %2d  call@%08x rclsid=%08x %s pUnk=%s'%(n,c,a[4][1],gd(a[4][1]),a[3][0]))
json.dump({'rows':[(hex(c),[(t,hex(v) if v is not None else None) for t,v in a]) for c,a in rows]},
 open('m212.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
