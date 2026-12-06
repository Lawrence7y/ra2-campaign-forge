# -*- coding: utf-8 -*-
"""R212 收尾核验：0x7cd93d 函数界、_exit 终止表、0x6be0cb 前驱唯一性"""
import sys,struct,json
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def d32(v): return struct.unpack_from('<I',R,X.r2o(v))[0]
def walk(start,limit=60000):
    todo=[start]; vis={}
    while todo and len(vis)<limit:
        a=todo.pop()
        if a in vis or not(lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+4096],a):
            if i.address in vis: break
            vis[i.address]=i; m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
    return vis
print('== 0x7cd93d 定体 ==')
v=walk(0x7cd93d); ks=sorted(v)
print(' body=%dB ins=%d end=%08x'%(ks[-1]+v[ks[-1]].size-0x7cd93d,len(v),ks[-1]))
for a in ks: print('   %08x %-9s %s'%(a,v[a].mnemonic,v[a].op_str))
print('== _exit 0x7cbe1c 定体 ==')
w=walk(0x7cbe1c); k2=sorted(w)
print(' body=%dB ins=%d end=%08x'%(k2[-1]+w[k2[-1]].size-0x7cbe1c,len(w),k2[-1]))
print(' call 0x7cbed3 次数:',sum(1 for a in k2 if w[a].mnemonic=='call' and '0x7cbed3' in w[a].op_str))
print('== 终止表4张 ==')
for a,b in ((0x812000,0x815da4),(0x815da8,0x815dbc),(0x815dc0,0x815dd0),(0x815dd4,0x815ddc)):
    vals=[d32(x) for x in range(a,b,4)]
    print('  %08x..%08x slots=%d zeros=%d %s'%(a,b,len(vals),vals.count(0),[hex(x) for x in vals if x][:6]))
print('== 0x6be0cb 前驱：0x6be0c6 是否为 call 0x406d40 ==')
print(' bytes 0x6be0c6..0x6be0cb:',R[X.r2o(0x6be0c6):X.r2o(0x6be0cb)].hex())
print(' callers of 0x406d40 count:',len(json.load(open('_r212/r4_calls.json'))['calls'].get('0x406d40',[])))
print('== 0x7d5ef8 引用 0x7db... ==')
for va in (0x7d5f31,0x7d4a10,0x7d15a0):
    print('  call sites',hex(va),len(json.load(open('_r212/r4_calls.json'))['calls'].get(hex(va),[])))
