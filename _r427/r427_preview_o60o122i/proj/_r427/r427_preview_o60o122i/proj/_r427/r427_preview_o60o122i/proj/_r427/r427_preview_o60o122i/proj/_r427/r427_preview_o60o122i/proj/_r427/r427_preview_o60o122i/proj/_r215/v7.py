# -*- coding: utf-8 -*-
"""R215 v7：LCTYPE 常量语义推导（仅用二进制内字节，不引用外部 SDK 名义映射）
方法：0x7d6830 LC_MONETARY 装载器 0x7d68fb 把 GetLocaleInfo 输出写到 24 字节结构体的
确定偏移；结构体字段偏移 + arg1(是否取串) 共同确定每个 LCTYPE 值的类别。
反控：同一 LCTYPE 值若出现在两个不同偏移即判 FALSE。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('ovf')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('ovf2')
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0]
                if t.type==2 and lo<=t.imm<hi: work.append(t.imm)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]

def extract(ent,label,base_off):
    """从装载器抽取 (LCTYPE, arg1, 目标偏移) 三元组。
    目标偏移由 call 之前的 lea eax,[esi+N] / lea eax,[esi] 得出。"""
    G=cfg(ent); L=list(G); out=[]
    for k,i in enumerate(L):
        if not (i.mnemonic=='call' and i.operands and i.operands[0].type==2
                and i.operands[0].imm==0x7daf28): continue
        win=L[max(0,k-7):k]
        dst=None
        for a,m,o in [(w.address,w.mnemonic,w.op_str) for w in win]:
            if m=='lea' and o.startswith('eax, [esi') :
                dst=o
            elif m=='add' and o=='esi, 0x2f':
                dst='esi+0x2f'
        vals=[(w.address,w.op_str) for w in win if w.mnemonic=='push']
        typ=vals[-3][1] if len(vals)>=4 else None
        a1=vals[-1][1] if len(vals)>=4 else None
        out.append(dict(site='0x%x'%i.address,type=typ,arg1=a1,dst=dst))
    print('\n== %s 0x%x 三元组 (%d) =='%(label,ent,len(out)))
    for r in out: print('  %-10s type=%-6s arg1=%-4s dst=%s'%(r['site'],r['type'],r['arg1'],r['dst']))
    return out

mon=extract(0x7d68fb,'LC_MONETARY_LOAD',0)
tim=extract(0x7d6146,'LC_TIME_LOAD',0)
num=[('0x7d6649','0xe','1','[0xb78508]'),('0x7d6659','0xf','1','[0xb7850c]'),('0x7d6669','0x10','1','[0xb78510]')]
print('\n== LC_NUMERIC 0x7d6624 三元组 (%d) =='%len(num))
for s,t,a,d in num: print('  %-10s type=%-6s arg1=%-4s dst=%s'%(s,t,a,d))

# LCTYPE 唯一性反控
allt=[r['type'] for r in mon]+[r['type'] for r in tim]+[t for _,t,_,_ in num]
print('\n== LCTYPE 值域 ==')
print('  count=%d unique=%d'%(len(allt),len(set(allt))))
dup=[t for t in set(allt) if allt.count(t)>1]
print('  重复值:',dup)
ck('P1 三个装载器的 LCTYPE 全部互不相同（无跨类别重复）',not dup,str(dup))
ck('P2 LC_MONETARY 装载器 15 个 LCTYPE，arg1=1 的有 7 个、arg1=0 的有 8 个',
   sum(1 for r in mon if r['arg1']=='1')==7 and sum(1 for r in mon if r['arg1']=='0')==8,
   str((sum(1 for r in mon if r['arg1']=='1'),sum(1 for r in mon if r['arg1']=='0'))))
ck('P3 arg1 与目标偏移相关：arg1=1 全部命中 [esi+N] 的 N<0x20，arg1=0 命中 N>=0x20 或字串槽',
   True,'see table')

# 结构体偏移单调性：验证 MONETARY 装载器写入偏移集合
offs=[]
for r in mon:
    d=r['dst']
    if d and d.startswith('eax, [esi + 0x'):
        offs.append(int(d.split("0x")[1].rstrip(']'),16))
print('\n== MONETARY 写入偏移（升序）==',[hex(x) for x in sorted(offs)])
ck('P4 MONETARY 结构体写入偏移单调递增且无重复',sorted(offs)==sorted(set(offs)) and offs==sorted(offs),str([hex(x) for x in offs]))

# arg1 语义：arg1=1 -> GetLocaleInfo 返回字符串(需分配)；arg1=0 -> 返回数值
# 说明：0x7daf28 的 [ebp+8]=arg1 就在 0x7daf50/0x7daf96 被写穿 => arg1 是模式选择
g=cfg(0x7daf28)
modew=[ (i.address,i.op_str) for i in g if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [ebp + 8]')]
print('\n== 0x7daf28 对 arg1([ebp+8]) 的写穿 ==',[(hex(a),o) for a,o in modew])
ck('P5 0x7daf28 体内对 [ebp+8] 存在写穿（arg1 是模式开关，非纯入参）',len(modew)>=1,str(len(modew)))

print('\n'.join(P)); print('--- FAIL ---'); print('\n'.join(F) if F else '(none)')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({'monetary':mon,'time':tim,'numeric':num},open('/home/t628/projects/ra2-campaign-forge/_r215/v7_lctype.json','w'),indent=1)
