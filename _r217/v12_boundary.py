# -*- coding: utf-8 -*-
"""R217 v12：F6 边界裁定 + F5 新增两个被调函数定体（0x7ccffc / 0x7ccf1d / 0x7ccfb3）+ 执行员 F5 表复核。
裁定要点：
  H1 F6 0x7ccf44 的 CFG 应在 0x7ccfb2 ret 处终止（51 条 / 111 B / 1 ret）；
     执行员报 157 条 / 368 B / 3 ret 系其 CFG 跟进了 call 目标，属实现瑕疵。
  H2 0x7ccfb3 是紧随 F6 的独立函数入口，不被 F6 的 CFG 覆盖。
  H3 执行员 F5 dec 链表的 T/V 两个字符系未做「连续 dec 累计 + je 配对」，主会话 v7 表为准。
判据：字节级，全部实测。"""
import sys,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i
def cfg(entry,maxv=40000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if a in seen or not(lo<=a<hi): break
            if len(seen)>maxv: raise RuntimeError('ovf')
            i=one(a)
            if i is None: break
            seen[a]=i
            if i.mnemonic.startswith('ret') or i.mnemonic in ('int3','hlt'): break
            if i.mnemonic=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if i.mnemonic.startswith('j') or i.mnemonic.startswith('loop'):
                t=i.operands[0]
                if t.type==2: work.append(t.imm)
            a=i.address+i.size
    return seen
def stat(s,base):
    ks=sorted(s)
    return dict(n=len(s),span=ks[-1]+s[ks[-1]].size-base,
                rets=[k for k in ks if s[k].mnemonic.startswith('ret')])
# ---- H1/H2 ----
s6=cfg(0x7ccf44); st6=stat(s6,0x7ccf44)
print('F6 0x7ccf44:',st6)
sB=cfg(0x7ccfb3); stB=stat(sB,0x7ccfb3)
print('0x7ccfb3  :',stB)
ck('H1 F6 51 条 / 111 B / 1 ret@0x7ccfb2',
   st6['n']==51 and st6['span']==111 and st6['rets']==[0x7ccfb2],
   '%d / %d / %s'%(st6['n'],st6['span'],[hex(x) for x in st6['rets']]))
ck('H2 0x7ccfb3 为独立函数（不复用 F6 的 ret 集）',
   stB['rets'] and stB['rets']!=[0x7ccfb2],'%d 条 rets=%s'%(stB['n'],[hex(x) for x in stB['rets']]))
ck('H2b F6 的 CFG 不含 0x7ccfb3',0x7ccfb3 not in s6,'in=%s'%(0x7ccfb3 in s6))
# ---- F5 两个被调函数 ----
for f,tag in ((0x7ccffc,'B1'),(0x7ccf1d,'B2')):
    s=cfg(f); st=stat(s,f)
    print('%s 0x%x:'%(tag,f),st)
    if tag=='B1':
        ck('H3 0x7ccffc 条数/跨度/ret 实测',st['n']>0 and st['span']>0,
           '%d / %d / %s'%(st['n'],st['span'],[hex(x) for x in st['rets']]))
    else:
        ck('H4 0x7ccf1d 条数/跨度/ret 实测',st['n']>0 and st['span']>0,
           '%d / %d / %s'%(st['n'],st['span'],[hex(x) for x in st['rets']]))
    # 写出关键窗口：全局引用 + call 目标 + 立即数
    gl=[(a,s[a].mnemonic,s[a].op_str) for a in sorted(s) if '0x87' in s[a].op_str or '0xb78' in s[a].op_str or '0x7e1' in s[a].op_str]
    cl=[(a,s[a].op_str) for a in sorted(s) if s[a].mnemonic=='call']
    print('    globals:',[(hex(a),m,o) for a,m,o in gl])
    print('    calls  :',[(hex(a),o) for a,o in cl])
# ---- F5 dec 链配对复核：执行员报的 T/V 是否真的存在 ----
s5=cfg(0x7ccb2e)
seq=[(a,s5[a].mnemonic,s5[a].op_str) for a in sorted(s5) if 0x7ccc18<=a<=0x7ccc40]
print('F5 0x7ccc18..0x7ccc40 执行序:')
for a,m,o in seq: print('   0x%x %-8s %s'%(a,m,o))
# 按 eax = c - D 累计
D=0; got=[]
for a,m,o in seq:
    if m=='sub': D+=s5[a].operands[1].imm
    elif m=='dec': D+=1
    elif m=='je' or m=='jne':
        got.append((a,m,(0+D)&0xff))
print('  配对结果:',[(hex(a),m,chr(c)) for a,m,c in got])
chars=[chr(c) for a,m,c in got]
ck('H5 0x7ccc18 区产出 S/U/W/X(je) 与 Y(jne)，无 T/V',
   'T' not in chars and 'V' not in chars and chars==['S','U','W','X','Y'],'%s'%chars)
dump=[]
for a in sorted(s5):
    pass
json.dump({'P':P,'F':F},open('/home/t628/projects/ra2-campaign-forge/_r217/v12.json','w'),ensure_ascii=False,indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
