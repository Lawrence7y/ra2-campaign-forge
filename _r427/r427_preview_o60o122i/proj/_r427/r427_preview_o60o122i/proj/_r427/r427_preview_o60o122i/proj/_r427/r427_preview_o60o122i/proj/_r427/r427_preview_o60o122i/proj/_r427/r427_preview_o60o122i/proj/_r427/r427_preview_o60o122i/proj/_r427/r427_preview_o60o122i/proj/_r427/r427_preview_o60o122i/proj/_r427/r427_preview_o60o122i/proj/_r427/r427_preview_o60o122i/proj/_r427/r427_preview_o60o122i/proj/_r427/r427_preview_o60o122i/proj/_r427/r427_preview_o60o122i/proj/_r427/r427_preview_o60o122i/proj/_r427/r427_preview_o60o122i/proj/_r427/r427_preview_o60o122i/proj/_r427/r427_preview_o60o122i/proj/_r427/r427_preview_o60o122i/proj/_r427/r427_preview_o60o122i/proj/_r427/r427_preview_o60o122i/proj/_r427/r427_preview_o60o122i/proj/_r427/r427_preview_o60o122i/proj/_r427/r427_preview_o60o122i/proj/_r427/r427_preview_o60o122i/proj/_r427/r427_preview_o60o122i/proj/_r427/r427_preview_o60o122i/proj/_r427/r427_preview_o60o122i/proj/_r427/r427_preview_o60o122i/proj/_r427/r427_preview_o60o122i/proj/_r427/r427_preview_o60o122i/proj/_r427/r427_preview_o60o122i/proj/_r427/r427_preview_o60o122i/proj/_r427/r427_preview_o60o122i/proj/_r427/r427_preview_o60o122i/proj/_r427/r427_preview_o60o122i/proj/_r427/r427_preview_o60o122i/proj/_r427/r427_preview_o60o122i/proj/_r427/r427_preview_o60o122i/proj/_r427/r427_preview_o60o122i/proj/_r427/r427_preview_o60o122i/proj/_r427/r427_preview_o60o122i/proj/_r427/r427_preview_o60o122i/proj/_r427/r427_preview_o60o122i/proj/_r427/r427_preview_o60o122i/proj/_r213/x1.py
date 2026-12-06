# -*- coding: utf-8 -*-
"""R213 跨家族审计（deepseek #686）结论的独立复算：审计给 17 TRUE / 2 FALSE + C12 一条订正。
   主会话逐条复算，禁抄。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def ins(a):
    return [(i.address,i.mnemonic,i.op_str) for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+8],a)]
def txt(a): return ins(a)[0][1]+' '+ins(a)[0][2]
# A1 审计 C2 订正：call [0x7e12d4] 在 0x7d36e9，0x7d36e3 是 push
ck('X1 0x7d36e3 是 push 不是 call',txt(0x7d36e3)=='push dword ptr [0xb78840]',txt(0x7d36e3))
ck('X2 0x7d36e9 才是 call [0x7e12d4]',txt(0x7d36e9)=='call dword ptr [0x7e12d4]',txt(0x7d36e9))
# A2 审计 C11 订正：call esi（先 mov esi,[0x7e11e0]）
ck('X3 0x7de135 mov esi,[0x7e11e0]',txt(0x7de135)=='mov esi, dword ptr [0x7e11e0]',txt(0x7de135))
ck('X4 两处 call esi 而非 call [0x7e11e0]',txt(0x7de146)=='call esi' and txt(0x7de158)=='call esi',
   '%s / %s'%(txt(0x7de146),txt(0x7de158)))
# A3 审计 C12 订正：0x7de184 的 cmp 作用在 [0x87dd84]，[0x87dd80] 的 cmp 在 0x7dd348
ck('X5 0x7de184 cmp [0x87dd84],-2',txt(0x7de184)=='cmp dword ptr [0x87dd84], -2',txt(0x7de184))
ck('X6 0x7dd348 cmp [0x87dd80],-2',txt(0x7dd348)=='cmp dword ptr [0x87dd80], -2',txt(0x7dd348))
# A4 反控：审计 C12 声明的"每槽恰 1 写点"复算
def stores(addr):
    out=[];pre='dword ptr [0x%x]'%addr
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[X.r2o(base):X.r2o(end)],base):
            if mn=='mov' and ops.startswith(pre): out.append(a)
    return out
ck('X7 0x87dd80/0x87dd84 各恰 1 写点',stores(0x87dd80)==[0x7de10a] and stores(0x87dd84)==[0x7de129],
   '%s / %s'%([hex(x) for x in stores(0x87dd80)],[hex(x) for x in stores(0x87dd84)]))
# A5 审计 C17 数字：其测 1394246/4063231 与其 64KB clamp 口径自相矛盾（同一口径主会话得 1394300/4063232）
def linecount(chunk):
    n=0;bs=0;base=lo
    while base<hi:
        end=min(base+chunk,hi)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[X.r2o(base):X.r2o(end)],base): n+=1;bs+=sz
        base=end
    return n,bs
ck('X8 64KB clamp 口径主会话实测 1394300/4063232（审计 1394246/4063231 不可复现）',
   linecount(0x10000)==(1394300,4063232),str(linecount(0x10000)))
ck('X9 反控：分块大小改变条目数但字节和不变（条目数非不变量）',
   linecount(0x1000)[0]!=1394300 and linecount(0x1000)[1]==4063232 and linecount(hi-lo)[0]!=1394300,
   '1KB=%d 全段=%d'%(linecount(0x1000)[0],linecount(hi-lo)[0]))
# A6 审计 C1/C3/C4/C5/C6/C7/C8/C9/C10/C13/C14/C15/C16/C18/C19 的 17 条 TRUE 抽样复算（全量见 v1.py 89 断言）
print('PASS=%d FAIL=%d'%(len(P),len(F)))
for x in P: print('  OK  '+x)
for x in F: print('  FAIL '+x)
