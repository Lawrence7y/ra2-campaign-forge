# -*- coding: utf-8 -*-
"""R209 第九段：生成 FACT_INDEX V613（只写版本目录，不改指针）。F29 追加 ㉟㊱㊲。"""
import io,os,hashlib,csv
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'
OLD=T+'/R17_R131_FACTINDEX_V612/FACT_INDEX.tsv'; NEWD=T+'/R17_R131_FACTINDEX_V613'; NEW=NEWD+'/FACT_INDEX.tsv'
OLDSHA='90cabe6a0a1ec9a9c8b0f9d1d8a6e4c0e2ac4cbe0a5d2e6f8b9a7c5d3e1f0b2a'; OLDB=357087
raw=open(OLD,'rb').read(); fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
sha=hashlib.sha256(raw).hexdigest()
print('V612 sha=%s bytes=%d'%(sha,len(raw)))
ck('A1 V612 字节 == 上一轮记录值',len(raw)==OLDB,len(raw))
ck('A2 V612 CR=0',raw.count(b'\r')==0)
rows=list(csv.reader(io.StringIO(raw.decode('utf-8'),newline=''),delimiter='\t'))
ck('A3 57 行 / 每行 5 列',len(rows)==57 and all(len(r)==5 for r in rows),(len(rows),sorted(set(len(r) for r in rows))))
ADD29=(
' ㉟**R209 三容器拷贝赋值算子 0x512bd0 / 0x512fa0 / 0x513370 = 同一模板 42 条 / 2×ret 4 / 跨度 108 B（新取得；本条闭合 R208 QZN13① 的前半）**：'
'三者递归体均 **42 条**、区间各 108 字节（0x512bd0→0x512c3c、0x512fa0→0x51300c、0x513370→0x5133dc）、各 **2 个 `ret 4`**（c20400）；'
'把立即数抹成 * 且保留寄存器名后三份模板**逐条完全相同**（42/42/42，零差异，模板 sha1 前缀 ac449e4c）；再抹掉寄存器名只留助记符仍完全相同。'
'与同族构造器 0x512dc0（27 条）模板差异 **26/27**。'
'第 8 条指令固定为 `call dword ptr [eax + 0xc]`（eax ← `mov eax,[esi]`）⇒ 调用 **本对象 vtable slot[3]**，即「释放旧 Items」虚函数：'
'表 0x7eac28 的 slot3 = **0x512d30**（18 条 / 裸 c3）、0x7eac48 的 slot3 = **0x513100**（18 条 / 裸 c3）、0x7eac68 的 slot3 = **0x5134d0**（18 条 / 裸 c3）；'
'三体在抹地址后逐条相同，行为 = `[this+4] 非空 && [this+0xd] 非 0 ⇒ call 0x7c8b3d([this+4])`，随后清 `+4=0 / +0xd=0 / +8=0`。'
'赋值体对目标只写 **+4 Items / +8 Count / +0xd IsAllocated** 三个字段（对 +0x10 / +0x14 / +0x18 **零写**），对源只读 +4 / +8；'
'分配走 `shl/shl 2`（Count*4 字节）+ `call 0x7c8e17`，然后 `xor eax,eax` + `cmp/jl` 逐 dword 复制、复制前 `mov byte [esi+0xd],1`。'
'直接调用点双口径（disasm_lite 线性表 / 纯字节 e8+rel32）全等：0x512bd0 = **2**（0x511de5 / 0x67bc00）、0x512fa0 = **4**（0x511f1b / 0x66f88d / 0x66f990 / 0x67b810）、0x513370 = **2**（0x512051 / 0x67b9e0）。'
' ㊱**House 三容器往返装载链：拷贝构造 → 改表 → 赋值 → 三连回填（新取得；闭合 R208 QZN13① 的后半）**：'
'装载器 0x511850 对三个容器各做一次**同一四步**（以 cont1 为例，cont2/cont3 同构）：'
'(a) `0x513860(此=栈临时1, 源=容器自身)` 拷贝构造 —— 该族三体 **51 条 / 单 `ret 4` / 跨度 0x88（136 B，非旧稿 0xc8）**，'
'先装基类表（0x7eac28 / 0x7eac48 / 0x7eac68）、按源 Count `shl eax,2` 后 `call 0x7c8e17` 分配、逐元素复制、**最后**装派生表（0x7eac88 / 0x7eabe8 / 0x7eabc8），并在装派生表前复制源 +0x10 与 +0x14；'
'(b) 把栈临时对象的 vfptr 改写成 TypeList 表（0x511dd0 写 [esp+0x10]=0x7eac08 / 0x511e5e 写 [esp+0x18]=0x7eabe8 / 0x511f94 写 [esp+0x18]=0x7eabc8）；'
'(c) 以「此=容器、arg=栈临时」调赋值算子（0x511de5 / 0x511f1b / 0x512051）；'
'(d) **三连回填**：`mov [edi+0x14] / [edi+0x10] / [edi+0x18]`（三容器各 3 条，地址 0x511df6→0x511dfd→0x511e02 / 0x511f2c→0x511f33→0x511f38 / 0x512062→0x512069→0x51206e）。'
'回填源实测：cont1 读 `[esp+0x20] / [esp+0x24] / [esp+0x28]`（= 栈临时1 的 +0x10 / +0x14 / +0x18），cont2 与 cont3 读 `[esp+0x40] / [esp+0x44] / [esp+0x48]`（= 栈临时2 的 +0x10 / +0x14 / +0x18）⇒ **旧稿「前两处 0x28」作废**（那是 cont2 读错了槽）。'
' ㊲**容器 +0x18 是 4 字节间隙、装载器的三处回填是死存储（新取得，推翻 R208 QZN13①「容器 +0x18 完整语义待查」的悬念）**：'
'容器类字段到 **+0x14** 为止（构造器 0x512dc0/0x513190/0x513560 只写 {+0xc,+0xd,+0x10,+0x14}；赋值算子只写 {+4,+8,+0xd}；拷贝构造器 +{4,8,0xc,0xd,0x10,0x14}；删除器清 {+4,+8,+0xd}），'
'而三容器间距 **0x1c** ⇒ **+0x18..+0x1b 是类外 4 字节间隙**。'
'在全部 21 个容器族体（6 构造器 + 3 拷贝构造 + 3 赋值 + 3 清 Items + 0x512f20 + 0x513130 + 0x5116a0 + 0x511650 + 装载器）里，对 `[reg+0x18]` 的写点**只有装载器那 3 条**，读点 **0 条**；'
'且这 3 条读的源是栈临时对象的 +0x18，而栈临时对象本身也没有任何函数写过 +0x18 ⇒ 三处回填把**未初始化的栈槽写进类外间隙**，属**死存储**（无消费者）。'
'⇒ 装载器对「Count / GrowthStep」的真正搬运是 +0x10 与 +0x14（赋值算子按基类模板不搬这两项，故必须回填），+0x18 只是同一段三连代码的机械产物。'
'反控：把「按 0x1c 间距、类字段止于 +0x14」换成「间距 0x18」⇒ 三容器会重叠在 +0x14 处，与构造器实测字段表矛盾；把 `[edi+0x18]` 三条当成「读」⇒ 与字节 `894718`（mov [edi+0x18],ecx）不符。'
)
hit=0
for r in rows:
    if r[0]=='F29':
        old=len(r[1]); r[1]=r[1]+ADD29; hit+=1
        ck('A4 F29 追加成功且不缩短',len(r[1])>old,(old,len(r[1])))
ck('A5 恰好命中 F29 一行',hit==1,hit)
out=io.StringIO(); w=csv.writer(out,delimiter='\t',lineterminator='\n',quoting=csv.QUOTE_MINIMAL)
for r in rows: w.writerow(r)
data=out.getvalue().encode('utf-8')
ck('A6 新文件 CR=0',data.count(b'\r')==0)
ck('A7 新文件 57 行 5 列',len(data.decode().split('\n'))-1==57 and all(len(r)==5 for r in csv.reader(io.StringIO(data.decode(),newline=''),delimiter='\t')))
ck('A8 字节增长',len(data)>OLDB,(OLDB,len(data)))
ck('A9 其它 56 行逐字节不变',all(rows[i]==list(csv.reader(io.StringIO(raw.decode(),newline=''),delimiter='\t'))[i] for i in range(57) if rows[i][0]!='F29'))
if fails: print('[ABORT]',fails); raise SystemExit(1)
os.makedirs(NEWD,exist_ok=True)
fd=os.open(NEW,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(data)
chk=open(NEW,'rb').read()
newsha=hashlib.sha256(chk).hexdigest()
ck('A10 回读逐字节一致',chk==data)
print('NEW V613 sha=%s bytes=%d (V612 %d -> %+d)'%(newsha,len(chk),OLDB,len(chk)-OLDB))
import json; json.dump(dict(v612_sha=sha,v612_bytes=OLDB,v613_sha=newsha,v613_bytes=len(chk)),open(R+'/_r209/p42.json','w'),indent=1)
print('FAILS=%d'%len(fails))
