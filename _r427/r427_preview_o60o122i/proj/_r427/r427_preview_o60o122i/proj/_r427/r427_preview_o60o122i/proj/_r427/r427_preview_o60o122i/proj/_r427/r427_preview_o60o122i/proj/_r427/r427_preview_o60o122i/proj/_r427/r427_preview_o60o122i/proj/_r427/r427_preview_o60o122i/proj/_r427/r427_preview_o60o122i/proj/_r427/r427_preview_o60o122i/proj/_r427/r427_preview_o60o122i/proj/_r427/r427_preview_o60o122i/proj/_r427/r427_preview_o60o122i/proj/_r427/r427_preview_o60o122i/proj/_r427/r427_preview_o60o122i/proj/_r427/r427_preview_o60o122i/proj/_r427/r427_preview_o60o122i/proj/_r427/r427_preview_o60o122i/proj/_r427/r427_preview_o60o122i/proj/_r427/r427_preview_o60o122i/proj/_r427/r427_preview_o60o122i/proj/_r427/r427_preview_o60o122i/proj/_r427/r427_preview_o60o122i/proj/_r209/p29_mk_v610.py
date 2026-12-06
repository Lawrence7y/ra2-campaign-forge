# -*- coding: utf-8 -*-
"""R209: 生成 FACT_INDEX V610（先写版本目录，不改指针），把 House 值域家族闭环与 E6 口径订正写入 F29/F56。"""
import io,os,hashlib,csv
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'
OLD=T+'/R17_R131_FACTINDEX_V609/FACT_INDEX.tsv'
NEWD=T+'/R17_R131_FACTINDEX_V610'; NEW=NEWD+'/FACT_INDEX.tsv'
OLDSHA='91024a489710234651f1028b703c11f399c40044210eebdac22ba1d92f9bb577'; OLDB=341650
raw=open(OLD,'rb').read()
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
ck('A1 V609 sha == 钉住值',hashlib.sha256(raw).hexdigest()==OLDSHA,hashlib.sha256(raw).hexdigest()[:16])
ck('A2 V609 字节 == 钉住值',len(raw)==OLDB,len(raw))
ck('A3 V609 CR=0',raw.count(b'\r')==0)
rows=list(csv.reader(io.StringIO(raw.decode('utf-8'),newline=''),delimiter='\t'))
ck('A4 57 行 / 每行 5 列',len(rows)==57 and all(len(r)==5 for r in rows),(len(rows),set(len(r) for r in rows)))
ADD29=(
' ㉑**R209 House 值域家族五函数闭环（新取得）**：'
'(a) name2id 0x510fb0 体 244 条 [0x510fb0,0x5111d2) 9 个 ret，把 0x825070/0x825060/0x825050/0x825040/0x825030/0x825020/0x825010/0x825000 八串按递减序与入参比对，命中依次返回 0x117b..0x1182；末段 0x5111af and eax,0xffffee7d + 0x5111b5 add eax,0x1182 实现「命中 0x1182 或全不命中返回 -1」的择一。'
'(b) id2name 0x510e10 体 56 条 [0x510e10,0x510ec4) ret 4：ecx=id、edx=dst、[esp+4]=len；0x510e15 cmp eax,0x10 / jge 跳过清零，1<=len<0x10 时先 mov byte [edx],0；八值取对应 <Player @ X>，未命中取 0x889f64。'
'(c) id2slot 0x510ed0 体 42 条 [0x510ed0,0x510f52) 2 个 ret：八值分别 push 序号 0..7 → mov ecx,[0xa8b230] → call 0x68c030（体 [0x68c030,0x68c04d)，cmp eax,0x10 界 + mov eax,[ecx+eax*4+0x1180]，越界返回 -1，ret 4）→ 越界/jl 返回 0，否则 mov ecx,[0xa8022c] + mov eax,[ecx+eax*4]。'
'(d) valid8 0x510f60 体 20 条 [0x510f60,0x510fa6) 两个 c3：八条 cmp ecx,0x117b..0x1182 全 jne 链，命中 mov al,1@0x510fa3，否则 xor al,al@0x510fa0。'
'(e) 八串实测 = <Player @ A>..<Player @ H>（0x825070 起递减 0x10），与 id 0x117b..0x1182 严格一对一：21 个 id2slot 调用点 21/21 前置一个 valid8 调用（0x6e0ac6→0x6e0ad1 等），无配对者恰 5 处（0x47557d/0x47564a/0x6f10e5/0x6f1586/0x6f2083）。'
' ㉒**R209 House INI 读写对（slot 类 house 读入/写出）**：'
'0x475540（read，62 条、4 个 ret 0xc、5 个直接调用点 0x49c32c/0x49c35c/0x500a05/0x69833a/0x6f10dc）先 call 0x528a10(section,key,0x889f64,buf,0x80)，失败返回 section 指针；成功走 name2id，id 合法直接返回 id；否则 call 0x5117d0 按 [obj+0x64]/[obj+0x24] 双字段名匹配，未命中（-1）时 push 0x1b0 + call 0x7c8e17（= push 1 / push size / call 0x7c9442 的 operator new 包装）+ call 0x5113f0 以该名构造 House（构造器写 [obj+0xb8]=-1、[obj+0xb4]/[obj+0xbc]=-1、[obj+0xcc]=[obj+0xd4]=0x3ff00000 即 double 1.0 高半），再按 [0xa83c9c] 指针相等线性扫描到 [0xa83ca8] 返回下标，仍无则 -1。'
'0x475610（write，76 条、1 个 ret 0xc、4 个调用点 0x49c8d2/0x49c939/0x69917e/0x6f161d）以 0x817474(<none>) 预填缓冲，id 合法走 0x510e10 转名，-2/-3 两支写 0x81c008(<random>)，-1/负/>= [0xa83ca8] 三路保持默认，最后 call 0x528660(section,key,buf)。'
'写回器 0x6f1550 的 House 取值双形态：0x6f1575 mov eax,[obj+0xc4] 非空则 0x6f1578 mov ebp,[eax+0x34]→[+0xb8]（指针缓存优先），否则 0x6f1580 mov ecx,[obj+0xc8] + 0x6f1586 call valid8 合法才用该 id，否则 ebp 保持 0x6f156d 的 -1。'
' ㉓**R209 两个全局 House 数组口径**：[0xa83c9c]=指针数组基址、[0xa83ca8]=元素个数（循环界与上界同源，无独立容量常量）；全 .text 引用 56 + 54 = 110，写点 6 处（0x4e6fe7/0x4e7047 写 9c；0x4e7011/0x5115db/0x5116f0/0x5127af 写 a8）；两者均落 .data 的 raw 结束 0x87e000 之后（BSS 虚拟尾段，无文件字节，dw/cstr 取不到）。另一族 [0xa8022c]/[0xa80238]（引用 180/118）配 [0xa8b230] 是 House 建索引数组，与名字表 0xa83c9c 不是同一数组。'
' ㉔**R209 静态不可达登记**：0x510d10（87 条、1 个 c3、全 .text call 0 处、dword 地址引用 0 处）是用 [0x7e14a4]=USER32 SendMessageA（IAT 0x7e1394 起第 68 槽）填下拉框的注册器：8 组 (push 0x143 名字 / push 0x151 id) = CB_ADDSTRING(323) + CB_SETITEMDATA(337)，静态无调用者。'
' ㉕**R209 自错 E6（口径订正，推翻 R208 本项部分计数）**：capstone disasm_lite 遇不可解字节返回、不前进；「按 64KB 分块、每块解到解不动再跳下一块」的写法会在块内首个坏字节处静默截断。本镜像全 .text 4,063,232 B 逐块不重同步只解出 1,150,117 条（消费率 28.3%，97 处坏字节），逐字节重同步后 1,394,134 条。直接 call 计数随之订正：0x410a60 6→8、0x410b90 2→3、0x475540 4→5、0x475610 4→4、0x510f60 18→26、0x510fb0 1→1、0x510e10 1→1、0x5117d0 27→33、0x526b00 40→49、0x526810 28→54、0x510ed0 0→21、0x502d30 27→43。字节级 E8+rel32 扫描与重同步解码两口径对上述 15 个目标逐一相等（0 差异）。'
' ㉖**R209 前置不对称定因**：0x410a60（装载前置，103 条、3 个 ret 4）在 0x410a7f call 0x526810 后 test eax/eax + je 0x410b7d 早退（返回 al=0），因为 0x526810 三条 ret 4 路径返回「指针或 0」；0x410b90（写回前置，30 条、ret 4）在 0x410ba1 call 0x5257c0 后不判定，因为 0x5257c0 三条 ret 8 路径（0x525848/0x5259b6/0x525a00）之前各有 mov al,1，恒真。另 0x889f64 在 0x528a10 体（174 条、2 个 ret 0x14）内 0 引用，全段 695 处引用均为调用方传入的「默认值字符串」实参指针，把它当 0x528a10 的读缓冲是错的。'
)
ADD56=(' 【R209 复证】本纪律在本轮再次被实测命中：不重同步 1,150,117 条 vs 重同步 1,394,134 条，'
       '且同一目标 0x410a60 的 call 站点数 6 → 8、0x526810 28 → 54；'
       '本轮所有站点数一律以「逐字节重同步」口径给出，并以字节级 E8+rel32 扫描作第二口径交叉验证（15 目标 0 差异）。')
hit=0
for r in rows:
    if r[0]=='F29':
        old_len=len(r[1]); r[1]=r[1]+ADD29; hit+=1
        ck('A5 F29 追加成功且不缩短',len(r[1])>old_len,(old_len,len(r[1])))
    if r[0]=='F56':
        old_len=len(r[1]); r[1]=r[1]+ADD56; hit+=1
        ck('A6 F56 追加成功且不缩短',len(r[1])>old_len,(old_len,len(r[1])))
ck('A7 恰好命中 F29+F56 两行',hit==2,hit)
out=io.StringIO()
w=csv.writer(out,delimiter='\t',lineterminator='\n',quoting=csv.QUOTE_MINIMAL)
for r in rows: w.writerow(r)
data=out.getvalue().encode('utf-8')
ck('A8 新文件 CR=0',data.count(b'\r')==0)
ck('A9 新文件 57 行 5 列',len(data.decode().split('\n'))-1==57, len(data.decode().split('\n'))-1)
ck('A10 字节增长',len(data)>OLDB,(OLDB,len(data)))
if fails: print('[ABORT]',fails); raise SystemExit(1)
os.makedirs(NEWD,exist_ok=True)
fd=os.open(NEW,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(data)
chk=open(NEW,'rb').read()
ck('A11 回读 sha 一致',hashlib.sha256(chk).hexdigest()==hashlib.sha256(data).hexdigest())
ck('A12 回读字节一致',len(chk)==len(data))
print('NEW V610 sha=%s bytes=%d'%(hashlib.sha256(chk).hexdigest(),len(chk)))
