# -*- coding: utf-8 -*-
"""R275: 升 FACT_INDEX V636 -> V637，只在 F58 列 2 追加 R275 证据组（第4列证据清单不动，避免 D7 变更）。"""
import csv,io,hashlib,os
src='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V636/FACT_INDEX.tsv'
raw=open(src,'rb').read()
assert hashlib.sha256(raw).hexdigest()=='2daa0435c6a4fb83a43a11a121ff1f60b4ed9f22404e5342b727bdd53f06d9f5', 'V636 sha mismatch'
assert raw.count(b'\r')==0
rows=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t',quoting=csv.QUOTE_MINIMAL))
assert len(rows)==63 and len(rows[0])==5
ADD=(
"【R275 追加·虚表总体从字节重建 + COL 配对律 + 装表位移律（主会话自测 0 FAIL）】"
"(1) **census 独立重建**：4 字节对齐扫 .rdata/.data，COL 判据 dword[c]==0 且 dword[c+0xc] 指向 td 且 dword[td]==0x7f9594 且 td+8 为编译期名；"
"vtable 判据 dword[V] 落 .text 且 dword[V-4] 是某 COL ⇒ **COL 1216 / vtable 1214 / 不同类名 954**，每类 vtable 数直方图 "
"**1:860, 2:10, 3:6, 4:76, 5:1, 7:1**（主会话与第二实现 _r275/c_census.py 同值）。反控：td 常量换 0x7f9598 ⇒ 0 命中；"
"去掉 dword[c]==0 ⇒ COL 涨到 2221 而 vtable 仍 1214；去掉整个 COL/td 判据 ⇒ 候选 28032，保留 1214 = 4.33%。"
"symbols.json 的 954 个 vtable_va 全在 census 里（差集 0），vfuncs 与 dword[vt+4*i] 逐项相等 **954/954**，平移 4 字节反控 0 命中；"
"census 多出的 **260** 个次级虚表**全部**被 .text 32 位立即数引用（260/260、1113 站点），同口径随机 260 个 .rdata/.data/.text 地址命中率均 0/260。"
"(2) **COL 配对律（订正既有读法）**：954 条里 dword[vt-4]==col_va 者 **866**，不等 **88**；88 条的 col_va 与 dword[vt-4] 的 "
"type_descriptor **相同 88/88**、pClassDescriptor **相同 88/88**、dword[vt-4] 与 954 个 col_va 的集合交集 **0/88**（排除配对错位）、"
"88/88 的 dword[vt-4] 自身满足 COL 自洽（排除异类结构）⇒ 结论：**symbols.json 的 col_va 记的是家族里地址最小（mdisp 最大）的主视图 COL**，"
"954/954 恒等于家族最小地址 COL；88 条的 col_va 偏移字段 {12:76, 24:6, 21784:3, 1728:1, 4:1, 44:1} 而 dword[vt-4] 偏移字段 {0:82, 4:6}；"
"88 条所属家族 vtable 数直方图 {2:4, 3:6, 4:76, 5:1, 7:1} 而 866 条匹配项 {1:860, 2:6} ⇒ **用 col_va 当「该 vtable 的 COL」会在这 88 类上取错偏移**。"
"(3) **装表位移律（本轮主律）**：COL 的 +4 偏移字段 == 构造器把该 vtable 装进对象时的位移。字节直证三例——AbstractClass "
"0x410198 `c7 00 50 1f 7e 00` [eax]←0x7e1f50(off 0) / 0x41019e `c7 40 04 34 1f 7e 00` [eax+4]←0x7e1f34(off 4) / 0x4101a5 `c7 40 08 2c 1f 7e 00` "
"[eax+8]←0x7e1f2c(off 8) / 0x4101ac `c7 40 0c 24 1f 7e 00` [eax+0xc]←0x7e1f24(off 12)；BuildingClass 0x43b71f/0x43b725/0x43b72c/0x43b733 四条 [esi]/[esi+4]/[esi+8]/[esi+0xc] ← "
"0x7e3ebc(0)/0x7e3ea0(4)/0x7e3e98(8)/0x7e3e90(12)；InfantryClass 0x517acc [esi]←0x7eb058(0)、0x517ad2 [eax]←0x7eb03c(4, eax=esi+4)、0x517ad8 [esi+8]←0x7eb034(8)、0x517ad9→0x517adf [esi+0xc]←0x7eb02c(12)。"
"量化：全 .text 线性扫描 1392706 条（disasm_lite 64KB 分块 skipdata）命中 `mov dword ptr [reg(+disp)],<census 虚表>` **4951** 条（基址 esp 的 1112 条为栈传参，域外）；"
"按 (页号, 根基址寄存器, 类名) 归组，取组内 ≥2 条且家族 ≥2 个 vtable 的组为域：**254 组全部满足 disp+根基址增量 == COL 偏移字段，违例 0**；"
"强口径（一组含该家族全部成员）**6 组、全成员位移等于各自 COL 偏移、违例 0**。反控链三条：只按 (页号,寄存器) 归组得 44 组伪违例（多类共用同页同寄存器）；"
"不解析寄存器别名时 189 组里 3 组违例（lea edi,[esi+4] 类预偏置）；解析后 254/254。"
"(4) **.detour 描述符**：前 64 字节 16 dword = 0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0；"
"0x727444 全镜像仅 1 处（fileoff 0x497004），.text 内 0 处；fileoff 0x497040 起 `4d 5a 90 00`、e_lfanew 0x108 处为 `01 00 00 80`（非 PE 签名，是存根自身的 DOS 头）；"
"载荷内指向 [0x793000,0x793000+0x2718) 的 dword **372** 个（自相对指针以 .detour 自身 RVA 为基），载荷 ASCII 串 358 条含 xyr.dll / KERNEL32.dll / VirtualProtect / CreateProcessA / OpenMutexA。"
"0x40f0e0 作为 dword 全镜像仅出现 1 次（即描述符 [rec+0x10]），0x793000 作为 dword 出现 2 次（PE 头 DD[1] 与描述符 [rec+0x28]）。"
)
LIM=(" R275 追加：①census 1216/1214/954 与二次实现一致但**未做运行期验证**；②配对律只在 symbols.json 的 954 条上成立，"
     "260 张次级虚表没有对应的 symbols.json 记录，其 COL 归属只能由 dword[vt-4] 直接读取；③装表位移律只在**多 COL 家族**域内成立"
     "（254 组 0 违例），单 COL 家族同判据 537 组里 402 组满足、135 组不满足（多为同一模板类作为成员内嵌在宿主对象不同偏移），"
     "本轮**未给单 COL 家族的位移语义**；④.detour 描述符 [rec+0x10]/[rec+0x14]（宿主 0x40f0e0 起 0x140 字节）与 [rec+0x20]/[rec+0x24]"
     "（.rdata 0x608 字节）两块区间的语义未定，宿主侧无反向引用；⑤载荷 372 个自相对 dword 是否构成完整表未证（只证基数与计数）；"
     "⑥生成侧谁写 .detour 仍无证据（0x727444 写点 0 处）；⑦审计员 #921（deepseek/audit/50 轮）以 error_max_turns 结束未交付报告，"
     "本轮**无跨家族审计结论可采纳**，参与交叉核对的 _r275/c_census.py / c_pair.py / c_law3.py 为同一审计员进程的中间产物，不计为审计。")
out=[]
for r in rows:
    if r[0]=='F58':
        r=r[:]
        r[1]=r[1]+ADD
        r[4]=r[4]+LIM
    out.append(r)
buf=io.StringIO()
w=csv.writer(buf,delimiter='\t',quoting=csv.QUOTE_MINIMAL,lineterminator='\n')
for r in out: w.writerow(r)
newb=buf.getvalue().encode('utf-8')
d='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V637'
os.makedirs(d,exist_ok=True)
tgt=d+'/FACT_INDEX.tsv'
assert not os.path.exists(tgt),'target exists'
with open(tgt,'xb') as f: f.write(newb)
print('WROTE',tgt,len(newb),'bytes CR',newb.count(b'\r'),'LF',newb.count(b'\n'))
print('sha',hashlib.sha256(newb).hexdigest())
chk=list(csv.reader(io.StringIO(open(tgt,'rb').read().decode('utf-8')),delimiter='\t'))
print('rows',len(chk),'cols',set(len(x) for x in chk))
f58=[x for x in chk if x[0]=='F58'][0]
print('F58 stmt bytes',len(f58[1].encode()),'lim bytes',len(f58[4].encode()),'col4 bytes',len(f58[3].encode()))
# 逐行确认其余 62 行逐单元格相同
old=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t'))
diff=[i for i in range(len(old)) if old[i]!=chk[i]]
print('changed rows',diff)
