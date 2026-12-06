# -*- coding: utf-8 -*-
"""R275: GOAL_THREE_TARGETS 追加 §1372（CR 保持 337）。"""
import os,hashlib,time,re
ROOT='/home/t628/projects/ra2-campaign-forge'
LG=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'; BASE=ROOT+'/R17_LEAD_BASELINE'
old=open(LG,'rb').read()
def ck(n,c,d=''): print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else '')); assert c,n+str(d)
ck('S0 CR=337',old.count(b'\r')==337,old.count(b'\r'))
txt=old.decode('utf-8')
secs=re.findall(r'^## §(\d+) ·',txt,re.M)
ck('S1 末节 1371',secs[-1]=='1371',secs[-2:])
SEC="""
## §1372 · R275 虚表总体从字节重建：COL 1216 / vtable 1214 / 类名 954 + COL 配对律（col_va = 家族最小地址主视图 COL，954/954）+ 装表位移律（多 COL 家族 254 组 0 违例）

问题：out/reverse/symbols.json 的 954 条 vtable_va / col_va 可不可信。已知 vfuncs 与字节 954/954 相等，但 col_va 只有 866/954 满足 dword[vt-4]==col_va。

一·census 从字节重建。COL 判据 = 4 字节对齐 c 满足 dword[c]==0 且 dword[c+0xc] 指向 td 且 dword[td]==0x7f9594 且 td+8 为编译期名；vtable 判据 = 4 字节对齐 V 满足 dword[V] 落 .text 且 dword[V-4] 是某 COL。实测 COL **1216** / vtable **1214** / 类名 **954**，每类 vtable 数直方图 **1:860, 2:10, 3:6, 4:76, 5:1, 7:1**（两套独立实现同值）。1216−1214=2 的两个 COL 后面无 code 指针。反控：td 常量换 0x7f9598 ⇒ 0 命中；去 dword[c]==0 ⇒ COL 2221 / vtable 1214；去 COL/td 判据 ⇒ 候选 28032、保留 4.33%。

二·symbols.json 是 census 真子集。954 个 vtable_va 差集 0；vfuncs 与 dword[vt+4*i] **954/954** 相等，平移 4 字节反控 0。census 多出 **260** 张次级虚表**全部**被 .text 32 位立即数引用（260/260、1113 站点），随机 260 个 .rdata/.data/.text 地址命中率均 0/260。

三·COL 配对律（订正）。dword[vt-4]==col_va 者 **866**、不等 **88**；88 条的 td **88/88 相同**、pCHD **88/88 相同**、dword[vt-4] 与 954 个 col_va 交集 **0/88**、自身 COL 自洽 **88/88**。**954/954 的 col_va 恒等于家族地址最小的 COL**；88 条 col_va 偏移字段 {12:76, 24:6, 21784:3, 1728:1, 4:1, 44:1}、dword[vt-4] 偏移字段 {0:82, 4:6}；88 条家族 vtable 数 {2:4,3:6,4:76,5:1,7:1}、866 条匹配项 {1:860,2:6}。⇒ symbols.json 的 col_va 是**主视图 COL**，不是「该 vtable 相邻 COL」；用它当「该 vtable 的 COL」会在 88 类上取错偏移。

四·装表位移律（本轮主律）。COL 的 +4 偏移字段 == 构造器装表位移。字节直证：AbstractClass 0x410198/0x41019e/0x4101a5/0x4101ac 四条 c7 分别 [eax]/[eax+4]/[eax+8]/[eax+0xc] ← 0x7e1f50/0x7e1f34/0x7e1f2c/0x7e1f24（off 0/4/8/12）；BuildingClass 0x43b71f/725/72c/733 ← 0x7e3ebc/0x7e3ea0/0x7e3e98/0x7e3e90（off 0/4/8/12）；InfantryClass 0x517acc/0x517ad2/0x517ad8/0x517adf ← 0x7eb058/0x7eb03c/0x7eb034/0x7eb02c（off 0/4/8/12，其中 0x517ad2 的基址 eax=esi+4）。量化：全 .text 1 392 706 条指令（disasm_lite 64KB 分块 skipdata）命中 vtable 装表 **4951** 条（esp 基址 1112 条域外）；按 (页号, 根基址寄存器, 类名) 归组、组内 ≥2 条且家族 ≥2 张 ⇒ **254 组全部满足 disp+根基址增量 == COL 偏移，违例 0**；强口径（组含家族全部成员）**6 组 0 违例**。

五·自抓错 3 条。①只按 (页号,寄存器) 归组 ⇒ 44 组伪违例（多类共用同页同寄存器）；②不解析寄存器别名 ⇒ 189 组 3 违例（`lea edi,[esi+4]` 类预偏置），解析后 254/254；③WaveClass 0x75ea45 用 [edi] 存 0x7f6bd8，0x75ea15 是 `lea edi,[esi+4]`，位移 0+4 == COL 偏移 4。

六·.detour 64 字节描述符。16 dword = **0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0**；0x727444 全镜像 1 处（fileoff 0x497004）、.text 0 处；载荷 0x497040 起 `4d 5a 90 00`、e_lfanew 0x108 处 `01 00 00 80`；载荷内指向 [0x793000,+0x2718) 的 dword **372** 个；载荷 ASCII 串 358 条含 xyr.dll / KERNEL32.dll / VirtualProtect / CreateProcessA / OpenMutexA。

落盘。FACT_INDEX 升 **V637**（F58 列 2 追加 R275 组、列 4 追加 limitations，其余 61 行逐单元格相同；474761 B / 36f9c169… / CR 0 / 63 行 5 列）；facts_floors 重钉 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256=d7046ec1…；gate_runner LEDGER 同步；facts_floors exit 0（D0..D10 全 PASS）、gate_runner G1/G2/G3 全 ok。四件套：R14_COMMON §2.319（CR 1081）、LEAD_LOCK RL（CR 137）、LEDGER §1372（CR 337）、STATUS_BOARD R275（≤300 行，CR 0）。

未取得。①census / 位移律无运行期验证；②260 张次级虚表无 symbols.json 记录，COL 归属只能读 dword[vt-4]；③位移律只在多 COL 家族域内成立，单 COL 家族 537 组里 402 成 / 135 败（多为同一模板类作为成员内嵌不同偏移），**单 COL 家族位移语义未给**；④.detour 描述符两块宿主区间（0x40f0e0 起 0x140 B、.rdata 0x3e1000 起 0x608 B）语义未定；⑤载荷 372 个自相对 dword 是否构成完整表未证；⑥生成侧谁写 .detour 仍无证据。审计 #921（deepseek/audit/50 轮）17.87 分 error_max_turns 未交付，本轮无跨家族审计结论可采纳。
"""
assert '\r' not in SEC
new=txt.rstrip('\n')+'\n'+SEC
newb=new.encode('utf-8')
ck('S2 CR 保持 337',newb.count(b'\r')==337,newb.count(b'\r'))
ck('S3 新末节 1372',re.findall(r'^## §(\d+) ·',new,re.M)[-1]=='1372')
dst='%s/GOAL_THREE_TARGETS_20261018.md.before_r275_%s.bak'%(BASE,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
open(LG,'wb').write(newb)
chk=open(LG,'rb').read()
ck('S4 回读 CR=337 且含 §1372',chk.count(b'\r')==337 and '## §1372'.encode() in chk)
ck('S5 旧内容为前缀',chk.startswith(old))
print('bytes',len(chk),'sha',hashlib.sha256(chk).hexdigest()[:16])
