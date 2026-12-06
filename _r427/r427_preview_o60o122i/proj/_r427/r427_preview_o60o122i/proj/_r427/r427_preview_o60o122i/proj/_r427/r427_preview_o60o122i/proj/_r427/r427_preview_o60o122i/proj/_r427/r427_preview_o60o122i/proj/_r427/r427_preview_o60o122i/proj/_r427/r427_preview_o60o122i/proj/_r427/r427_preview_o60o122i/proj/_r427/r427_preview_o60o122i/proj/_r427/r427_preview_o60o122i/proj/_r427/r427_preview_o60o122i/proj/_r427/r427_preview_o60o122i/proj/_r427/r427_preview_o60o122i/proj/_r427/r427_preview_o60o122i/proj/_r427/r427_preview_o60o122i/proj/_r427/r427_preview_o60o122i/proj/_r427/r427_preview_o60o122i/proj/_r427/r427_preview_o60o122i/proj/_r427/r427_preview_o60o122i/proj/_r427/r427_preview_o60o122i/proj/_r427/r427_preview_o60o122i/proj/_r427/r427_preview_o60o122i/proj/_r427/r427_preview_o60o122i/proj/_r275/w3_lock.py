# -*- coding: utf-8 -*-
"""R275: LEAD_LOCK 追加字母段 RL（CR 保持 137）。"""
import os,hashlib,time,re
ROOT='/home/t628/projects/ra2-campaign-forge'
LL=ROOT+'/lead/LEAD_LOCK'; BASE=ROOT+'/R17_LEAD_BASELINE'
old=open(LL,'rb').read()
def ck(n,c,d=''): print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else '')); assert c,n+str(d)
ck('L0 CR=137',old.count(b'\r')==137,old.count(b'\r'))
txt=old.decode('utf-8')
letters=re.findall(r'^## (R[A-Z]) ·',txt,re.M)
ck('L1 末段是 RK',letters[-1]=='RK',letters[-3:])
SEC="""
## RL · R275 虚表总体从字节重建：COL 1216 / vtable 1214 / 类名 954（直方图 1:860,2:10,3:6,4:76,5:1,7:1）+ COL 配对律（col_va 恒等于家族最小地址主视图 COL，954/954；88 条不等的三重否证）+ 装表位移律（多 COL 家族 254 组建表组 0 违例）+ .detour 64 字节描述符全列

**A · census 从字节独立重建.** 判据只用文件字节：COL = 4 字节对齐 c 满足 dword[c]==0 且 dword[c+0xc] 指向 td 且 dword[td]==0x7f9594 且 td+8 是编译期名；vtable = 4 字节对齐 V 满足 dword[V] 落 .text 且 dword[V-4] 是某 COL。实测 **COL 1216 / vtable 1214 / 不同类名 954**，每类 vtable 数直方图 **1:860, 2:10, 3:6, 4:76, 5:1, 7:1**（主会话实现与 _r275/c_census.py 第二实现同值）。1216−1214=2 是两个 COL 后面没有 code 指针。反控：td 常量换 0x7f9598 ⇒ **0 命中**；去掉 dword[c]==0 ⇒ COL 2221 而 vtable 仍 1214；去掉 COL/td 判据只留「dword 落 .text」⇒ 候选 28032，保留 1214 = **4.33%**。

**B · symbols.json 是 census 的真子集.** 954 个 vtable_va 差集 0/954；vfuncs 与 dword[vt+4*i] 逐项相等 **954/954**，平移 4 字节反控 **0**。census 多出的 **260** 张次级虚表**全部**被 .text 32 位立即数引用（260/260、1113 站点），同口径随机 260 个 .rdata / .data / .text 地址命中率均 **0/260**。

**C · COL 配对律（订正既有读法）.** dword[vt-4]==col_va 者 **866**、不等 **88**。88 条的 col_va 与 dword[vt-4] 的 td **相同 88/88**、pCHD **相同 88/88**；88 个 dword[vt-4] 与 954 个 col_va 集合交集 **0/88**（否证配对错位）；88/88 的 dword[vt-4] 自身 COL 自洽（否证异类结构）。**954/954 的 col_va 恒等于该家族地址最小的 COL**；88 条 col_va 偏移字段 **{12:76, 24:6, 21784:3, 1728:1, 4:1, 44:1}**，其 dword[vt-4] 偏移字段 **{0:82, 4:6}**；88 条家族 vtable 数 **{2:4,3:6,4:76,5:1,7:1}** 而 866 条匹配项 **{1:860,2:6}**。⇒ symbols.json 的 col_va 是**主视图 COL**，不是「与该 vtable 相邻的 COL」；用它当「该 vtable 的 COL」会在这 88 类上取错偏移。

**D · 装表位移律（主律）.** COL 的 +4 偏移字段 == 构造器装表位移。字节直证：AbstractClass 0x410198 `c7 00 50 1f 7e 00` [eax]←0x7e1f50(0) / 0x41019e `c7 40 04 34 1f 7e 00` [eax+4]←0x7e1f34(4) / 0x4101a5 `c7 40 08 2c 1f 7e 00` [eax+8]←0x7e1f2c(8) / 0x4101ac `c7 40 0c 24 1f 7e 00` [eax+0xc]←0x7e1f24(12)；BuildingClass 0x43b71f/725/72c/733 ← 0x7e3ebc(0)/0x7e3ea0(4)/0x7e3e98(8)/0x7e3e90(12)；InfantryClass 0x517acc [esi]←0x7eb058(0)、0x517ad2 [eax]←0x7eb03c(4，eax=esi+4)、0x517ad8 [esi+8]←0x7eb034(8)、0x517adf [esi+0xc]←0x7eb02c(12)。量化：全 .text 线性扫描 **1 392 706** 条（disasm_lite 64KB 分块 skipdata）命中 `mov dword ptr [reg(+disp)],<census vtable>` **4951** 条（基址 esp 1112 条为栈传参、域外）；按 (页号, 根基址寄存器, 类名) 归组、只取组内 ≥2 条且家族 ≥2 张 vtable ⇒ **254 组全部满足 disp+根基址增量 == COL 偏移字段，违例 0**；强口径（组含家族全部成员）**6 组全成员 0 违例**。

**E · 自抓错 3 条.** ①只按 (页号,基址寄存器) 归组 ⇒ 726 组 44 组伪违例（多类共用同页同寄存器）；②不解析寄存器别名 ⇒ 189 组 3 违例（TerrainClass / VoxelAnimClass / WaveClass，均为 `lea edi,[esi+4]` 类预偏置），解析后 254/254；③WaveClass 0x75ea45 `c7 07 d8 6b 7f 00` 用 [edi] 存 0x7f6bd8，0x75ea15 是 `lea edi,[esi+4]`，位移 0+4 == COL 偏移 4。

**F · .detour 64 字节描述符.** 16 dword = **0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0**。0x727444 全镜像仅 1 处（fileoff 0x497004），.text 内 0 处。fileoff 0x497040 起 `4d 5a 90 00`，e_lfanew 0x108 处 `01 00 00 80`（非 PE 签名，是存根自身 DOS 头）。载荷内指向 [0x793000,0x793000+0x2718) 的 dword **372** 个（自相对指针以 .detour 自身 RVA 为基）；载荷 ASCII 串 358 条含 xyr.dll(0x497d68) / KERNEL32.dll / VirtualProtect / CreateProcessA / OpenMutexA。0x40f0e0 作为 dword 全镜像 1 次（即 [rec+0x10]），0x793000 作为 dword 2 次（PE 头 DD[1] 与 [rec+0x28]）。

**反控与未取得.** 反控见 A/B/C 各条（0 命中 / 交集 0/88 / 随机 0/260）。未取得：①census 与位移律无运行期验证；②260 张次级虚表无 symbols.json 记录，COL 归属只能直接读 dword[vt-4]；③位移律只在多 COL 家族域内成立，单 COL 家族同判据 537 组里 402 组成立、135 组不成立（多为同一模板类作为成员内嵌不同偏移），**单 COL 家族位移语义未给**；④.detour 描述符 [rec+0x10]/[rec+0x14]（宿主 0x40f0e0 起 0x140 字节）与 [rec+0x20]/[rec+0x24]（.rdata 0x608 字节）语义未定；⑤载荷 372 个自相对 dword 是否构成完整表未证；⑥生成侧谁写 .detour 仍无证据。

**跨家族审计.** #921 deepseek/audit/50 轮 **17.87 分 error_max_turns 未交付报告**（本轮无审计结论可采纳；其进程内中间产物 c_census.py / c_pair.py / c_law3.py 与主结果 1216/1214/954、配对律读数一致，仅计交叉实现核对）；#922 deepseek/audit/25 轮 见收口记录。#919 hy4free/exec 23 轮 4.1 分、#920 hy4free/exec 36 轮 3.98 分，主会话已复算其关键数字。并发峰值 2 ≤ MAX_SUBAGENTS。
"""
assert '\r' not in SEC
new=txt.rstrip('\n')+'\n'+SEC
newb=new.encode('utf-8')
ck('L2 CR 保持 137',newb.count(b'\r')==137,newb.count(b'\r'))
ck('L3 新末段 RL',re.findall(r'^## (R[A-Z]) ·',new,re.M)[-1]=='RL')
dst='%s/LEAD_LOCK.before_r275_%s.bak'%(BASE,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
open(LL,'wb').write(newb)
chk=open(LL,'rb').read()
ck('L4 回读 CR=137 且含 RL',chk.count(b'\r')==137 and b'## RL \xc2\xb7' in chk or b'## RL ' in chk)
ck('L5 旧内容为前缀',chk.startswith(old))
print('bytes',len(chk),'sha',hashlib.sha256(chk).hexdigest()[:16])
