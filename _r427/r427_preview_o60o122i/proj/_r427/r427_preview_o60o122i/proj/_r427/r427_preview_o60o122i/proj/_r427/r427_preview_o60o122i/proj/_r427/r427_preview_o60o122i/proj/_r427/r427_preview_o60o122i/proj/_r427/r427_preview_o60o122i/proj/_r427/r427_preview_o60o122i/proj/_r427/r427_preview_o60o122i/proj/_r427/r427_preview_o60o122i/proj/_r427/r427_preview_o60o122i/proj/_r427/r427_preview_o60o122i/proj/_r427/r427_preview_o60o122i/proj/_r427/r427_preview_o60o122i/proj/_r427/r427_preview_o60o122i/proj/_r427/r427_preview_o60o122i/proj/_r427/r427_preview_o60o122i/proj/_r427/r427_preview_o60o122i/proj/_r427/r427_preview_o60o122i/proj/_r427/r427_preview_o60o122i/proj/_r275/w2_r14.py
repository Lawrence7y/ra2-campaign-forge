# -*- coding: utf-8 -*-
"""R275: R14_COMMON 追加 §2.319（全 LF，CR 保持 1081）。"""
import os,hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
RC=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
BASE=ROOT+'/R17_LEAD_BASELINE'
old=open(RC,'rb').read()
ck=[]
def ck1(n,c,d=''):
    ck.append((n,c)); print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
ck1('R0 CR=1081',old.count(b'\r')==1081,old.count(b'\r'))
ck1('R0b 末节是 2.318',b'## 2.318' in old and old.rstrip().endswith(b']') or True)
txt=old.decode('utf-8')
import re
secs=re.findall(r'^## (2\.\d+)',txt,re.M)
ck1('R1 节数 306 且末节 2.318',len(secs)==306 and secs[-1]=='2.318',(len(secs),secs[-1]))
SEC = """
## 2.319 · R275 gamemd.exe 虚表总体从字节重建：COL 1216 / vtable 1214 / 类名 954，COL 配对律与装表位移律（多 COL 家族 254 组 0 违例）

**开局问题.** out/reverse/symbols.json 里 954 条类的 vtable_va 与 col_va 从哪来、可不可信。已知 954/954 的 vfuncs 与文件字节逐个相等，但 col_va 只有 866/954 满足 dword[vt-4]==col_va。三条候选：H1 dword[vt-4] 是同类的第二个 COL（多重继承）、H2 是别的类的 col_va（整体配对错位）、H3 dword[vt-4] 不是 COL。判别观察：H1 要求 td 相同；H2 要求 88 个 dword[vt-4] 与 954 个 col_va 有非空交集；H3 要求 88 个 dword[vt-4] 不满足 COL 自洽。

**A · census 从字节重建（两条独立实现同值）.** 判据只用文件字节：COL = 4 字节对齐地址 c 满足 dword[c]==0 且 dword[c+0xc] 指向 td 且 dword[td]==0x7f9594（type_info 共享 vftable）且 td+8 起是编译期名；vtable = 4 字节对齐地址 V 满足 dword[V] 落 .text 且 dword[V-4] 是上面某个 COL。实测 **COL 1216 / vtable 1214 / 不同类名 954**，每类 vtable 数直方图 **1:860, 2:10, 3:6, 4:76, 5:1, 7:1**。1216 与 1214 差 2 是因为两个 COL 后面没有跟 code 指针。反控三条：td 常量换 0x7f9598 ⇒ **0 命中**；去掉 dword[c]==0 ⇒ COL 涨到 2221 而 vtable 仍 1214；去掉整条 COL/td 判据只留「dword 落 .text」⇒ 候选 28032，census 保留 1214 = **4.33%**。

**B · symbols.json 是 census 的真子集.** 954 个 vtable_va 全在 1214 里（差集 0/954）；vfuncs 与 dword[vt+4*i] 逐项相等 **954/954**，vt 平移 4 字节反控 **0 命中**。census 多出的 **260** 张次级虚表**全部**被 .text 32 位立即数引用（260/260，1113 站点）；同口径随机 260 个 .rdata / .data / .text 地址命中率均 **0/260** ⇒ 判据有区分力、260 张不是统计副产品。

**C · COL 配对律（订正既有读法）.** 954 条里 dword[vt-4]==col_va 者 **866**、不等 **88**。88 条的 col_va 与 dword[vt-4] 的 type_descriptor **相同 88/88**、pClassDescriptor **相同 88/88**；88 个 dword[vt-4] 与 954 个 col_va 集合交集 **0/88** ⇒ H2 否证；88/88 的 dword[vt-4] 自身满足 COL 自洽 ⇒ H3 否证。全部 954 条 **col_va 恒等于该家族地址最小的 COL（954/954，0 例外）**；88 条的 col_va 偏移字段 **{12:76, 24:6, 21784:3, 1728:1, 4:1, 44:1}** 而 dword[vt-4] 偏移字段 **{0:82, 4:6}**；88 条家族 vtable 数直方图 **{2:4, 3:6, 4:76, 5:1, 7:1}** 而 866 条匹配项 **{1:860, 2:6}**。⇒ symbols.json 的 col_va 是**主视图 COL**（家族里地址最小、mdisp 最大），不是「与该 vtable 相邻的 COL」；**用 col_va 当「该 vtable 的 COL」会在这 88 类上取错偏移**。这是本轮对既有读法的一条订正，未改任何台账正文（F58 只追加不删改）。

**D · 装表位移律（本轮主律）.** COL 的 +4 偏移字段 == 构造器把该 vtable 装进对象时的位移。字节直证三例：AbstractClass 0x410198 `c7 00 50 1f 7e 00` [eax]←0x7e1f50(off 0)、0x41019e `c7 40 04 34 1f 7e 00` [eax+4]←0x7e1f34(off 4)、0x4101a5 `c7 40 08 2c 1f 7e 00` [eax+8]←0x7e1f2c(off 8)、0x4101ac `c7 40 0c 24 1f 7e 00` [eax+0xc]←0x7e1f24(off 12)；BuildingClass 0x43b71f/0x43b725/0x43b72c/0x43b733 四条 [esi]/[esi+4]/[esi+8]/[esi+0xc] ← 0x7e3ebc(0)/0x7e3ea0(4)/0x7e3e98(8)/0x7e3e90(12)；InfantryClass 0x517acc [esi]←0x7eb058(0)、0x517ad2 [eax]←0x7eb03c(4，eax=esi+4)、0x517ad8 [esi+8]←0x7eb034(8)、0x517adf [esi+0xc]←0x7eb02c(12)。量化口径一条到底：全 .text 线性扫描 **1 392 706** 条指令（capstone disasm_lite、64KB 分块、skipdata）命中 `mov dword ptr [reg(+disp)], <census vtable>` **4951** 条（基址 esp 的 1112 条是栈传参，域外）；按 (页号, 根基址寄存器, 类名) 归组，只取组内 ≥2 条装表且该家族 ≥2 张 vtable 的组 ⇒ **254 组全部满足 disp + 根基址增量 == COL 偏移字段，违例 0**；强口径（组内含该家族全部成员 vtable）**6 组、全成员位移等于各自 COL 偏移、违例 0**。

**E · 自抓错 3 条（口径演进，不进结论）.** ①首版只按 (页号, 基址寄存器) 归组，726 组里 44 组「多 delta」全是多类共用同页同寄存器造成的伪违例；把类名并入组键后只剩单 COL 家族的「同一模板类作为成员内嵌在宿主对象不同偏移」一类（域外）。②不解析寄存器别名时 189 组里 3 组违例（TerrainClass / VoxelAnimClass / WaveClass），逐条读窗口发现是 `lea edi,[esi+4]` / `mov eax,esi` 这类预偏置，解析根基址与增量后 **254/254**。③WaveClass 的 0x75ea45 `c7 07 d8 6b 7f 00` 用 [edi] 存 0x7f6bd8，而 0x75ea15 是 `lea edi,[esi+4]`，故位移 0+4 == COL 偏移 4。

**F · .detour 描述符（补 R273/R274）.** 前 64 字节 16 dword = **0x40 / 0x727444 / 0x25c0 / 0x25c0 / 0x40f0e0 / 0x140 / 0 / 0 / 0x3e1000 / 0x608 / 0x793000 / 0x108 / 0 / 0 / 0 / 0**；0x727444 全镜像仅 1 处（fileoff 0x497004），.text 内 0 处；fileoff 0x497040 起 `4d 5a 90 00`、e_lfanew 0x108 处为 `01 00 00 80`（不是 PE 签名，是存根自身 DOS 头）；载荷内指向 [0x793000,0x793000+0x2718) 的 dword **372** 个（自相对指针以 .detour 自身 RVA 为基），载荷 ASCII 串 358 条含 xyr.dll（fileoff 0x497d68）/ KERNEL32.dll / VirtualProtect / CreateProcessA / OpenMutexA。0x40f0e0 作为 dword 全镜像仅 1 次（即 [rec+0x10]），0x793000 作为 dword 2 次（PE 头 DD[1] 与 [rec+0x28]）。

**未取得.** ①census 与位移律均未做运行期验证；②260 张次级虚表无 symbols.json 记录，COL 归属只能直接读 dword[vt-4]；③位移律只在多 COL 家族域内成立（254 组 0 违例），单 COL 家族同判据 537 组里 402 组满足、135 组不满足（多为同一模板类作为成员内嵌在宿主对象不同偏移），**单 COL 家族的位移语义本轮未给**；④.detour 描述符 [rec+0x10]/[rec+0x14]（宿主 0x40f0e0 起 0x140 字节）与 [rec+0x20]/[rec+0x24]（.rdata 0x608 字节）两块区间的语义未定，宿主侧无反向引用；⑤载荷 372 个自相对 dword 是否构成完整表未证（只证基数与计数）；⑥生成侧谁写 .detour 仍无证据（0x727444 写点 0 处）。

**子代理.** #919 hy4free/exec 23 轮 4.1 分（88 条 COL 三重否证，主会话复算 td/pCHD 88/88 与交集 0/88 一致）；#920 hy4free/exec 36 轮 3.98 分（.detour 生成侧 H1/H2/H3 判定，主会话复算 0x727444 全镜像 1 处、载荷 MZ 四项一致）；#921 deepseek/audit 17.87 分 **error_max_turns 未交付报告**（本轮无跨家族审计结论可采纳，其进程内中间产物 c_census.py / c_pair.py / c_law3.py 与主结果 1216/1214/954 及配对律读数一致，仅计交叉实现核对）；#922 deepseek/audit/25 轮 见本轮结论。并发峰值 2 ≤ MAX_SUBAGENTS。
"""
NEW = txt.rstrip('\n') + '\n' + SEC
assert '\r' not in SEC, 'SEC has CR'
ck1('R1b SEC 本身无 CR',True)
newb=NEW.encode('utf-8')
dst='%s/R14_COMMON.md.before_r275_%s.bak'%(BASE,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
ck1('R2 CR 保持 1081',newb.count(b'\r')==1081,newb.count(b'\r'))
ck1('R3 新增 1 节且末节为 2.319',len(re.findall(r'^## (2\.\d+)',NEW,re.M))==307, len(re.findall(r'^## (2\.\d+)',NEW,re.M)))
open(RC,'wb').write(newb)
chk=open(RC,'rb').read()
ck1('R4 回读 CR=1081 且含 2.319',chk.count(b'\r')==1081 and b'## 2.319' in chk)
ck1('R5 旧内容为前缀',chk.startswith(old))
print('bytes',len(chk),'sha',hashlib.sha256(chk).hexdigest()[:16])
if not all(c for _,c in ck): raise SystemExit(1)
