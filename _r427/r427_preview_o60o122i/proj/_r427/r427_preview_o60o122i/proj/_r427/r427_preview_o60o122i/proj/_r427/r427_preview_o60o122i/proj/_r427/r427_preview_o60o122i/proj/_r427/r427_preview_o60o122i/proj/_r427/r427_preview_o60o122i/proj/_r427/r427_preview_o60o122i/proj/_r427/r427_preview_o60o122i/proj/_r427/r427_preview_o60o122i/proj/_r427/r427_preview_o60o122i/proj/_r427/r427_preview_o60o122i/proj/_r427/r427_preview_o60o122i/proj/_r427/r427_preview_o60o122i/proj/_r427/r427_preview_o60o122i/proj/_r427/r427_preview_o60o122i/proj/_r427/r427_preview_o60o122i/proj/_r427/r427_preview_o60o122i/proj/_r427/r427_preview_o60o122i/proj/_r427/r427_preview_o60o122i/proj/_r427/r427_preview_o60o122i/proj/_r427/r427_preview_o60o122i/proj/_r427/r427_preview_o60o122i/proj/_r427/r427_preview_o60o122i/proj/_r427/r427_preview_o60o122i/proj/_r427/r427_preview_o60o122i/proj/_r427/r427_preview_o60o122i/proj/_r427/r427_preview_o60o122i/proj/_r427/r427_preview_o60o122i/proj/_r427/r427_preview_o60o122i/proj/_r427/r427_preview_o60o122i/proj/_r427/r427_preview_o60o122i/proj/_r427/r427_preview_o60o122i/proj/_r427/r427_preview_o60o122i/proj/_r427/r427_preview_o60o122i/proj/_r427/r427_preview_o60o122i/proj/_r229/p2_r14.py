# -*- coding: utf-8 -*-
"""R229 p2：R14_COMMON 追加 §2.237（独占备份 -> 断言旧 CR/sha/字节 -> 一次性写入 -> 回读）"""
import os, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
RC=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r229_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')

APP = """
## 2.237 · R229（2026-11-29）· obj+0xa4 = char[0x50] 名字缓冲（0x408080 与 0x407860 双站点互证）+ 0x407860 = three-stream 初始化器（Audio Stream 拷入 +0xa4 + 三函数指针槽 +0xb0/+0xb8/+0xbc 落 obj+0x14 子对象）+ 0x7c91d0 = strncpy 家族（181 条 / 4 出口 / 3 字节 NUL 补齐）+ 0x4dc760 三段链（+0x5d4 → +0x24 → byte+0xf2）宿主类仍未取得

**一 · `0x408080` 函数体定案（R228 待办①的写侧关闭）.** 入口 `0x408076 ret` + `0x408077..0x40807f` **9×90**，函数体恰 **11 条 / 0x1e 字节**，`ret` 在 `0x40809d`，其后 `90 90`（⇒ R227 定的「`0x408095` 是起点」正确，R226 的「非指令起点」仍为错）：`0x408080 push esi` / `0x408081 mov esi,ecx` / `0x408083 push 0x50` / `0x408085 push edx` / `0x408086 lea eax,[esi+0xa4]` / `0x40808c push eax` / `0x40808d call 0x7c91d0` / `0x408092 add esp,0xc` / `0x408095 mov byte [esi+0xf3],0` / `0x40809c pop esi` / `0x40809d ret`。首字节 `56 8b f1 6a 50`。该函数体内 **vftable 安装 0 处**，且 `0x408080` **不属任何 vftable 槽**（槽目标集合 6692 个中无此地址）。

**二 · `obj+0xa4 = char[0x50]`（新取得的字段形状，双站点互证）.** 三个字节级事实合成：①`0x408086 lea eax,[esi+0xa4]` + `0x408083 push 0x50` + `call 0x7c91d0`（副本上界 = **0x50**）；②`0x408095 mov byte [esi+0xf3],0`，而 **`0xa4 + 0x50 = 0xf4`**，故 `+0xf3` 恰是这块缓冲的**最后一个字节**（strncpy 截断后补 NUL）；③`0x407922 lea edx,[ebx+0xa4]`（另一函数同偏移，见第三段）。⇒ `obj+0xa4` 是一块 **0x50 字节的字符名缓冲**，`0x408080` 是「把 `edx` 指向的串安全拷进名字缓冲并强制末字节 NUL」。R227/R228 记的「`0x408080` 侧对象带 `+0xa4`」由此从「带一个偏移」升级为「带一块有上界的缓冲」。

**三 · `0x407860` = three-stream 初始化器（新取得，`0x408080` 的 this 主要来源）.** 对象尺寸 **0x1b58**（`0x40787d mov eax,0x1b58`），分配请求 **push 0xf8** + `0x4078a1 call 0x7c8e17`（R228 已证的分配器），随后 `0x4078b1 rep stosd` 清 **0x3e** 个 dword。体内 **vftable 立即数 0 处**、**不在任何 vftable 槽** ⇒ 不是构造器而是**初始化/装配函数**。关键序列 `0x407918..0x407940`：`mov edi,0x8162c8`（串 **Audio Stream**）→ `or ecx,0xffffffff` / `xor eax,eax` / `repne scasb` / `not ecx` / `sub edi,ecx`（**手写 strlen**，字节 `83c9ff`/`33c0`/`f2ae`/`f7d1`/`2bf9`）→ `mov esi,edi` / `mov edi,edx`（`edx` = `[ebx+0xa4]`）→ `shr ecx,2` / `rep movsd` / `mov ecx,eax` / `and ecx,3` / `rep movsb`（DWORD+BYTE 两段拷贝，字节 `c1e902`/`f3a5`/`8bc8`/`83e103`/`f3a4`）⇒ **把 "Audio Stream" 拷进 `obj+0xa4`**，与第二段是同一字段的两条独立写入路径。随后 `0x407949 mov [eax+0xc0],ebx`（子对象自指针回指宿主），`0x407952/5f/6c` 三条 `mov [reg+0xb0/+0xb8/+0xbc], imm32` 分别装 **0x4079c0 / 0x407a30 / 0x407a60**，宿主寄存器来自 `0x40794f/5c/69` 的 `mov reg,[ebx+0x14]` ⇒ 这三个函数指针落在 **`obj+0x14` 所指子对象的 `+0xb0/+0xb8/+0xbc`**，不是 vftable（三目标前驱均无合式 COL）。三函数首指令：`0x4079c0 push esi; push edi; mov edi,ecx; mov esi,[edi+0xc0]; ...`、`0x407a30 push esi; mov esi,[ecx+0xc0]; test byte [esi+0xc],3; je ...`、`0x407a60` 与 `0x407a30` **同 5 条前缀**（仅 jcc 目标差）⇒ 后两者是同一判据的两个分支。**到达面**：对齐 `call` **4 处 = `0x5bc8cd`/`0x72072b`/`0x7522fb`/`0x752ae6`**，`e8+rel32` 暴力口径**同 4 址**。

**四 · `0x7c91d0` = strncpy 家族（新取得，R228 只记「被 163 处 call」）.** 函数体 **181 条**，末尾 `0x7c9377 ret 0x10`，后接 `0x7c937a` 起 **4×CC** 填充（⇒ 边界可复算）。**4 个 ret 站** `0x7c9229`/`0x7c9258`/`0x7c92cd`/`0x7c9377`。判据：①首条 `0x7c91d0 mov ecx,[esp+0xc]` = **第 3 参计数**；②`0x7c91d5 test ecx,ecx` + `0x7c91d7 je 0x7c9253`（**count==0 直接返回 dst**）；③`0x7c91dd mov esi,[esp+0x14]`（src）、`0x7c91e7 mov edi,[esp+0x10]`（dst）；④**逐 dword 拷贝** `0x7c9259 mov [edi],edx` / `0x7c925b add edi,4` / `0x7c925e dec ecx` / `0x7c925f je 0x7c9210`，体内**无任何 rep movs 前缀指令**（反控：m23 S4-5 已把「rep movsd」这一错误预期改成实测形态）；⑤两条「拷完补齐」出口 `0x7c924b mov byte [edi],al` 与 `0x7c9259`+`0x7c9261 mov edx,0x7efefeff` 的对齐探测（MSVC 的 3 字节 NUL 填充惯用法）。体内**直接 call 0 条** ⇒ 纯字节循环实现、非库转发。对齐 `call` 到达 **163 处**。

**五 · `0x4dc760` 三段链定案（R228 待办①的读侧仍开放）.** 函数体 **11 条** `[0x4dc760,0x4dc785)`，**两条出口**（R228 m5 在首个 `ret` 处截断属主会话自错）：`mov eax,[ecx+0x5d4]` / `test eax,eax` / `je 0x4dc77e` / `mov eax,[eax+0x24]` / `mov dl,byte [eax+0xf2]` / `test dl,dl` / `je 0x4dc77e` / `fld qword [0x7e1718]` / `ret` / `0x4dc77e fld qword [ecx+0x530]` / `ret`。`0x4dc77e` 的 6 字节 `dd 81 30 05 00 00` 解码 = `fld qword [ecx+0x530]`（**double 口径**）；`0x7e1718` 处 double 实测 **1.0**。到达面：对齐 3 处 = `0x42b50e`/`0x42bec3`/`0x42c2ba`，`e8` 暴力口径同 3 址；**不在任何 vftable 槽**。语义：`[ecx+0x5d4]` 为空的或 `[[ecx+0x5d4]+0x24]` 的 `byte+0xf2` 为 0 时返回 `[ecx+0x530]`（fallback 值），否则返回常量 **1.0** ⇒ 「可选覆盖值 + 1.0 缺省」模式。

**六 · `byte+0xf2` 写入者全量（跨类禁互代再证）.** 全 `.text` 内 **byte 宽度** `mov byte ptr [reg+0xf2], ...` 的写站点**恰 2 处**：`0x6f07d9`（TeamTypeClass 构造器 `0x6f06e0` 体内）与 `0x6f138b`（TeamTypeClass INI 读 `0x6f108a` 体内）。**word 宽度**站点 1 处 `0x5de397`（`[esp+0xf2]` 栈缓冲，非对象字段）。反控：TeamTypeClass 构造器体内 **`[reg+0x24]` 访问 0 处** ⇒ 第五段链上那个「中间对象」**不是** TeamTypeClass 实例，故 R228 遗留的「`+0xf2` 是否即 TeamTypeClass::AvoidThreats」**无法由 offset 相同推出**，须先定位中间对象的类。`+0x530` 站点全量 **33 条**，其中既有 `fld qword [reg+0x530]`（double）也有 `mov [reg+0x530],0x3f19999a`（float 0.6）⇒ **同偏移跨类语义不同、禁互代**（第三次独立复现）。

**七 · `0x408080` 的调用语义（新取得，三者同构）.** 三个调用点前置均为 `mov ecx,eax`（字节 `8bc8`）、`mov edx,imm32`：`0x72073e` ← `0x720737 mov edx,0x844750`（**Music Stream**）；`0x752311` ← `0x75230a mov edx,0x84667c`（**EVA Stream**）；`0x752afc` ← `0x752af5 mov edx,0x846688`（**Taunt Stream**）。调用后**立即** `mov edx,[0x87e744]`/`[0x87e740]`+`mov ecx,[0xb1d4cc]`+`call 0x407b40`，再 `mov edx,[0x87e754]`/`[0x87e750]`+`call 0x407b50`（三处同构）⇒ `0x408080(streamObj, name)` 是「给某个 stream 对象设置名字」，分别对应 Music/EVA/Taunt 三条流；`0x407860` 装的是第四条 **Audio Stream**。反控：`0x8162c8 = Audio Stream` **不属**上列三串。

**八 · 判据与跨家族.** `_r229/` 取证脚本 m1..m23 + 执行员产物 `x1_exec.*` / `x2_exec.*`；结论判据汇总为单一套件 **`m23_final_suite.py`：60 断言 / 0 FAIL**（S0 基建正控 4 + S1 函数体 7 + S2 缓冲形状 6 + S3 初始化器 14 + S4 strncpy 8 + S5 到达面/常量串 7 + S6 三段链 7 + S7 写入者 4 + S8 双口径 3）。exec `#607`（hy4，25 回合 / 3.22′，无 OVERTIME）：X1/X3/X4/X5 与主会话一致（`0x408080` 13 条因其起点多算 2 条 90 后指令，`0x4dc760` 9 条因首个 ret 截断，**两处均经 m23 按「ret 后接 90/CC 或命中已知入口」定尾订正**）；其 X2「口径 A=0、口径 B=3」正确指出**线性扫描失步**，主会话 m23 用同一 `ALIGNED` 表复算得 **3 处**、与暴力口径同址，**失步不影响 call 目标表**（call 指令本身被正确解码），故采信 3 而非 0。exec `#610`（hy4，EXEC2）：T2.2 报 `[reg],imm32` 仅 3 处且**均判非 vftable**（`0x4079c0`/`0x407a30`/`0x407a60`），与主会话第三段结论一致；其 T3.2 把 `0x407860` 的 level-1 调用者判为含 `MouseClass`/`TiberiumClass`/`VoxClass` 等的巨型函数（`0x5bc6ca`/`0x720594`/`0x75276e`），**与主会话「`0x407860` 是 `0x408080` 的 this 生产者之一」不冲突**（同一初始化器被多条流共用），但**这些类名不可反过来当作 `0x407860` 的宿主类**（反控：其体内 vftable 立即数 0 处）。
**自错 6 条 0 进结论**：E1 `m3`/`m4` 的 `IDX` 写成 `{a:k for k,a in enumerate(INS)}`（`a` 是四元组）致 `0x408080`/`0x4dc760` 全 KeyError，改 `{i[0]:k ...}` 后恢复；E2 `m2`/`m5`/`m16` 的 `body()` 在**首个 `ret`** 处截断，把 `0x408080` 记成 46 条、`0x4dc760` 记成 123 条（含下一个函数的体），定尾判据改为「ret 后 `nop`/`cc`/命中已知入口」后得 **11/11**；E3 `m1` 回溯从 `ret` 直接跳到下一条**不跳 NOP**，得 `0x408077`（NOP 区）当函数起点；E4 `m16` C6 把 `mov edx,0x844750` 的 imm32 小端字节**写成 `50 74 84 00`**，实际 `50 47 84 00`；E5 `m20` W2/W3/X3/Z1 四条**凭猜测写字节串**（`8d 9b` vs 实测 `8d 93`、`or ecx,-1` 的 `83 c9 ff` 三段切分、`8998` vs `8998` 的 ModRM 位、`[eax+0xc0]` 的 reg 字段），改为**解码后比对 `mnemonic`/`op_str`** 全通过；E6 `m23` S4-5/S4-7 把 `rep movsd` 与 `b7[1..2]` 索引当成应然，实测该函数**无 rep movs**、`test` 在 `b7[2]`。另 `m14_vt2.py` 因在后台被 `pkill` 中断且未落文件，其用途（核 `0x4079c0` 等三点非 vftable）已由 m23 S3-8/S3-11 覆盖。

**九 · 三轮门禁实跑（fail-closed）.** `check_disc`（canonical = `lead/next_re_20261117_r14/check_disc.py`，GATE_VER=R166）**exit 0**：结构/路径/节/自检全 PASS、live checks **31**、C16 末节 **236** pinned、C19/C20 ok。`facts_floors`（`_r160/facts_floors.py`）**exit 0**：D10 pointer sha `91024a48…` / 341650 B 与 CUR 一致、结构与证据链全 ok。`gate_runner`（`_r161/gate_runner.py`）**exit 0**：G1=G2=G3=ok、GATE_VER=R166。**如实登记**：`lead/next_re_20261117_r14_real/check_disc.py`（一份 R102 期的旧副本，GATE_VER=R102）同目录跑出 **2 FAIL**（C10 self GATE_VER 认定 R166≠R102、C11 frozen registry sha 被 R137 之后的新增类改动）；该副本**不是 canonical**（canonical 在 `next_re_20261117_r14/`），其 2 FAIL 属「旧副本 + 冻结哈希未随新类更新」的自伤，**不进本轮结论**，但作为「『哪份是当前版』盲区」的实证样本记入下轮待办。

**未取得**：①`0x4dc760` 三段链**中间对象**（`[[ecx+0x5d4]+0x24]`）的类——`byte+0xf2` 写入者只有 TeamTypeClass 两处而其 ctor 体内无 `+0x24`，故该中间对象**不是** TeamTypeClass，类仍未取得；②`0x4dc760` 宿主对象（`+0x5d4`/`+0x530` 双字段）的类；③`0x408080`/`0x407860` 的**宿主类名**（两者均无 vftable 安装，`0x408080` 的 this 由三条不同调用链提供）；④`obj+0x14` 所指子对象（`+0xb0/+0xb8/+0xbc` 三函数指针槽的宿主）的类与三回调语义；⑤`+0x0c` 守卫字节置位者（R228 遗留，14 槽只见读）。
`gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
"""

b,dst=bak(RC,'S2237')
ck('R1 备份独占创建',os.path.exists(dst),dst)
ck('R2 旧 CR==1081',b.count(b'\r')==1081,b.count(b'\r'))
ck('R3 旧字节==2027427',len(b)==2027427,len(b))
ck('R4 旧 sha 前缀 d3d2dfd5',hashlib.sha256(b).hexdigest().startswith('d3d2dfd5'),hashlib.sha256(b).hexdigest()[:16])
ck('R5 追加段无 CR','\r' not in APP)
ck('R6 追加段以空行开头',APP.startswith('\n'))
ck('R7 追加段含 §2.237 标题','## 2.237 · R229' in APP)
s=b.decode('utf-8')
ck('R8 旧文件末节 = 2.236 且无 2.237','2.236 · R228' in s and '2.237' not in s)
if fails: print('[ABORT]',fails); raise SystemExit(1)
new=(s+APP).encode('utf-8')
open(RC,'wb').write(new)
back=open(RC,'rb').read()
ck('R9 回读 CR==1081',back.count(b'\r')==1081,back.count(b'\r'))
ck('R10 回读字节增长',len(back)>len(b),(len(b),len(back)))
ck('R11 回读含 2.237',b'## 2.237' in back)
ck('R12 回读 sha 一致',hashlib.sha256(back).hexdigest()==hashlib.sha256(new).hexdigest())
print('[WROTE] R14_COMMON %d -> %d B sha=%s'%(len(b),len(new),hashlib.sha256(new).hexdigest()[:16]))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
