# -*- coding: utf-8 -*-
"""R209S18 m261：R14_COMMON.md 追加 §2.255（CR 保持 1081），含 CR 断言与 wx 备份"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
P=os.path.join(ROOT,'lead','next_re_20261117_r14','R14_COMMON.md')
BK=os.path.join(ROOT,'lead','R17_LEAD_BASELINE','R14_COMMON.md.before_r209_s18_20261129.bak')
src=open(P,'rb').read()
print('before bytes=%d CR=%d LF=%d sha=%s'%(len(src),src.count(b'\r'),src.count(b'\n'),hashlib.sha256(src).hexdigest()[:16]))
assert src.count(b'\r')==1081 and len(src)==2203404
txt=src.decode('utf-8')
SEC = """
## 2.255 R209 第十八段：0x6bb9a0 的唯一调用者是 WinMain（S17「E8 站点 0」假阴性根因定位）+ 体界订正为 0x6bb9a0..0x6be1b5 + 0x7f7c70 = IID_IPersist 三线证据 + QI 分发器族 82 体

**A · 第一优先项（gamemd.exe 静态本体，全部字节实测）**

A1. **0x6bb9a0 的唯一调用者 = WinMain**。全 .text 内 E8/E9 rel32 目标恰为 0x6bb9a0 的站点**恰 1 个**：0x7cd8ea，字节 `E8 B1 E0 EE FF`（rel32 = -1122127）。该站点在 PE 入口 0x7cd80f 体内：Characteristics=0x032f（未置 IMAGE_FILE_DLL 0x2000）、Subsystem=2（GUI）、AddressOfEntryPoint RVA 0x3cd80f。入口体 CFG 口径 **81 条 / 253 B / 唯一 ret 0x7cd90b**，四实参 push 序列实测为 `WinMain(hInstance=GetModuleHandleA(NULL), hPrev=esi=0, lpCmdLine=[ebp-0x64], nCmdShow=eax)`，其中 nCmdShow 先取 GetStartupInfoA 的 wShowWindow（`test byte [ebp-0x30],1` → `movzx eax,word [ebp-0x2c]`）否则常量 `0xa`。IAT 符号由导入描述符实测解析（16 个描述符 / 372 槽）：0x7e1240 = KERNEL32.GetModuleHandleA、0x7e1264 = KERNEL32.GetStartupInfoA、0x7e1280 = GetCommandLineA、0x7e1288 = GetVersion、0x7e15d8 = ole32.CoRegisterClassObject、0x7e11c8/0x7e11cc = InterlockedIncrement/Decrement、0x7e11e0 = CloseHandle、0x7e1384 = OLEAUT32.#34。**故 R209S17 报的「全 .text 对 0x6bb9a0 的 E8 站点 0」是假阴性**，且该注册函数由 CRT 启动侧的 WinMain 在 CreateWindow 之后直接调用，不是 DllMain、也不是「静态不可达」。

A2. **假阴性根因（可复现，第二次咬同一类陷阱）**：capstone `disasm_lite` 在块内遇到不可解码字节即**整块静默放弃**，不重同步。实测（目标站点 0x7cd8ea）：块 0x1000 → 1,323,451 条 / 命中 1；块 0x4000 → 1,269,429 / 1；块 0x10000 → 1,150,117 / **0**；块 0x40000 → 630,226 / **0**；整段 → 155,215 / **0**。逐块定位：块 0x7c1000 内 lite 只解 **7002** 条即停在 0x7c5d91，下一字节 0x7c5d92 = **0xFE**（不可解码），而同一块 strict+skipdata 解 **23361** 条。⇒ 「站点计数」必须同时声明 skipdata **与**块大小，二者缺一即可给出「0 站点」这种看似干净的假值。此结论与 §2.254 的 cmpsd 口径量化同源，但本轮证明它对**任意目标**成立（不再限于 A7 形态）。

A3. **0x6bb9a0 真实体界订正**：0x6bb9a0..**0x6be1b5**，10261 B / **2937 条** / **7 个 ret 分支**（0x6bbe53 ret 0x10、0x6bbed3 ret 0x10、0x6bc337 ret 0x10、0x6bd881 ret 0x10、0x6bd8a1 ret 0x10、0x6be074 ret、0x6be173 ret 0x10），体内 0x6be06f 为 `jmp 0x4c8fe0` 跳板，其后 0x6be1b5 起 **8 B 全 0x90** 填充围栏（围栏前 8 字节 `00 6a 01 e8 27 dc 10 00`）。由此订正 S17 两处错：① 「尾部 0x6bd890..0x6bd8a1 线性失步」——0x6bd884..0x6bd8a1 在 CFG 口径下是标准 SEH 收尾（`xor eax,eax / mov ecx,[ebp-0x10] / mov fs:[0],ecx / pop edi / pop esi / pop ebx / mov esp,ebp / pop ebp / ret 0x10`），不是失步；② 把 0x6bec44（`jmp 0x7b86b0`）当函数尾——它属围栏**后**另一个函数。体内 call 计数随之定稿：`call 0x6c6400` = **78**、`call 0x7c8e17`(operator new) = **84**、`call esi` = **82**（S17 的 84 含 0x6bec0a / 0x6bec1c 两个围栏外站点）。

A4. **0x7f7c70 = {0000010C-0000-0000-C000-000000000046} = IID_IPersist**，三条独立证据线：(a) 字节面 data1=0x010C、data4=C000-000000000046；(b) 表结构面 0x7f7c70/0x7f7c80/0x7f7c90/0x7f7ca0 是**连续 4 个 OLE 核心 IID** {0000010C}/{00000109}/{00000000}/{00000001} = IPersist / IPersistStream / IUnknown / IClassFactory（0x7f7cb0/0x7f7cc0 = {B196B287}/{B196B286} 属 OLE 远程代理族，进一步坐实该区是 OLE IID 表）；(c) 消费面：IID 分发器 **0x410260**（CFG 体 60 条 / 155 B / 3 个 ret 全 0xc）以 `mov ecx,4 + mov edi,imm32 + repe cmpsd` 依次比较 **0x7f7c90 → 0x7f7c80 → 0x7f7c70 → 0x7e9ae0**，另有 3 个同语义宿主：0x4f6830（82 条 / 215 B / 5 个 IID，含 0x7ea768、{CAACF210}、{B196B284}）、0x5125a0（60 条 / 155 B / 4 个 IID）、0x55a9b0（63 条 / 164 B / 3 个 IID）。**0x7f7c70 全 .text imm32 站点恰 4 个**：0x4102b1 / 0x4f68c9 / 0x5125dd / 0x55aa2d，全部落在上述 4 个宿主体内（`mov edi,imm32`，imm 在指令 +1）。

A5. **QI 分发器族全量**：模板字节 `8B 44 24 0C 53 85 C0` 全 .text **82 站点**（首 0x410260、末 0x6c6050）。按 IID 序列分组：**77 个同构体**（步长恒 **0x180**、体 **39 条 / 101 B**、**3 个 ret 全 0xc**、序列恒 `IUnknown → IClassFactory`）——即 77 个 TClassFactory 的 slot0（与 §2.254 的 77 张表一一对应）；加 **5 个异类**：0x410260 与 0x5125a0（4 IID，含 IPersist）、0x49ff80（`IUnknown → {B196B287}` IRPCStubBuffer）、0x4a2990（`IUnknown → {0000000C} → {0D5CD78E-6470-11D2-9B74-00104B972FE8}`）、0x41eaf1（**ret 8、无 IID 比较，非 QI**，是模板字节的假阳）。族统计：{4 条体:0, 39 条体:78, 53 条体:1, 60 条体:2, 40 条体:1}；82 = 77 + 5。

A6. **0xa8e8c8**（S17 记的「首段静态 pUnk」）落在 .data 的 **BSS 尾**：.data 文件尾 0x87e000 < 0xa8e8c8 < 虚拟尾 0xb79be4，`r2o()` 返回 None ⇒ **静态不可见其 vptr**，只能是运行期赋值的静态类工厂单例槽位；全镜像 dword==0xa8e8c8 的指针站点**恰 2 个**：.text **0x4e7ce2** 与 **0x6bc436**（后者在注册函数首段的 push 序列里）。故「0xa8e8c8 的类型」静态不可定 ⇒ 留动态。

A7. **资源与 rclsid 面（与执行员 #670 逐位对账）**：.rsrc **113 叶**、类型集 {1:1, 3:7, 4:1, 5:98, 12:1, 14:4, 16:1}、**RT_STRING(6) = 0**（⇒ CLSID 名不可能来自资源串表，这是一条**负结论**，关掉了「用资源串表给 78 个 CLSID 命名」的路线）；全镜像 GUID 文本 ascii **0** / utf16 **0**；CLSID 字面量 ascii **8** 个。78 段注册模板与 78 个唯一 rclsid 经主会话独立复算与 #670 **逐位一致**（交集 78、顺序全同；#670 表里 type16 的 308 B 是行错配，实测 **1032 B**，308 是 type 1 的字节数）。

**B · 自错清单（0 进结论，全部当场被断言抓住）**

B1. **「首终止指令即停」第三次咬人**：m244 的 `body()` 解到 0x41026f 的 `ret 0xc` 就停，把 0x410260 报成「体 7 条」——真值 60 条 / 155 B。同一个坑还咬了 m221（把 0x6bd8a1 判读成失步）与 m226（把 0x6bec44 当 0x6bb9a0 尾）。修正为 CFG 口径（只认 jcc/jmp 目标续解）后三处同时自洽。

B2. **执行员 #671（hy4 执行卡 B）的「0x7f7c90 = 零 GUID」是错的**：0x7f7c90 的 16 字节是 `00…00 C0 00 00 00 00 00 00 46`，data4 = C000-000000000046，即 {00000000-0000-0000-C000-000000000046} = **IID_IUnknown**；它把「data1 全零」误当成零 GUID。0x7f7ca0 才是 {00000001-…} = IClassFactory。它另外两数我方复现：0x7f7c70 imm32 站点 4 个、0x7f7c80 imm32 站点 64 个（4 mov + 60 push）。

B3. m221 的「CFG 体 0x6bb9a0..0x6bec44 / 3740 条」把围栏后的另一个函数并进来（差 0x6bec44-0x6be1b5 = 0xA8F）；m227 的「lite 全段 call/jmp 89,457 条 vs objdump 83,259 边」口径不可比（字节级 E8 81,715 + E9 9,133 = 90,848 是**字节数**，含立即数与数据口袋），未采纳。

B4. m234/m235 首版把 0xa8e8c8 当可读地址（`dw()` 返回 None 抛 TypeError）——它落在 BSS，无文件背书，这是本轮最晚才纠正的口径。

**C · 判据与执行面**

C1. `_r209/s18_FINAL.py` / `.out`：**20 断言 20 PASS / 0 FAIL**（A0-A6 / B1-B4 / C1 / D1-D2 / E1-E4 / F1-F2），单遍输出含全部数字；正控（sha256、PE 头、正目标站点）与反控（0x6bb9a1 站点 0、0xa8e8c8 不在 77 族地址域）各就位。

C2. 执行员 **#670**（hy4，`_r209/exec_s18/`：res_clsid.py 26523 B + .out 27256 B + CONCLUSION.md 11664 B）**status=failed / error_max_turns（61 回合 / 8.57 分超预算 6.0）**，但其三件产物已落盘可用；我方独立复算其 .rsrc 表、78 rclsid 集与顺序、全镜像 GUID 文本 0、CLSID 8 —— 除 type16 字节数一项（308 → 1032）外全部成立，故**部分采纳并订正一项**。执行员 **#671**（hy4，`_r209/exec_s18b/`：iid_census.py 9988 B + .out 29974 B + CONCLUSION.md 4658 B）**succeeded（24 回合 / 8.0 分，有 OVERTIME）**，其站点计数 4/64 复现成立，其「零 GUID」与「not_determined」两条被我方字节反驳（见 B2 与 A4）。

C3. 跨家族审计 **#672**（deepseek 只读，25 分钟预算）**本轮内未返回**（派单后两次 `wait_subagents` 均超时退出，未产出 `_r209/audit_s18.md`）。按 §2.12 规则 D，本轮**不采信任何未复算的审计主张**，全部结论由主会话 `s18_FINAL.py` 独立复算；审计卡已落盘 `_cards/r209s18_audit.md`，下轮开工先回收 #672。

C4. 资源纪律：全程未对整段 .text 开 `md.detail=True`；全段扫描一律 `disasm_lite` + <=64 KB 分块或字节级扫描；函数体用 CFG 有界切片（span 0x400..0x600）后即弃；所有命令带 timeout；收口前确认无孤儿进程。gamemd.exe sha256 `73201cc0…3476`、4825360 B。

**D · 落盘**

D1. FACT_INDEX 升 **V619**：新增 **F59**（[已证]，statement 4231 B / limitations 1318 B，16 条证据路径），sha256 `cc0d40f952bd264e52d1d72e9224d46ad77f64703f93d449d8c0e32c82c5efa6`、**383135 B**、**59 数据行**（F01..F59）。指针 `FACT_INDEX_CURRENT.md` V618 → **V619**。

D2. 三处同步重钉：`facts_floors.py`（EXPECT_CUR 路径 / CUR_SHA256 / TOTAL_BYTES 377293→383135 / GRADES[F59] / FLOORS[F59]=(4231,1318) / D3 58→59 行 / D4 range(1,59)→range(1,60) / MASTER 重算）、`gate_runner.py`（LEDGER → V619）、`check_disc.py`（**C16 新增第 255 节**，表项 246→**247** 节，`C16_FLOORS_SHA256` 重算）。

D3. 四件套：R14_COMMON **§2.255**（本节，CR 保持 **1081**）、GOAL **§1305**（CR 保持 **337**）、LEAD_LOCK **QZX**（CR 保持 **137**）、STATUS_BOARD 第 209 轮第十八段（CR 保持 **0**，行数 <= 300）。

**E · 未取得（下轮）**

E1. 0xa8e8c8 的类型与 78 段注册的返回值消费链（0x7cbddc → 0x7cbe1c）需动态断点。
E2. IPersist 的「0x010C → 名字」这一步依赖 OLE 规范（外部知识）；若只认镜像内证据应记 strong 而非已证，已在 F59 的 limitations 写明。
E3. 0x4f6830 / 0x55a9b0 两宿主的**入口身份**是按序言字节族（85 D2/85 C0 75 08 B8 03 40 00 80 C2 0C 00）反推的，无任何 E8 直接指向 ⇒ 形态推定，未做调用图实证。
E4. 0x7b86b0（围栏后函数尾部 jmp 目标，体 33 条）的语义未定名，仅见 GetCommandLineA/CloseHandle/TerminateProcess 系调用。
"""
assert txt.endswith('\n')
new=txt+SEC.lstrip('\n')
assert new.count('\r')==1081, new.count('\r')
assert new.count('\n')==txt.count('\n')+SEC.lstrip('\n').count('\n'), (new.count('\n'),txt.count('\n'),SEC.count('\n'))
b=new.encode()
with open(BK,'xb') as f: f.write(src)
assert hashlib.sha256(open(BK,'rb').read()).hexdigest()==hashlib.sha256(src).hexdigest()
with open(P,'wb') as f: f.write(b)
chk=open(P,'rb').read()
assert chk==b and chk.count(b'\r')==1081
print('after  bytes=%d CR=%d LF=%d'%(len(chk),chk.count(b'\r'),chk.count(b'\n')))
# 新节 body 字节（供 C16 floor）
import re
s=chk.decode()
m=re.search(r'^##\s+2\.255\b.*',s,re.M)
body_bytes=len(s[m.start():].encode())
print('§2.255 body bytes = %d  (floor 50%% = %d)'%(body_bytes,body_bytes//2))
print('saved NEWBODY=%d'%body_bytes)
open('_r209/s18_body_bytes.txt','w').write('%d\n%d\n'%(body_bytes,body_bytes//2))
