# -*- coding: utf-8 -*-
"""R209S18 m266：GOAL §1305 / LEAD_LOCK QZX / STATUS_BOARD 第十八段（先归档满足 260 行规则）"""
import os,hashlib,re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
def bak(src,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(src),tag))
    data=open(os.path.join(ROOT,src),'rb').read()
    with open(b,'xb') as f: f.write(data)
    return hashlib.sha256(data).hexdigest(), len(data)
# ---------- 1 GOAL §1305 ----------
GP=os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')
sha0,n0=bak('lead/GOAL_THREE_TARGETS_20261018.md','GOAL')
g=open(GP,'rb').read()
assert g.count(b'\r')==337 and len(g)==5616104
SEC_G="""
## §1305 · R209 第十八段：0x6bb9a0 唯一调用者 = WinMain（S17「E8 站点 0」假阴性根因）+ 体界订正 0x6bb9a0..0x6be1b5 + 0x7f7c70 = IID_IPersist + QI 分发器族 82 体

**一、主攻（gamemd.exe 静态本体，第一优先项）**

1. **0x6bb9a0 的唯一调用者是 WinMain。** 全 .text 内 E8/E9 rel32 目标恰为 0x6bb9a0 的站点**恰 1 个**：**0x7cd8ea**，字节 `E8 B1 E0 EE FF`（rel32 = -1122127）。该站点位于 PE 入口 **0x7cd80f** 体内（Characteristics=0x032f 未置 0x2000、Subsystem=2 GUI、AddressOfEntryPoint RVA 0x3cd80f）。入口体 CFG 口径 81 条 / 253 B / 唯一 `ret` 0x7cd90b；四实参 push 序列实测 = `WinMain(hInstance=GetModuleHandleA(NULL), hPrev=esi=0, lpCmdLine=[ebp-0x64], nCmdShow=eax)`，nCmdShow 先取 GetStartupInfoA 的 wShowWindow（`test byte [ebp-0x30],1` → `movzx eax,word [ebp-0x2c]`）否则常量 `0xa`。IAT 符号由 16 个导入描述符 / 372 槽实测解析：0x7e1240=KERNEL32.GetModuleHandleA、0x7e1264=GetStartupInfoA、0x7e1280=GetCommandLineA、0x7e1288=GetVersion、0x7e15d8=ole32.CoRegisterClassObject、0x7e11c8/0x7e11cc=InterlockedIncrement/Decrement、0x7e11e0=CloseHandle、0x7e1384=OLEAUT32.#34。
   ⇒ **推翻 R209S17 的「全 .text 对 0x6bb9a0 的 E8 站点 0」**，且该注册路径不是 DllMain、也不是静态不可达。

2. **假阴性根因（可复现）。** capstone `disasm_lite` 在块内遇到不可解码字节即**整块静默放弃**，不重同步。目标 0x7cd8ea 实测：块 0x1000 → 1,323,451 条 / 命中 1；0x4000 → 1,269,429 / 1；0x10000 → 1,150,117 / **0**；0x40000 → 630,226 / **0**；整段 → 155,215 / **0**。块 0x7c1000 内 lite 只解 **7002** 条即停在 0x7c5d91，下一字节 0x7c5d92 = **0xFE**（不可解码）；同块 strict+skipdata 解 **23361** 条。⇒ 站点计数必须**同时**声明 skipdata 与块大小。

3. **0x6bb9a0 真实体界订正 = 0x6bb9a0..0x6be1b5**（10261 B / **2937 条** / **7 个 ret 分支**：0x6bbe53、0x6bbed3、0x6bc337、0x6bd881、0x6bd8a1、0x6be074、0x6be173），体内 0x6be06f 为 `jmp 0x4c8fe0` 跳板，其后 0x6be1b5 起 **8 B 全 0x90** 填充围栏。据此订正 S17 两处：① 「尾部 0x6bd890..0x6bd8a1 线性失步」在 CFG 口径下是标准 SEH 收尾（`xor eax,eax / mov ecx,[ebp-0x10] / mov fs:[0],ecx / pop edi/esi/ebx / mov esp,ebp / pop ebp / ret 0x10`）；② 0x6bec44（`jmp 0x7b86b0`）属围栏**后**另一函数。体内 call 定稿：`call 0x6c6400`=78、`call 0x7c8e17`=84、`call esi`=**82**。

4. **0x7f7c70 = {0000010C-0000-0000-C000-000000000046} = IID_IPersist**（关闭 S17 遗留 not_determined），三线证据：(a) data1=0x010C、data4=C000-000000000046；(b) 0x7f7c70/0x7f7c80/0x7f7c90/0x7f7ca0 是连续 4 个 OLE 核心 IID = IPersist / IPersistStream / IUnknown / IClassFactory（0x7f7cb0/{B196B287}、0x7f7cc0/{B196B286} 续接 OLE 远程代理族）；(c) 分发器 **0x410260**（CFG 60 条 / 155 B / 3 个 ret 全 0xc）以 `mov ecx,4 + mov edi,imm32 + repe cmpsd` 依次比较 **0x7f7c90 → 0x7f7c80 → 0x7f7c70 → 0x7e9ae0**，另有 3 宿主 0x4f6830（82 条 / 215 B / 5 IID）、0x5125a0（60 条 / 155 B / 4 IID）、0x55a9b0（63 条 / 164 B / 3 IID）。**0x7f7c70 imm32 站点恰 4 个**：0x4102b1 / 0x4f68c9 / 0x5125dd / 0x55aa2d（均 `mov edi,imm32`）。

5. **QI 分发器族全量。** 模板 `8B 44 24 0C 53 85 C0` 全 .text **82 站点**（首 0x410260、末 0x6c6050）：**77 个同构体**（步长恒 0x180、39 条 / 101 B、3 个 ret 全 0xc、序列恒 `IUnknown → IClassFactory`）= 77 个 TClassFactory 的 slot0，与 §1304 的 77 张表一一对应；加 5 异类：0x410260 与 0x5125a0（4 IID）、0x49ff80（`IUnknown → {B196B287}` IRPCStubBuffer）、0x4a2990（`IUnknown → {0000000C} → {0D5CD78E-6470-11D2-9B74-00104B972FE8}`）、**0x41eaf1（ret 8、无 IID 比较 = 模板假阳，非 QI）**。

6. **0xa8e8c8 定性收窄**：落在 .data 的 **BSS 尾**（文件尾 0x87e000 < 0xa8e8c8 < 虚拟尾 0xb79be4），`r2o()`=None ⇒ 静态不可见其 vptr，只能是运行期赋值的静态类工厂单例槽位；全镜像 dword==0xa8e8c8 **恰 2 站点**：.text **0x4e7ce2** 与 **0x6bc436**。

7. **负结论（关掉一条路线）**：.rsrc 113 叶、类型集 {1:1,3:7,4:1,5:98,12:1,14:4,16:1}、**RT_STRING(6)=0**，全镜像 GUID 文本 ascii/utf16 均 **0**，CLSID 字面量 ascii **8** ⇒ 「用资源串表给 78 个 CLSID 命名」这条路**不可行**。78 段注册模板与 78 唯一 rclsid 与执行员 #670 **逐位一致**（交集 78、顺序全同），仅其 type16 字节数 308 系行错配（实测 **1032 B**）。

**二、自错（0 进结论）**

E1 **「首终止指令即停」第三次咬人**：m244 把 0x410260 报成「体 7 条」（真值 60 条），m221 把 0x6bd8a1 判读成失步，m226 把 0x6bec44 当 0x6bb9a0 尾。改 CFG 口径后三处同时自洽。
E2 **执行员 #671 的「0x7f7c90 = 零 GUID」是错的**：其 16 字节 `00…00 C0 00 00 00 00 00 00 46`，data4=C000-000000000046，即 **IID_IUnknown**；0x7f7ca0 才是 IClassFactory。它另两数（4 / 64 站点）复现成立。
E3 m221 的「CFG 体 0x6bb9a0..0x6bec44 / 3740 条」把围栏后函数并入（多 0xA8F）；m227 的「lite 89,457 条 vs objdump 83,259 边」口径不可比（字节级 E8 81,715 + E9 9,133 = 90,848 是**字节数**），未采纳。
E4 m234/m235 首版把 0xa8e8c8 当可读地址（`dw()` 返回 None 抛 TypeError）——它在 BSS，最后才纠正。

**三、判据与执行面**

`_r209/s18_FINAL.py` **20 断言 20 PASS / 0 FAIL**（A0-A6 / B1-B4 / C1 / D1-D2 / E1-E4 / F1-F2），含正控（sha256、PE 头、正目标）与反控（0x6bb9a1 站点 0、0xa8e8c8 不在 77 族地址域）。执行员 **#670**（hy4，`_r209/exec_s18/`）**failed / error_max_turns（61 回合 / 8.57 分超预算）**但产物可读，我方独立复算其 .rsrc/78 rclsid/GUID 0/CLSID 8 —— 除 type16 一项外全成立，**部分采纳并订正一项**；**#671**（hy4，`_r209/exec_s18b/`）**succeeded（24 回合 / 8.0 分，有 OVERTIME）**，站点数复现、其两条主张被字节反驳。跨家族审计 **#672**（deepseek）**本轮内未返回**，两次 `wait_subagents` 均超时；按 §2.12 规则 D **不采信任何未复算主张**，全部结论由主会话独立复算，审计卡 `_cards/r209s18_audit.md` 已落盘待下轮回收。

**四、落盘**

FACT_INDEX **V619**（新增 F59 [已证]，statement 4231 B / limitations 1318 B / 16 证据路径），sha256 `cc0d40f952bd264e52d1d72e9224d46ad77f64703f93d449d8c0e32c82c5efa6`、**383135 B**、**59 数据行**；指针 V618→V619。三处重钉：`facts_floors.py`（路径/CUR_SHA256/TOTAL_BYTES 377293→383135/GRADES[F59]/FLOORS[F59]=(4231,1318)/D3 58→59/D4 range(1,60)/MASTER `7fdaeb26…`→`ba656aa2…`）、`gate_runner.py`（LEDGER→V619）、`check_disc.py`（C16 新增 **255: 5404**，表项 246→**247**，`C16_FLOORS_SHA256` `19317338…`→`79edaa40…`）。三门禁实跑 exit 0：check_disc（C19 `cc0d40f9/383135/V619` + C20 三路一致 + C16 247 节 pinned 247 / unpinned 0）、facts_floors（D0-D10 全 PASS，D7 322/213/43/16 不变）、gate_runner（G1=G2=G3=ok，G3e 247 节）。**门禁先红后绿如实记录**：check_disc 首跑 **FAIL C16 254 节 9684 < 9685**（末节变非末节的换行边界效应，非内容丢失），显式重钉 9685→9684 并重算 `C16_FLOORS_SHA256`（`3cc0b5e8…`→`79edaa40…`）后才转绿；facts_floors 首跑另报 **D10 指针三条 FAIL**（指针仍指 V618，属「先写目录后改指针」的正常中间态），改指针后转绿。四件套：R14_COMMON **§2.255**（CR 1081，2203404→2214213）、GOAL **§1305**（CR 337）、LEAD_LOCK **QZX**（CR 137）、STATUS_BOARD 第十八段（CR 0）。

**五、未取得（下轮）**

① 0xa8e8c8 的类型与 78 段注册返回值消费链（0x7cbddc → 0x7cbe1c）需动态断点；② IPersist 的「0x010C → 名字」依赖 OLE 规范（外部知识），只认镜像内证据时应记 strong，已在 F59 limitations 写明；③ 0x4f6830 / 0x55a9b0 两宿主入口是按序言字节族（`85 D2/85 C0 75 08 B8 03 40 00 80 C2 0C 00`）反推，无 E8 直接指向 ⇒ 形态推定待调用图实证；④ 0x7b86b0（围栏后函数尾部 jmp 目标，体 33 条）语义未定名；⑤ 跨家族审计 #672 未返回，下轮开工先回收。
"""
b=g.decode('utf-8')
assert b.endswith('\n')
nb=b+SEC_G.lstrip('\n')
assert nb.count('\r')==337
with open(GP,'wb') as f: f.write(nb.encode())
chk=open(GP,'rb').read()
assert chk.count(b'\r')==337 and chk.decode().rstrip().endswith('下轮开工先回收。')
print('GOAL §1305 写入：%d -> %d B，CR=%d'%(n0,len(chk),chk.count(b'\r')))
