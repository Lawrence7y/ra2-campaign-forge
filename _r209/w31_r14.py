# -*- coding: utf-8 -*-
"""R209-s17 落盘 2/5：R14_COMMON 新增 §2.254（全 LF，CR 保持 1081）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
BAK=ROOT+'/R17_LEAD_BASELINE/R14_COMMON.md.before_r209s17_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
## 2.254 · R209 第十七段（2026-11-29）· COM 类工厂族全解：77 张 TClassFactory<T> 表（vt 0x7f3768..0x7f3e88 步长 0x18，每表恒 5 槽）+ 单一注册函数 0x6bb9a0 内 78 段 CoRegisterClassObject（77 动态工厂 + 1 静态对象）+ 78 个 CLSID 全表

**1. 本段解决的问题.** §2.253 遗留③「{00000109-…} 与 {0000010C-…} 两个 IID 接口名未定」在本段部分闭合：0x7F7C80 的 IPersistStream 归属由本机 docs 独立闭环，0x7F7C70 仍 not_determined。同时沿 0x410260 的分发器族向上追溯，意外发现并全解了引擎的 COM 类工厂注册面：**77 张类工厂表 + 78 段注册**，这是此前从未记录的完整面。

**2. 口径自错 1 条（最重要，先声明，0 进结论）.** 我首版用 `dw(vt+0x14)` 读 vtable 的 RTTI COL 指针并据此命名 77 张表 —— **这是错的**。VC6 的 RTTI COL 指针在 **vt-4**（vtable 前一格），`vt+0x14` 读到的是**下一张表**的 COL。后果是全部 77 个类名整体错位一张（首版把 0x7f3768 命名为 WaveClass，真值是 CStreamClass）。证据：`dw(0x7f3764)=0x809c68` = `.?AV?$TClassFactory@VCStreamClass@@@@`，而 `dw(0x7f377c)=0x809cb8` = `.?AV?$TClassFactory@VWaveClass@@@@` 落在**下一张表** 0x7f3780 的 vt-4 位置。改用 `dw(vt-4)` 后 77 张表与 77 个构造桩 1:1 同序，无例外。**本段所有类名均按 vt-4 口径重读**。

**3. 类工厂表族（新事实，字节级）.** vt 从 **0x7f3768** 起、步长恒 **0x18（24 B）**、连续 **77** 张、末张 **0x7f3e88**。每张表 **恒 5 个 .text 槽**（`{5: 77}` 零例外），槽序语义按 0x7f3768 逐条定：slot0 = QueryInterface（39 条 / 含 IID_IUnknown 0x7f7c90 + 0x7f7ca0 = `{00000001-0000-0000-C000-000000046}`），slot1 = AddRef 等价（0x6beec0，6 条，`add eax,4` / `call [0x7e11c8]` = `KERNEL32!InterlockedIncrement` / `ret 4`），slot2 = Release 等价（0x6beee0，`InterlockedDecrement` 0x7e11cc），slot3 = CreateInstance（0x6bef10，`E_POINTER 0x80070057` / `CLASS_E_NOAGGREGATION 0x80040110` / `E_OUTOFMEMORY 0x8007000e` / `operator new 0x7c8e17` 后 `call 0x4a2820`），slot4 = LockServer（0x6bef90，`test arg / inc dword[obj+4] / dec dword[obj+4] / ret 8`）。表尾紧跟 **0x7f3ea0** = `.?AVStaticButtonClass@@` 的 5 槽表（COL 0x80b478），**不属 77 族**。

**4. 构造桩 78 个（新事实）.** 字节形状 `8B C1 C7 40 04 00 00 00 00 C7 00 <vt imm32> C3` = 16 B：`mov eax,ecx` / `mov dword[eax+4],0` / `mov dword[eax],<vt>` / `ret`。全 `.text` 命中 **78**，其中 **77** 个的 vt 覆盖上述 77 张表（代码地址 0x6bee40..0x6c6040，步长恒 **0x180 = 384 B**），第 **78** 个是 **0x65d430**（vt 0x7f094c = `.?AVrc_ptr_base@@` 的表），孤点、非族。77 个桩各占 0x180 段的前 16 B，其后 0x170 B 即该表的 5 个槽函数体（例：0x6bee40 桩 + 0x6bee50 = slot0 = 0x7f3768 槽 0）。

**5. 单一注册函数 0x6bb9a0（新事实，本段最重）.** 体界实测在良性解码区 [0x6bb9a0, 0x6bd900) 内可完整解出，含 **5** 条 ret（0x6bbe53 / 0x6bbed3 / 0x6bc337 / 0x6bd881 / 0x6bd8a1）。**全 .text 对 0x6bb9a0 的 E8 调用站点 = 0** ⇒ 只能由 CRT 启动序列或 DllMain 类入口触发（与 §2.253 的 0x410260 同族特征）。体内 78 段结构完全同模板：
`push 1 / push 1 / push <pUnk> / push <rclsid> → call esi(= CoRegisterClassObject, IAT 0x7e15d8, ole32.dll)` 后接 `lea / push / mov ecx,0xb0bc88 / call 0x6c6400(add) / push 8 / call 0x7c8e17(operator new) / mov ecx,eax / call <构造桩>`。
78 段的 `call esi` 站点 **0x6bc445..0x6bd69e**，相邻间距**恒 61 B（0x3d）**；`mov ecx,0xb0bc88` 体内 **78** 处（全局 **78** 处，无第二个宿主）；`call 0x6c6400` 体内 **78** 处。实参五个逐段实测：**rclsid 78 个全在 .rdata 且互不相同**；**dwClsContext 恒 1**（CLSCTX_INPROC_SERVER）；**flags 恒 1**（REGCLS_MULTIPLEUSE）；**pUnk 首段为静态立即数 0xa8e8c8**（`.data` 零初始化区，段外 virt-only）、**后 77 段恒为 eax**（紧邻上游 `call 0x7c8e17` 的返回值 = 新建的 TClassFactory 实例）；**lpdwRegister 恒为栈局部 `&ebp-0xa34`**（`lea` 后压栈，首段走 eax、次段 edx、后 76 段 ecx）。

**6. 78 个 CLSID 全表（新事实，顺序 = 代码注册顺序）.** 第 1 行 rclsid `0x7e9520` = `{B45A4A81-86DA-11D1-B706-00A024DDAFD1}`，pUnk = 静态对象 0xa8e8c8；第 2 行起 77 行 = 77 张表的工厂，rclsid 与工厂类一一对应，全表见 `_r209/m220b.out`。抽样核验：`0x7e9540 {B48FA168-646F-11D2-9B74-00104B972FE8}` ↔ CStreamClass；`0x7e9720 {0E272DCD-9C0F-11D1-B709-00A024DDAFD1}` ↔ WaveClass；`0x7e99a0 {623C7584-74E7-11D2-B8F5-006008C809ED}` ↔ AlphaShapeClass。78 个 rclsid 的裸 dword 站点数按段分布：78 个值每个都在 `.text` 出现 **1** 次（即唯一的 `push` 站点），`.rdata` 各 1 次（常量本体）⇒ **无别名副本**，与 R118 对其它 GUID 家族发现的「双份副本」不同。

**7. IID 分发器族普查口径（本节给历史结论定边界）.** 全 `.text` 的 cmpsd 真值须扣两类假阳：**F3 A7 裸字节 235** 中含 **5** 条 `66 F3 A7`（实为 `repe cmpsw`，地址 0x53eeec/0x53ef05/0x53efdc/0x53eff5/0x7b1602）⇒ 真 dword cmpsd **230**；另有 `F2 A7` 单例 0x6e63ea 落在 `call rel32` 立即数内（0x6e63e9 = E8 F2 A7 D2 FF），**不是指令**。capstone 无 skipdata 时分块解码会**失步**，实测同一份扫描在块大小 0x1000/0x4000/0x10000/0x40000 下分别只解出 **193/141/120/44** 条 cmpsd（真值 230）⇒ **凡「全段指令形态站点数」必须先声明 skipdata 与块大小**（F56 已有此纪律，本段给出量化）。开 skipdata 后得 **233**（= 230 真值 + 3 条数据口袋里的孤立 A7：0x47a855/0x47a859/0x4fa8d5，无 F3 前缀）。

**8. 判据与正反控.** 收口脚本 `_r209/m213.py`（29 断言，**28 PASS / 1 FAIL**，FAIL 项是「无 skipdata 只解 112」这一历史基线 — 实测 120，见第 7 条块大小依赖，如实保留不掩饰）；`_r209/m220b.py` **8/0 PASS**；`_r209/m218.py` 7/1；`_r209/m191.py` 8/5（起点解析器自测 4 FAIL，见第 9 条）；`_r209/m193.py` **8/0 PASS**；`_r209/m194/m196/m199/m207/m208/m209/m212/m217/m219` 为分步取证。关键正控：0x4102b0 的 `mov edi,0x7f7c70` 必须被 cmpsd 配对判据命中；0x4142b1 读 dword = 0x7e9b40bf vs 0x4142b2 = 0x7e9b40（imm32 与指令起点错位 1 B，裸字节找 imm 会错位）。关键反控：把配对阈值 24 改成 2 ⇒ 配对数归 0；把「取最小起点」改成「取最大起点」⇒ 6 个已知真值全 FAIL。

**9. 自错 5 条（0 进结论）.** ① `vt+0x14` 命名口径错（见第 2 条，**影响面最大**）；② 用「无 skipdata 的 disasm_lite」扫全段得 cmpsd 112，误以为真值，实为失步（真值 230/233）；③ 用「填充串结束处即函数起点」启发式分组，把 23 个 16 B 构造桩当成 QI 分发器宿主（每组 2 个配对挂错函数，46/225 = 20.4% 配对错位，**由执行员与审计员独立指出**）；④ 回溯式起点解析器「取最远可行起点」方向写反，6 个真值中 4 个 FAIL（0x5125d0→0x5125a6 提前 6 B、0x55a9df→0x55a9b3 提前 3 B）；⑤ `m204` 用 `call esi` 全量配对，把 4 个非 CoRegister 的 `call esi` 站点也算进 rclsid，得到 82 ≠ 78，改按「esi 由 `mov esi,[0x7e15d8]` 装入的区间」筛后才归 78。

**10. 跨家族与执行员.** 执行员 **#667**（hy4 / 20 分钟预算）产物 `_r209/exec_s17/`（脚本 + 274 行 stdout + 307 行 CONCLUSION），独立复现 T1..T6 六项：cmpsd 233（与我的 skipdata 口径一致）、配对 225、不同 edi 常量 29、构造桩 78、`0x7f3768..0x7f3e88` 77 个步长 0x18、0x410260 三 ret + 5×0x90、IAT 四个槽全对；其自测 **正控 PASS / 反控1 FAIL（如实上报「.rdata 约束在本样本上冗余」）/ 反控2 PASS / 反控3 PASS**。跨家族审计 **#668**（deepseek 只读）产出 `_r209/audit_s17.txt`（21519 B）：A1 PARTIAL（指出 5 条 cmpsw 假阳，**我采纳并写进第 7 条**）、A2 判我 FALSE（112 系统性低估，**采纳**）、A3 TRUE（78 桩、77 等距，并补正 imm 偏移 +11）、A4 TRUE（起点解析器根因 = ret 过滤器枪毙早退分支）、A5 00000109 TRUE / 0000010C not_determined、A6 TRUE、A7 TRUE（push 56/60/0/0/0/0 全复现，0x7f7c70 push=0 成立）、A8 19 组复现但**判据本身 FALSE**（0x410260 与 0x414290 两例证伪「call [reg+4] = AddRef」）。审计的 A2/A3/A7/A8 四项数字由主会话 `m213`/`m218`/`m220b` 逐条复算：225/29/78/77 全部复现，56/60/0/0/0/0 复现，19 组复现且判据缺陷成立 ⇒ **采纳**。审计 A4 的「去 ret 过滤器」修正建议未回写进本段代码（本段改用「块级不依赖起点 oracle」的口径规避，见第 7 条），记为下轮可选。

**11. 未取得.** ① 0x7F7C70 = `{0000010C-…}` 的接口名本机无资料可证（`docs/RE_COORDINATION.md:1033` 只闭了 0x7F7C80 = IID_IPersistStream）；② 0x6bb9a0 的触发者（E8 站点 0，只能动态断点确认是 CRT 启动还是 DllMain）；③ 0x6bb9a0 尾部 0x6bd890..0x6bd8a1 有线性失步（`ror byte[eax],0xd` 一类伪指令），真实体界需 CFG；④ 0xa8e8c8 静态工厂对象的具体类型（首段 rclsid 的 CLSID 未与任一 .data 结构对上）；⑤ 77 个工厂里 `CStreamClass` 的 CLSID `{B48FA168-…}` 归属只按类名推断，未做 CreateInstance 路径验证；⑥ 76 个 ptr 之外，`0x7f094c` 表（rc_ptr_base）与 77 族的关系未定。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==1081, d.count(b'\r')
sec=SEC.encode('utf-8')
assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
print('BAK %s sha=%s'%(BAK,hashlib.sha256(open(BAK,'rb').read()).hexdigest()[:16]))
before=len(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('R14_COMMON %d -> %d B  CR=%d lines=%d'%(before,len(rb),rb.count(b'\r'),rb.count(b'\n')))
assert rb.count(b'\r')==1081, rb.count(b'\r')
assert rb.startswith(d) and rb.endswith(sec)
print('READBACK OK sha=%s'%hashlib.sha256(rb).hexdigest()[:16])
