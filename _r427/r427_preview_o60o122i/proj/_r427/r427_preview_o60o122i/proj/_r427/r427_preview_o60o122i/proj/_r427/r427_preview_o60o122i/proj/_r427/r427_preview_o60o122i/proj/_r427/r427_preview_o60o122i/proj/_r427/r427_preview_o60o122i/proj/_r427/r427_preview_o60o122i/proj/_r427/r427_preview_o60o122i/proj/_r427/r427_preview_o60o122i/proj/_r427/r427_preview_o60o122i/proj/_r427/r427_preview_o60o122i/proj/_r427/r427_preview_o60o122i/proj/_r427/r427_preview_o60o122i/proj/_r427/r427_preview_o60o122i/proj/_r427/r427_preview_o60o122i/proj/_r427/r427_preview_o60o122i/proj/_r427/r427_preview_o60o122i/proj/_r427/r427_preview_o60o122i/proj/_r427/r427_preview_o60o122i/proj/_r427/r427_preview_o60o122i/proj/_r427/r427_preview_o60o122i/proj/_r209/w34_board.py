# -*- coding: utf-8 -*-
"""R209-s17 落盘 5/5：STATUS_BOARD 追加第十七段（全 LF，CR 保持 0，总行数 <= 300）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
A=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BAK=ROOT+'/R17_LEAD_BASELINE/STATUS_BOARD.md.before_r209s17_add_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
## 🟢 R17 第 209 轮 · 第十七段（2026-11-29）· COM 类工厂族全解：77 张 TClassFactory 表（0x7f3768..0x7f3e88 步长 0x18 / 每表恒 5 槽）+ 78 个 16B 构造桩（步长 0x180）+ 单一注册函数 0x6bb9a0 的 78 段 CoRegisterClassObject + 78 个 CLSID 全表 + 🔴 RTTI 命名口径订正（COL 在 vt-4）

**取得（新事实 5 组）.** ① **类工厂表族 77 张**：vt `0x7f3768..0x7f3e88`、步长恒 **0x18**、每表**恒 5 槽**（`{5:77}` 零例外）。槽序按 0x7f3768 逐条定：slot0 QueryInterface（39 条，IID `0x7f7c90` + `0x7f7ca0` = `{00000001-0000-0000-C000-000000000046}`）、slot1 AddRef 等价（0x6beec0，6 条，`InterlockedIncrement` IAT 0x7e11c8，ret 4）、slot2 Release 等价（0x6beee0，`InterlockedDecrement` 0x7e11cc）、slot3 CreateInstance（0x6bef10，`E_POINTER 0x80070057` / `CLASS_E_NOAGGREGATION 0x80040110` / `E_OUTOFMEMORY 0x8007000e`，`operator new 0x7c8e17` 后 `call 0x4a2820`）、slot4 LockServer（0x6bef90，`test / inc dword[obj+4] / dec dword[obj+4] / ret 8`）。表尾 **0x7f3ea0** = `.?AVStaticButtonClass@@`（COL 0x80b478）非族。② **78 个 16 B 构造桩**：形状 `8B C1 C7 40 04 00 00 00 00 C7 00 <vt> C3`；77 个覆盖上述 77 表（0x6bee40..0x6c6040，步长恒 **0x180**），第 78 个孤点 **0x65d430**（vt 0x7f094c = `.?AVrc_ptr_base@@`）。每个桩占 0x180 段前 16 B，后 0x170 B 即该表 5 槽体。③ **注册函数 0x6bb9a0**：78 段同模板 `push 1 / push 1 / push pUnk / push rclsid → call esi(=CoRegisterClassObject, IAT 0x7e15d8, ole32.dll)` + `mov ecx,0xb0bc88 / call 0x6c6400(add)` + `push 8 / call 0x7c8e17(operator new)` + `mov ecx,eax / call <桩>`；`call esi` 站点 `0x6bc445..0x6bd69e` 间距**恒 61 B**；`mov ecx,0xb0bc88` 体内 **78** / 全局 **78**；`call 0x6c6400` 体内 **78**。实参逐段实测：rclsid **78 个全 .rdata 唯一**、dwClsContext **恒 1**（CLSCTX_INPROC_SERVER）、flags **恒 1**（REGCLS_MULTIPLEUSE）、pUnk **首段静态 0xa8e8c8 / 后 77 段恒 eax**（operator new 返回值）、lpdwRegister **恒栈局部 `&ebp-0xa34`**。**全 .text 对 0x6bb9a0 的 E8 站点 = 0**。④ **78 个 CLSID 全表**：首行 `0x7e9520 {B45A4A81-86DA-11D1-B706-00A024DDAFD1}`，其后 77 行与 77 个类一一对应（抽样：`0x7e9540 {B48FA168-646F-11D2-9B74-00104B972FE8}` ↔ CStreamClass；`0x7e99a0 {623C7584-74E7-11D2-B8F5-006008C809ED}` ↔ AlphaShapeClass）；每个 rclsid 在 `.text` 恰 1 个 push 站点、`.rdata` 恰 1 份常量 ⇒ **无别名副本**（与 R118 的其它 GUID 双份家族不同）。⑤ **cmpsd 普查口径量化**：F3 A7 裸字节 235 含 5 条 `66 F3 A7`（repe cmpsw，0x53eeec/0x53ef05/0x53efdc/0x53eff5/0x7b1602）⇒ 真 dword cmpsd **230**；F2 A7 单例 0x6e63ea 落在 `call rel32` 立即数内不是指令；无 skipdata 的分块解码在块 0x1000/0x4000/0x10000/0x40000 下只解 **193/141/120/44**（真值 230）⇒ 站点计数必须先声明 skipdata 与块大小；开 skipdata 得 233 = 230 + 3 条数据口袋孤立 A7。

**🔴 自错 5 条（0 进结论）.** ① **`vt+0x14` 命名口径错（影响面最大）**：VC6 的 RTTI COL 指针在 **vt-4**，`dw(vt+0x14)` 读到的是**下一张表**的 COL ⇒ 全部 77 个类名整体错位一张（首版把 0x7f3768 名 WaveClass，真值 CStreamClass；证据 `dw(0x7f3764)=0x809c68` = `.?AV?$TClassFactory@VCStreamClass@@@@`，而 `dw(0x7f377c)=0x809cb8` = `.?AV?$TClassFactory@VWaveClass@@@@` 落在下一张表 0x7f3780 的 vt-4）。改 `dw(vt-4)` 后 77 表与 77 桩 1:1 同序无例外。② 用「无 skipdata 的 disasm_lite」扫全段得 cmpsd 112 当真值，实为失步（真值 230/233）。③ 填充串启发式起点把 23 个 16 B 构造桩当 QI 宿主，46/225 = **20.4%** 配对错位（**执行员 #667 与审计 #668 独立指出**）。④ 回溯式起点解析器「取最远可行」方向写反，6 真值 4 FAIL（0x5125d0→0x5125a6 提前 6 B、0x55a9df→0x55a9b3 提前 3 B）。⑤ `call esi` 全量配对得 82 ≠ 78，改按「esi 由 `mov esi,[0x7e15d8]` 装入的区间」筛后归 78。

**判据与跨家族.** `_r209/m213.py` **29 断言 28 PASS / 1 FAIL**（FAIL 为「无 skipdata 只解 112」历史基线，实测 120，如实保留不掩饰）；`m220b` **8/0**；`m218` 7/1；`m193` **8/0**；`m191` 8/5；`m194/m196/m199/m207/m208/m209/m212/m217/m219` 分步取证。执行员 **#667**（hy4 / 20 分钟预算 / succeeded）`_r209/exec_s17/`（脚本 + 274 行 stdout + 307 行 CONCLUSION）独立复现 cmpsd 233 / 配对 225 / edi 常量 29 / 桩 78 / 步长 0x18 / 三 ret + 5×0x90 / IAT 四槽，自测正控 PASS、反控1 FAIL（如实上报「.rdata 约束在本样本冗余」）。跨家族审计 **#668**（deepseek 只读，50 分钟）`_r209/audit_s17.txt`（21519 B）：A1 PARTIAL（5 条 cmpsw 假阳，**采纳**）、A2 判我 FALSE（112 系统性低估，**采纳**）、A3 TRUE（补正 imm 偏移 +11）、A4 TRUE（起点解析器根因 = ret 过滤器枪毙早退分支）、A5 `00000109` = IID_IPersistStream TRUE（本机 `docs/RE_COORDINATION.md:1033` 闭环）/ `0000010C` not_determined、A6 TRUE、A7 TRUE（push 56/60/0/0/0/0 全复现，0x7f7c70 push=0 成立）、A8 19 组复现但**判据本身 FALSE**（0x410260 与 0x414290 两例证伪「call [reg+4] = AddRef」）。**主会话 `m213`/`m218`/`m220b` 逐条复算：225/29/78/77/56/60/0/0/0/0/19 全部复现**，故 A1/A2/A3/A7/A8 五项采纳；A4 的「去 ret 过滤器」修正未回写代码（本段改用块级口径规避），记下轮可选。

**纪律.** 未对整段 `.text` 开 `md.detail=True`；全段扫描一律 `disasm_lite` + <= 64 KB 分块；函数体定体有界切片（<= 1500 条）后即弃；后台命令带 `timeout`；收口前确认无孤儿进程（仅剩 harness/守护自身进程）。`gamemd.exe` sha256 前缀 `73201cc0…3476`、4825360 B。

**落盘.** R14_COMMON **§2.254** CR 保持 **1081**（2193718→2203404 B）；GOAL **§1304** CR 保持 **337**（5611635→5616104 B）；LEAD_LOCK **QZW** CR 保持 **137**（1687453→1694239 B）；本段 STATUS_BOARD CR 保持 **0**（开局 **271 行 >= 260** ⇒ **先归档最早两段**到 BOARD_ARCHIVE，271→238 行，ARCH CR 保持 **2952**，10880→10913 行）。备份均在 `R17_LEAD_BASELINE/` 以 `wx` 独占创建并回读校验。

**下轮优先（业务）.** ① 0x6bb9a0 的触发者（E8 站点 0，须 win-main 动态断点确认 CRT 启动 vs DllMain）；② 0x6bb9a0 尾部 0x6bd890..0x6bd8a1 的线性失步，真实体界需 CFG；③ 0x7F7C70 = `{0000010C-…}` 接口名仍 not_determined；④ 0xa8e8c8 静态工厂对象的类型与首段 rclsid 的 CLSID 结构对应；⑤ `{B48FA168-…}` 与 CStreamClass 的归属只按类名推断，需 CreateInstance 路径验证；⑥ 0x7f094c（rc_ptr_base）表与 77 族关系；⑦ 把「skipdata + 块大小必须声明」写成全库站点计数硬约束并回归历史 cmpsd/指令形态结论（F56/F57 的延伸）。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==0
print('BOARD before lines=%d bytes=%d'%(d.count(b'\n'),len(d)))
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('BOARD after  lines=%d bytes=%d CR=%d'%(rb.count(b'\n'),len(rb),rb.count(b'\r')))
assert rb.count(b'\r')==0
assert rb.count(b'\n')<=300, rb.count(b'\n')
assert rb.startswith(d) and rb.endswith(sec)
ra=open(A,'rb').read(); print('ARCH CR=%d lines=%d'%(ra.count(b'\r'),ra.count(b'\n')))
print('READBACK OK sha=%s'%hashlib.sha256(rb).hexdigest()[:16])
