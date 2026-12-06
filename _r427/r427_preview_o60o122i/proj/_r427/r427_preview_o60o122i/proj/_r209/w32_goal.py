# -*- coding: utf-8 -*-
"""R209-s17 落盘 3/5：GOAL 新增 §1304（CR 保持 337）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md'
BAK=ROOT+'/R17_LEAD_BASELINE/GOAL_THREE_TARGETS_20261018.md.before_r209s17_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
## §1304 · R209 第十七段：COM 类工厂族全解（77 张 TClassFactory<T> 表 vt 0x7f3768..0x7f3e88 步长 0x18 / 每表恒 5 槽 / 78 个 16 B 构造桩步长 0x180）+ 单一注册函数 0x6bb9a0 的 78 段 CoRegisterClassObject + 78 个 CLSID 全表 + 🔴 RTTI 命名口径订正（COL 在 vt-4 而非 vt+0x14）

**取得.** ① **RTTI 命名口径订正（🔴 影响面最大）**：VC6 vtable 的 COL 指针在 **vt-4**；`dw(vt+0x14)` 读到的是下一张表的 COL，会让全部类名整体错位一张。证据 `dw(0x7f3764)=0x809c68` = `.?AV?$TClassFactory@VCStreamClass@@@@`。② **77 张类工厂表**：vt 0x7f3768..0x7f3e88、步长恒 0x18、每表**恒 5 槽**（`{5:77}` 零例外），槽 0..4 = QueryInterface / AddRef / Release / CreateInstance / LockServer（0x7f3768 逐条定，含 IID 0x7f7c90 + 0x7f7ca0、`InterlockedIncrement/Decrement` 0x7e11c8/0x7e11cc、`E_POINTER 0x80070057`/`CLASS_E_NOAGGREGATION 0x80040110`/`E_OUTOFMEMORY 0x8007000e`、`operator new 0x7c8e17`）。表尾 0x7f3ea0 = `.?AVStaticButtonClass@@` 非族表。③ **78 个 16 B 构造桩**：形状 `8B C1 C7 40 04 00 00 00 00 C7 00 <vt> C3`，77 个覆盖上述 77 表（代码 0x6bee40..0x6c6040 步长恒 0x180），第 78 个孤点 0x65d430（vt 0x7f094c = `.?AVrc_ptr_base@@`）。④ **注册函数 0x6bb9a0**：体内 **78** 段同模板 `push 1/push 1/push pUnk/push rclsid → call esi(=CoRegisterClassObject, IAT 0x7e15d8)` + `call 0x6c6400(add to 0xb0bc88)` + `operator new` + `call <桩>`；`call esi` 站点 0x6bc445..0x6bd69e 间距恒 **61 B**；`mov ecx,0xb0bc88` 体内 78 / 全局 78 处。实参逐段实测：rclsid 78 个全 `.rdata` 唯一；dwClsContext 恒 1；flags 恒 1；pUnk 首段静态 0xa8e8c8、后 77 段恒 eax；lpdwRegister 恒栈局部 `&ebp-0xa34`。**全 .text 对 0x6bb9a0 的 E8 站点 = 0**。⑤ **78 个 CLSID 全表**（`_r209/m220b.out`）：首行 `0x7e9520 {B45A4A81-86DA-11D1-B706-00A024DDAFD1}`，其余 77 行与 77 个类一一对应；每个 rclsid 在 `.text` 恰 1 个 push 站点、`.rdata` 恰 1 份常量，**无别名副本**（与 R118 的其它 GUID 家族不同）。⑥ **cmpsd 普查口径量化**：F3 A7 裸字节 235 含 5 条 `66 F3 A7`（repe cmpsw）⇒ 真 dword cmpsd **230**；F2 A7 单例落在 call rel32 立即数内不是指令；无 skipdata 的分块解码在块 0x1000/0x4000/0x10000/0x40000 下只解 **193/141/120/44**（真值 230）⇒ 站点类计数必须先声明 skipdata 与块大小；开 skipdata 得 233 = 230 + 3 条数据口袋孤立 A7。

**订正与自错（0 进结论）.** 自错 **5** 条：① `vt+0x14` 命名口径错（类名整体错位一张）；② 无 skipdata 全段扫描得 cmpsd 112 当真值（实为失步，真值 230/233）；③ 填充串启发式起点把 23 个 16 B 构造桩当 QI 宿主（46/225 = 20.4% 配对错位）；④ 回溯起点解析器方向写反（6 真值 4 FAIL）；⑤ `call esi` 全量配对得 82 ≠ 78，改按 esi 装入区间筛才归 78。

**判据与跨家族.** `_r209/m213.py` **29 断言 28 PASS / 1 FAIL**（FAIL 项为「无 skipdata 只解 112」的历史基线，实测 120，如实保留）；`m220b` **8/0**；`m218` 7/1；`m193` **8/0**；`m191` 8/5。执行员 **#667**（hy4）`_r209/exec_s17/` 独立复现六项（cmpsd 233、配对 225、edi 常量 29、桩 78、步长 0x18、三 ret + 5×0x90、IAT 四槽），自测正控 PASS / 反控1 FAIL（如实上报「.rdata 约束在本样本冗余」）。跨家族审计 **#668**（deepseek）`_r209/audit_s17.txt`（21519 B）：A1 PARTIAL（5 条 cmpsw 假阳，采纳）、A2 判我 FALSE（112 系统性低估，采纳）、A3 TRUE（补正 imm 偏移 +11）、A4 TRUE（起点解析器根因）、A5 `00000109`=IPersistStream TRUE / `0000010C` not_determined、A6 TRUE、A7 TRUE（0x7f7c70 push=0 成立）、A8 19 组复现但判据 FALSE（0x410260 与 0x414290 两例证伪）。**主会话 `m213`/`m218`/`m220b` 逐条复算：225/29/78/77/56/60/0/0/0/0/19 全部复现**，故四大项采纳。

**未取得.** ① `{0000010C-…}` 接口名（本机 `docs/RE_COORDINATION.md:1033` 只闭了 0x7F7C80 = IID_IPersistStream）；② 0x6bb9a0 的触发者（E8 站点 0，须动态断点）；③ 0x6bd890..0x6bd8a1 线性失步，真实体界需 CFG；④ 0xa8e8c8 静态工厂对象类型；⑤ `{B48FA168-…}` 与 CStreamClass 的归属只按类名推断，未做 CreateInstance 路径验证；⑥ 0x7f094c 表与 77 族的关系。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==337, d.count(b'\r')
sec=SEC.encode('utf-8')
assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
before=len(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('GOAL %d -> %d B CR=%d lines=%d'%(before,len(rb),rb.count(b'\r'),rb.count(b'\n')))
assert rb.count(b'\r')==337, rb.count(b'\r')
assert rb.startswith(d) and rb.endswith(sec)
print('READBACK OK sha=%s'%hashlib.sha256(rb).hexdigest()[:16])
