# R280 证据索引（gamemd.exe 静态本体 · RTTI 视图偏移三定律 + IFlyControl 视图函数定性）

开局问题：1728 视图 6 个真函数与主表 341 槽是什么关系？159 张「无 thunk 次视图」为何不需要 this 调整？

## 脚本（全部带正反控）
| 脚本 | 作用 | 产物 |
|---|---|---|
| _r280_seed.py | 6 个真函数体指纹 + 反向引用 | _r280/seed.txt |
| _r280_rtti2.py | COL/CHD/BCD 原始字节与三级结构 | _r280/rtti2.txt |
| _r280_bcd.py | AircraftClass 18 项基类 mdisp 全表 | _r280/bcd.txt |
| _r280_law2.py | 律 T 的「目标==主表同槽」子集（303/305）与随机槽反控 | _r280/law2.txt |
| _r280_iface.py | thunk 槽号直方图 + 非 thunk 同槽相等率 + HouseClass 定点 | _r280/iface.txt |
| _r280_unify.py | 律 T 全式（目标==view(M-a)[i]）305/305 + 四路反控 | _r280/unify.txt |
| _r280_symcol.py / symcol2.py | symbols.json col_va != dw(vt-4) 的 88 例定性 | _r280/symcol.txt / symcol2.txt |
| _r280_mincol.py | col_va = 类内最小地址 COL（954/954） | _r280/mincol.txt |
| _r280_rule.py | vtable_va = 类内最大槽视图（954/954） | _r280/rule.txt |
| _r280_views8.py | mdisp 8/12/21784 视图逐槽字节 | _r280/views8.txt |
| _r280_stub.py | 共享桩身份与出现次数 | _r280/stub.txt |
| _r280_census.py | 14044 槽 / 6692 目标 / 347 视图独占 | _r280/census.txt |
| _r280_verifyA.py / verifyA2.py | 主会话复算卡 A（字节匹配 + this 污点） | _r280/verifyA.txt / verifyA2.txt |
| _r280_objdump.py | objdump 第二工具逐指令交叉 | _r280/objdump.txt |
| _r280_negdisp.py | 否证「-mdisp 自调整」普适律（35/278） | _r280/negdisp.txt |
| _r280_fields.py | 6 个真函数的字段归属与虚调用槽号 | _r280/fields.txt |
| _r280_patch.py | V642 生成（含 D7 预演） | — |

## 关键数字（全部实测，先测后填）
- 律 T：thunk 305，目标==view(M-a)[i] **305/305**，0 违例；反控 0/0/0；槽号直方图 {0:101,1:101,2:101,3:1,4:1}；次视图非 thunk 同槽相等 **0/1013**。
- 律 S：vtable_va 最大槽视图 **954/954**（mdisp==0 假设 942/954，12 反例 Locomotion）；col_va 最小地址 COL **954/954**（mdisp==0 假设 860/954）；地址升序↔mdisp 降序 94/95。
- 律 C：CHD↔td 一一对应 954/954；COL mdisp ⊆ BCD mdisp **954/954**，反控 867.06/954；BCD 2615 条中 pdisp!=-1 = 0、vdisp!=0 = 0。
- 普查：1214 表 / 14044 槽 / 6692 目标 / 347 视图独占 / 1333 跨 CHD 共享。
- 6 真函数：起址 0/6、完整字节 0/6、首16 0/6；反控主表槽 3..8 得 6/6、槽+1 得 0/20；字段数 8/3/1/2/1/1，误设 this 后全 0。
- 负结果：-mdisp 命中 35/278，反控 0/278。

## 口径与陷阱（本轮新增）
1. capstone 枚举须显式 `from capstone.x86 import X86_OP_MEM, X86_OP_REG`；`from capstone import *` 不含。
2. CHD 字段序：numBaseClasses 在 +8、pBCDArray 在 +0xc（对调得 numBase=5 / pArr=0x12 假数据）。
3. 污点分析须把内存加载值标 FOREIGN，否则二级指针字段被误标为完整对象偏移。
4. 「thunk 立即数 == 本表 mdisp」只在目标视图为 mdisp==0 时成立；全式是「目标视图 = mdisp - 立即数」。
