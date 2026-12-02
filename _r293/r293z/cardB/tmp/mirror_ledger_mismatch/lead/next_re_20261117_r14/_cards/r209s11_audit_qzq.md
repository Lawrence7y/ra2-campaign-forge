# R209 S11 跨家族只读审计卡：七项待核结论（deepseek 只读复核）

## 环境与方法约束
- 工作目录 /home/t628/projects/ra2-campaign-forge；二进制 ra2bench/gamemd.exe（PE32 i386）。
- 助手模块 _r185/pe185.py：RAW（bytes）、B（段表，.text/.rdata/.data 的 lo/hi_file）、r2o(va)、dw(va)、where(va)、cstr(va,n)（返回 bytes）。
- capstone 可用：from capstone import Cs,CS_ARCH_X86,CS_MODE_32。
- RTTI 判定口径（本轮全部结论共用）：某地址 A 是 vfptr，当且仅当 dw(A-4)=COL、dw(COL)==0、dw(COL+0xc)=type_info、type_info+8 起 C 串以 .?AV 开头；表长 = 从 A 起连续 dw 且 where(dw)=='.text' 的个数。
- 严禁整段 .text 开 detail=True；只用 disasm(...,count=1) 递归或 disasm_lite 分块。一条命令输出全部证据。禁止预估值。
- 只读：不要修改仓库任何文件；产物写 /home/t628/projects/ra2-campaign-forge/_r209/audit_s11.txt 并在 stdout 摘要。

## 待核结论（逐条给 TRUE / FALSE / PARTIAL + 你独立实测的数字）
- A1：容器模板 vtable 共 409 张（VectorClass 200 / DynamicVectorClass 195 / TypeList 14），且每一张的 slot0 地址互不相同（不同 slot0 数 = 409，共用分组数 = 0）。
  若为 TRUE，则上一轮台账「409 张表只对应 385 个不同 slot0、24 张表与他表共用 slot0」为误。
- A2：上述 409 张中，恰好 385 张的 slot0 属于「同构 24 条 / 73 B / 单 ret 4」家族；其余 24 张的 slot0 体为 26～58 条不等。
- A3：那 24 张表自成 10 组 VC/DVC 同元素类型配对（20 张）+ 4 张 Hash 系 DynamicVectorClass；把 8 位以上立即数抹成占位符后，10 组配对里 9 组的 slot0 逐条相同，唯一不同的是 SubzoneTrackingStruct 组（VectorClass 版 58 条、DynamicVectorClass 版 45 条）。
- A4：以「从入口线性反汇编到首个 ret」度量七槽时，slot1 / slot2 / slot4 / slot5 会被「向前越过首 ret 的分支」截断；改用 CFG 覆盖（越界前向跳转目标继续展开）后，基准表 0x7eac28 七槽真实条数为 24 / 31 / 73 / 18 / 23 / 10 / 4，跨度 73 / 62 / 174 / 39 / 51 / 27 / 13。
- A5：基准表 0x7eac28(VectorClass of PBVInfantryTypeClass) 的 slot4 真实语义不是「只碰 +0xc 门」，而是「先判 byte[+0xc] 非零，然后按 [+8] Count 在 [+4] Items 里线性查 *arg 的下标，未命中返回 -1」，共 23 条。
- A6：TypeList 与 VectorClass 七槽在「CFG 覆盖 + 立即数归一化」口径下逐槽差异条数为 0 / 0 / 47 / 14 / 23 / 0 / 0（即仅 slot2 / slot3 / slot4 不同）；其中 TypeList 的 slot3 额外把 [+0x10] 清零、slot2 末尾把 [+0x10] 收敛到 Count。
- A7：三张非容器表 0x7e18fc / 0x7e5c54 / 0x7e6060 的 RTTI 名分别为 .?AVLogicClass@@ / .?AVCounterClass@@ / .?AVLayerClass@@，槽数 11 / 7 / 10；且 LogicClass 与 LayerClass 的 slot1..slot6 六个槽地址完全相同。

## 输出
- 每条给 TRUE/FALSE/PARTIAL、你实测到的关键数字、以及若你判 FALSE 的具体反例地址。
- 末尾一行：AUDIT DONE，并列出你认为需要主会话复算的条目编号。
