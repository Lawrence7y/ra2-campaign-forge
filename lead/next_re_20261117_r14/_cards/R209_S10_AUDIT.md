# R209-s10 审计卡（跨家族只读复核 · deepseek · 只读不改文件）

工作目录 /home/t628/projects/ra2-campaign-forge。可用只读命令与 python3 现场复算，
但 **不得修改任何已有文件**，只允许写 _r209/audit_s10_result.txt。

## 待审主张（逐条给 TRUE / FALSE / PARTIAL，并给出你自己的复算值）
A1. 全 .rdata/.data 中值为合法 COL 的 4 字节槽共 1218 个。
    COL 判据：dword[col]==0 且 dword[col+0xc] 指向 TD（TD+8 名字以 .?A 开头，且 .?AV 前缀）。
A2. 容器模板 vtable 409 张（VectorClass 200 / DynamicVectorClass 195 / TypeList 14）。
A3. 每张容器模板 vtable 的连续 .text 槽恰好 7 个。
    若发现例外，逐一列出地址与槽数。
A4. 全 .text 中 73 字节同构体（原型 0x512ae0，24 条指令，单 ret 4）出现 388 次，
    且 388 个成员全部是某 vtable 的 slot0。
A5. 0x7e4db8 = VectorClass of int；0x7e4dd8 = TypeList of int；
    0x7eac28 / 0x7eac48 / 0x7eac68 分别 = VectorClass of InfantryTypeClass星 / UnitTypeClass星 / AircraftTypeClass星。
    判据只看 TD+8 的原始 C 串字节，不看任何既有台账。
A6. 0x7c8b3d 是 operator delete 包装（push [esp+4] / call 0x7c93e8 / ret），
    0x7c8e17 是 operator new 包装（push 1 / push [esp+8] / call 0x7c9442 / ret）。
A7. 0x512ae0 体内对 [esi+4] 与 [esi+8] 两个 dword 只写 0、对 [esi+0xd] 写 0、
    对 [esi] 写 0x7eac28，且这两处写 0 分别位于 test 分支内与 test al,1 之后。

## 审法要求
- 每条主张独立复算，不要复用主会话脚本；
- 若某条你无法独立复算，明确写 CANNOT-VERIFY 并说明缺什么，禁止猜测；
- 全部结论写 _r209/audit_s10_result.txt，并在最后一行给 TRUE / FALSE / PARTIAL / CANNOT 四计数。
