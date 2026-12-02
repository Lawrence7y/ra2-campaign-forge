# R209 第 14 段 跨家族审计卡（只读复核，禁止执行类写入）

角色：audit（work/cn:deepseek-v4.1-flash，只读）
预算：8 分钟，50 回合硬上限。要求一次到位，禁止逐条命令磨预算。

## 你的任务
对下列 7 条结论做只读复核，逐条判 TRUE / PARTIAL / FALSE 并给出你自己的复算数字。
不要修改任何文件；只在 _r209/audit_s14_result.txt 写你的报告。

## 待复核结论（均由主会话实测产出）
C1. GNU objdump（i686-w64-mingw32-objdump -d）解出 gamemd.exe 共 1,392,516 条指令，
    call/jmp 边 83,259 条；capstone disasm_lite 线性扫描只解出 1,334,161 条指令 / 79,691 条边。
    差异原因是 capstone 在数据与代码混排区失步。
C2. 12 个 .data 四表消费者入口的直接调用边（objdump 口径）：
    sqrt_a 0x4cac40 = 568；sin_a 0x4cacb0 = 152；cos_a 0x4cad00 = 165；tan_a 0x4cad50 = 255；
    asin_a 0x4cad80 = 4；acos_a 0x4cadb0 = 5；
    sqrt_b 0x4cb060 = 0；sin_b 0x4cb150 = 3；cos_b 0x4cb1a0 = 3；
    asin_b 0x4cb260 = 0；acos_b 0x4cb290 = 0；tan_b 0x4cb320 = 0。合计 1155。
C3. 其中 4 个「_b 半枝」（sqrt_b / asin_b / acos_b / tan_b）在整个镜像里
    既无直接 call 边、也无 vtable 槽引用、也无任何非 .text 段的 dword 指针出现 ⇒ 死代码。
C4. MSVC ftol 实用函数 0x7c5f00 的调用点 2029 个（call）+ 5 个 jmp tail-call；
    16 个数学消费者中有 13 个函数体内调用它，3 个 sqrt 系走位运算不调用。
    因此上一段 LEAD_LOCK QZS5 写的「13 个 consumer 调用它」是对的，
    但若写成「0x7c5f00 只有 13 处调用」则是错的。
C5. VC6 RTTI 布局：CompleteObjectLocator 无 signature 字段，pTypeDescriptor 位于 COL+12
    （可指向 .data），pClassDescriptor 位于 COL+16；vtable 起点 = .rdata 中
    值等于 COL 地址的那个 dword 之后。按此布局命中 1214 个 COL / 1214 个 vtable / 6692 个槽函数。
C6. 上条的正面控制：0x7ed500 的 vtable 类名解出为 .?AV?$VectorClass@USubzoneTrackingStruct@@@@，
    与 R209 早前段落独立记录的同一结论一致。
C7. 12 消费者的调用站点归属分三桶（以 objdump 指令边界 + RTTI 槽为函数边界）：
    非虚函数 853、虚槽 idx==0 共 128、虚槽 idx>=1 共 174，合计 1155 与 C2 一致。

## 复核方法建议（自选，但必须自己跑）
- 可自行用同一 objdump 命令加 grep 统计，或写 python 复算；禁止只凭叙述判断。
- 若你认为某个数字错了，必须给出你的替代值与获得方式。

## 输出
在 _r209/audit_s14_result.txt 里，按 C1..C7 每行一条：编号 | 判定 | 你的复算数字 | 一句话理由。
最后一行写你应该观察到的偏差汇总。
卡面与产物不要出现反引号字符。
