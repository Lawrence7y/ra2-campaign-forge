# R209 第 15 段 跨家族审计卡（只读复核）

角色：audit / auditor（work/cn:deepseek-v4.1-flash）。只读，禁止修改任何文件。
预算：50 分钟。要求一条命令出全部证据，禁止逐条命令磨预算。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- PE 映射助手：/home/t628/projects/ra2-campaign-forge/_r185/pe185.py（RAW、r2o、dw、where、cstr、B[段名]）
- 段表：.text 0x401000-0x7e1000、.rdata 0x7e1000-0x812000、.data 0x812000-0x87e000
- 可用：python3 + capstone + pefile
- 被审脚本：_r209/m149_final.py（断言集）、_r209/m147_three.py、_r209/m146_tail.py、_r209/m148_recheck.py
- 产物写 _r209/audit_s15.txt

## 防 OOM 硬红线
严禁对整段 .text 开 capstone detail=True 一次性 md.disasm()；用 disasm_lite 或 <=64 KB 分块；对单地址 count=1。

## 待核验结论（逐条给 TRUE / FALSE / PARTIAL + 你自己的复算数字）
A1 四个整表重建器体量：reb_sqrt 0x4caf20 = 92 条 / 314 B、终点 0x4cb059、
   体内 2 条内部回边 jmp（0x4caf56 到 0x4cafab、0x4cafe6 到 0x4cb03b）、
   0x4cb05a..0x4cb05f 共 6 B 的 0x90 填充、0x4cb060 为下一函数；
   reb_sin 0x4cb0e0 = 36 / 112、reb_asin 0x4cb200 = 24 / 86、reb_tan 0x4cb2c0 = 26 / 90。
A2 VC6 RTTI：CompleteObjectLocator 数 1214、vtable 数 1214、槽函数唯一集合 6692（此数在三种终止口径下都成立）；
   COL+12 = pTypeDescriptor（名字在 +8，形如 .?AV），COL+16 = pClassDescriptor 在 .rdata；COL 无 signature。
A3 slot0（每张表第一个槽）唯一函数 891 个，1214 张表全部有 slot0。
A4 slot0 按收尾指令分三族：D 族（ret 4 = 757、ret 8 = 6、无操作数 ret = 1）合计 764；
   Q 族（ret 0xc）= 94；J 族（无条件 jmp 收尾）= 33；三族合计 891 与 A3 一致，无遗漏。
A5 Q 族 = COM QueryInterface：93/94 体内出现 HRESULT 常量，实测只出现 0x80004002(E_NOINTERFACE) 与
   0x80004003(E_POINTER)；Q 族中 0 个有 vptr 复位。
A6 D 族 = 析构/清理：764 中 702 个（91.9%）体内有 mov [reg], <某 vtable 地址> 复位 vptr；
   D 族（ret 4 子集）函数体字节中位数 = 73；slot0 中函数体恰为 73 B 的有 392 个。
A7 vptr 复位目标关系（分母 1214 张表，取每表 slot0 的第一条复位）：
   目标 == 本表自身 vt 的 352；目标与本表同为 VectorClass 模板族的 195；普通类继承 60；
   其它 99；本表 slot0 无任何复位 508。合计 1214。
A8 存在 74 个 slot0 函数一次复位多个 vtable 地址（多继承/多基类）。
A9 J 族 33 条 jmp 中有 22 条目标落在 slot0 集合内（同类内折叠）。
A10 0x7cbdaf 体内两处 call 0x7cbed3（站点 0x7cbdc4 与 0x7cbdd3），以 ret@0x7cbddb 收尾；
    0x7cb550 以 ret@0x7cb609 收尾且体内不含 call 0x7cbed3；
    PE 入口 0x7cd80f 体内在 0x7cd8b4 直接 call 0x7cbdaf。
A11 四个重建器在 .text 内 E8/E9 直接边为 0；在非 .text 段的对齐 dword 指针为 0；
    .data 地址 0x86f464 处 dword = 0x4caf64（落在 reb_sqrt 体内，非入口）。
A12 反控：把 RTTI 判据改成「COL 首 dword == 1」得 0 张表（VC7 口径对 VC6 二进制无效）。

## 输出格式
对 A1..A12 每条给：结论（TRUE / FALSE / PARTIAL）+ 你的复算数字 + 与你数字不一致时的差异解释。
最后给一段「方法学风险」：本段哪个结论最脆弱、需要什么额外证据才能钉死。
诚实要求：做不到的自己写 not_determined，禁止用主会话的数字直接回填。
