# R209-s10 EXEC 卡（执行员 · 独立复算，禁止臆测）

工作目录 /home/t628/projects/ra2-campaign-forge。二进制 ra2bench/gamemd.exe。
公共 PE 映射模块已存在：_r185/pe185.py（提供 RAW / B[段名] / r2o / dw / where / cstr）。
本机可用 python3-capstone、python3-pefile、i686-w64-mingw32-objdump、rg。

## 一次性取证纪律（硬要求）
- 全部证据必须在 **一条** python3 命令里输出完（可写临时脚本到 _r209/exec_s10.py 再跑一次）。
- 禁止逐条命令试探。禁止对整段 .text 开 detail=True 一次性 disasm()（OOM 红线）。
  全段线性扫描用 md.disasm_lite() 或 <=64KB 分块；仅对命中地址单独 count=1 反汇编。
- 后台命令必须带 timeout；结束前确认无孤儿进程。
- 卡面严禁出现反引号。

## 已知待独立复算的 6 个数字（主会话口径，需你从零复算，不得抄）
1. 全 .rdata/.data 中「值为合法 COL 的 4 字节槽」数量 = 1218。
   COL 判据：dword[col]==0 且 dword[col+0xc] 指向一个 name 以 .?A 开头的 TD（TD name 在 td+8）。
2. 容器模板 vtable（RTTI 名匹配 TypeList@ / VectorClass@ / DynamicVectorClass@）数量 = 409，
   其中 VectorClass 200 / DynamicVectorClass 195 / TypeList 14。
3. 每个容器模板 vtable 的连续 .text 槽数 **恰好 7**（从 vfptr 起读，遇非 .text 停）。
4. 73 字节同构体（原型 0x512ae0）在全 .text 的出现次数 = 388。
   原型 24 条指令 / 73 字节 / 单 ret 4；抹掉 mov 的 .rdata/.data 立即数与 call rel32 后逐字节匹配。
5. 上述 388 个成员 **全部** 是某张 vtable 的 slot0（vfptr+0）。
6. 388 个成员中 385 个属于第 2 项那 409 张容器表；其余 3 个分别属于
   0x7e18fc(LogicClass) / 0x7e5c54(CounterClass) / 0x7e6060(LayerClass)。

## 还要一并给出的新证据（同一命令）
A. 0x7eac28 / 0x7eac48 / 0x7eac68 三张表 RTTI 类型名原文（TD+8 的 C 串），
   以及 0x7e4db8 / 0x7e4dd8 两张表的名字，逐条打印原始字节 hex。
B. 0x7c8b3d 与 0x7c8e17 各前 12 条指令，判定是否为 operator delete / operator new 包装。
C. 24 张「slot0 不在 388 族」的容器表：它们 slot0 的指令条数、跨度、ret 列表。
   抽样打印其中 0x4e0d80 与 0x58a840 的完整指令流，判断是否含「逐元素析构循环」。
D. 全 .text 中 0x7eac28 / 0x7eac48 / 0x7eac68 / 0x7eac08 四个立即数出现的次数（imm32 字节匹配）。

## 输出
- 脚本 _r209/exec_s10.py，输出 _r209/exec_s10.json 与 _r209/exec_s10.txt。
- 结束时打印 PASS/FAIL 对照表：上面 1-6 每一项写「实测值 vs 主会话值 vs 一致/不一致」。
- 如与主会话口径不一致，必须给出你的复算过程，不得直接接受主会话数字。
