# R210S1 执行卡：静态 vptr 写入站（BSS 单例构造初始化器）全量普查 + 0xa8e8c8 双站点独立复核

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 目标文件 ra2bench/gamemd.exe（sha256 73201cc0…3476，4825360 字节）
- 已存在公共 PE 映射助手 /home/t628/projects/ra2-campaign-forge/_r185/pe185.py，用法：
  sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
  提供 RAW（整个文件 bytes）、r2o(va)、dw(va)、sec_of(va)、cstr(va)、B（段名到段字典）、SECS
- 可用库 python3-capstone、python3-pefile。产物写到 _r210/exec_s1/ 目录，必须落盘：脚本 source、完整 stdout、CONCLUSION.md

## 硬性纪律（违反即判卡失败）
1. 严禁对整段 .text 一次性 md.disasm() 且 detail=True；全段扫描只用 (a) 纯字节 pattern 搜索 或 (b) md.disasm_lite() 加不大于 64KB 的分块，逐块释放。只对命中地址单独开 md.disasm(detail)。
2. 所有命令带 timeout（单命令不超过 300 秒）。禁止逐条命令磨预算：每个脚本一次输出全部数字。
3. 每个脚本必须有正控与反控自测，并在 stdout 打印 PASS/FAIL 计数。
4. 每条结论必须给出可复算的数字（地址、字节十六进制、计数）；禁止写「大概」「约」。

## 任务 A：静态 vptr 写入站普查（主任务）
在 .text 内全量搜索下面三类「把某个 .rdata 虚表地址写进 BSS/数据全局变量」的指令形态，统计并输出地址清单：
- A1 形态一：C7 05 imm32 imm32 即 mov dword ptr [imm32], imm32，且第二个 imm32 落在 .rdata 段（0x7e0000..0x820000 区间附近，实际按段表实测），且第一个 imm32 落在文件尾之后（即 BSS，r2o 返回 None）。
- A2 形态二：A3 imm32 即 mov dword ptr [imm32], eax 形式的同类写，需判断紧邻前一条是否有 mov eax, imm32（虚表地址）。
- A3 统计上述命中中「写入函数体只有 mov + ret 两条指令」的极简初始化器有多少个，列出它们的入口地址与写入的 vptr 值。
要求：给出三类计数、命中地址清单（至少前 40 条与后 10 条）、以及「极简初始化器」全表（若超过 60 条则给出计数与前 60 条）。

## 任务 B：0xa8e8c8 独立复核（不许参考任何既有结论，自己实测）
- B1 全镜像按小端 4 字节搜索数值 0xa8e8c8，报告命中个数、每个命中的文件偏移与 VA、以及该位置前后 16 字节十六进制。
- B2 判定每个命中所在指令（对命中地址附近的起点用 capstone 起解，可用「命中地址减 0..15 字节逐个起点试探、取能覆盖命中的最长一致解码」的办法）。
- B3 检查 0xa8e8c8 是否落在文件可见范围（r2o 是否为 None），并给出它所在的段名与段边界数值。

## 任务 C：虚表 0x7ea564 的边界与 RTTI 自证
- C1 从 0x7ea564 起连续读取 dword，判定有多少个连续 dword 落在 .text 段内（这就是 slot 数），给出终止处地址与终止处 dword 值及其所在段。
- C2 读 dw(0x7ea564-4) 作为 COL 指针，解出 TD 指针，打印 TD 里的名字字符串（C++ mangled name 原样）。
- C3 打印 dw(0x7ea564-8) 的值及其所在段（用于判断 vt-8 是不是另一个指针）。

## 输出格式（CONCLUSION.md）
按 A/B/C 三段，每段先给数字表，再给「我实测到的」与「我无法确定」的明确分界。凡是你没算出来的，写 not_determined，禁止猜。
