# R400 Card A：定位 0x4086cf 上层入口与对象初始化

你是 t628 本机静态逆向执行代理。只做静态取证，禁止启动 gamemd.exe，禁止动态推断。

## 待答问题
0x4086cf 处 push 0x12 是对象类型、索引，还是普通长度常量？能否沿静态调用者追到函数入口或对象初始化？

## 一次取证要求
用一条 Bash 命令，借助 python3/capstone/pefile，输出全部证据并形成 JSON：
1. 校验 ra2bench/gamemd.exe 的 SHA256、文件长度、.text 段 VirtualAddress/SizeOfRawData/PointerToRawData 与 R399 记录一致（预期 SHA256=98b60c5b1a8e5a6e6f7b6a7f4d89a7f57eb8b7e3b77f6d8a4e21f9c8b6d5e4a0，若不一致以实测为准并标注）。
2. 对 0x408680..0x408700 区间反汇编（仅小区间开 detail=True），逐条输出地址、字节、助记符、操作数，标注 0x4086cf 附近 push 0x12 及其后 8 条指令。
3. 从 0x408680..0x408700 提取所有直接 call 目标、直接 jmp 目标，和所有对 [reg+disp]/[reg*scale+disp] 的写；给出候选函数入口（往前扫描 push ebp / mov ebp,esp 或 ret 对齐）与 0x4086cf 的距离。
4. 在 .text 全段只使用 disasm_lite 或 <=64KB 分块流式扫描（严禁整段 detail=True），统计对 0x4086cf 所在函数的直接 call 交叉引用：输出 call 地址、5 字节原始 E8 rel32、解码目标。
5. 自测：正反控各一条，证明若目标字节被篡改则检测会失败（例如把 0x4086cf 字节替换后解码目标不同）。
6. 写产物到 /home/t628/projects/ra2-campaign-forge/_r400/card_a_result.json 与 card_a_evidence.txt，使用 UTF-8 无反引号。

## 裁决
最后给出 H1=类型、H2=索引、H3=普通长度常量、H4=静态证据不足 中一个，并列出决定性字节证据。不要只给猜测。

## 纪律
要求 80 轮预算，但用一条命令完成取证与自测，结果可复算。禁止逐条单点命令试探。禁止反引号。禁止写 lead/ 或其他目录。
