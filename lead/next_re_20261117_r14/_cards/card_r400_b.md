# R400 Card B：追 0x7e12a4 与 0x7e1278 调用签名

你是 t628 本机静态逆向执行代理。只做静态取证，禁止启动 gamemd.exe，禁止动态推断。

## 待答问题
0x7d1040/0x7d3391 经 add esi,0xf / and esi,0xfffffff0 得到的对齐值，传给 0x7e12a4 与 0x7e1278 时，是字节数还是元素数？静态字节能否区分？

## 一次取证要求
用一条 Bash 命令，借助 python3/capstone/pefile，输出全部证据并形成 JSON：
1. 校验 ra2bench/gamemd.exe 的 SHA256、文件长度、.text 段 VirtualAddress/SizeOfRawData/PointerToRawData，若与 R399 记录不一致以实测为准并标注。
2. 对 0x7e12a4 与 0x7e1278 各反汇编入口后 96 字节（小区间 detail=True），输出地址、字节、助记符、操作数，标注栈参数读取 [esp+4]/[esp+8] 与乘法/移位/缩放寻址。
3. 在 .text 全段只使用 disasm_lite 或 <=64KB 分块流式扫描（严禁整段 detail=True），分别统计直接 call 0x7e12a4 和 0x7e1278 的位置、E8 rel32 原始字节与解码目标；输出总数与地址列表。
4. 对 0x7d1040 与 0x7d3391 周边各 80 字节反汇编（detail=True），记录 add esi,0xf / and esi,0xfffffff0 之后的 push/cmp 使用方式；判断是否只是参数与边界检查。
5. 自测：正反控各一条，验证 E8 rel32 解码对目标偏差 ±1 会变化。
6. 写产物到 /home/t628/projects/ra2-campaign-forge/_r400/card_b_result.json 与 card_b_evidence.txt，使用 UTF-8 无反引号。

## 裁决
最后给出 H1=字节数、H2=元素数、H3=两者皆可能、H4=静态不足 中一个，并列出决定性字节证据。不要只给猜测。

## 纪律
要求 80 轮预算，但用一条命令完成取证与自测，结果可复算。禁止逐条单点命令试探。禁止反引号。禁止写 lead/ 或其他目录。
