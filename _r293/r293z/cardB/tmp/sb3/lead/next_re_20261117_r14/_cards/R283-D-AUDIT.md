# R283-D-AUDIT · 跨家族只读复核（deepseek-v4.1-flash）

角色：audit（只读复核）。禁止修改任何既有产物的落盘文件，禁止派发子代理，禁止运行 gamemd.exe。
只做一件事：对下列 10 条由主会话与 hy4 执行卡产出的结论逐条给出 CONFIRMED / REFUTED / UNCLEAR 判定，并给出你自己的最小复算命令输出作为依据。
你可以在 /home/t628/projects/ra2-campaign-forge/_r283r/ 下写自己的脚本与输出（只写这个目录）。禁止反引号。
镜像：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，ImageBase 0x400000，sha256 前16 73201cc021497c95。
可用读取器 /home/t628/projects/ra2-campaign-forge/_r279/common.py 提供 B、SECS、sec_of(va)、dw(va)。
段表：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000；.data VA 0x812000。
防 OOM：严禁整段 .text 开 detail=True。用 disasm_lite 全段扫描，仅对命中地址单独 detail。

## 待判定条目
1. 函数 0x402990 体为 0x402990..0x402aea，共 115 条指令，体内只有 1 条 ret（地址 0x402aea），其前 5 字节 0x402aeb..0x402aef 为 5 个 0x90。
2. 0x402990 在全镜像中没有任何 e8 直接调用者；唯一入口是 0x406dcc 处的 e9 尾跳（相对位移使其落到 0x402990）。
3. 0x402990 体内对绝对地址的 dword 写只有两处：0x402ad3 写 [0x87de28]=0 和 0x402adf 写 [0x87de2c]=0。
4. 全局指针 0x815e98 在文件镜像中的初值是 0x87dd88，且 0x87dd88 起 0x60 字节在文件中全为 0。
5. 0x815e98 在全 .text 中的引用数为 36，其中写为 0（即该指针只在静态初始化中赋值，运行期不被代码改写）。
6. 0x87de2c 在全 .text 中共 4 处引用：0x402900 读、0x402979 写 1、0x402990 读、0x402adf 写 0。
7. 0x4029ab 是 mov ecx,[eax+0x18]，紧跟 0x4029ae inc ecx 与 0x4029af mov [eax+0x18],ecx（对同一 [obj+0x18] 计数器的读-改-写）。
8. 函数 0x532150 体为 2208 条指令、唯一 ret 在 0x533d1d、call 站点 235 处、立即数目标去重 15 个、间接 call 只出现 [eax+8] 与 [edx+8] 两种形态（各 42 与若干）。
9. 函数 0x532150 体内对绝对地址的写只落在单个全局 0x87f668，且写形态为 mov [0x87f668],ecx 共 42 次（每次注册一个命令）。0x87f665 只被 cmp byte 读，不被写。
10. 0x532150 的唯一 e8 调用者是 0x52cae4；0x52cd70 的唯一 e8 调用者是 0x52c95c。

## 交付
- 逐条给出判定与一行依据（你自己算出的数字），最后给一行汇总形如 AUDIT: CONFIRMED=n REFUTED=n UNCLEAR=n。
- 只写脚本与你自己的 txt 到 _r283r/。禁止修改 _r283/ 下任何文件。
