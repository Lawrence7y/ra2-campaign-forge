# R414 Card A · 0x7c978a 注册链与 0x4e7e50 上层调用者静态取证

请80轮，拿到可复算证据即交付。产物写 /home/t628/projects/ra2-campaign-forge/_r414/S414-R414-A/EVIDENCE.md。

问题：0x4e7e3f 的 e8 相对调用到 0x7c978a，且 0x4e7e3a push 0x4e7e50。判定它是 atexit/onexit 注册（H1），还是通用 helper（H2）。

必做（一条 python3 脚本一次输出全部证据，禁止逐条命令）：
1. 读 ra2bench/gamemd.exe，按 PE 节表算 ImageBase/各节 VA/raw offset，输出 exe_sha256 与 .text sha256；ImageBase 应为 0x400000。
2. 以已知真实指令边界 0x4e7e30 为锚点，capstone 仅对 0x4e7e30-0x4e7e70 窗口开 detail=True 解码，逐条打印地址、字节、反汇编文本；确认 0x4e7e3f call 0x7c978a 与 push 0x4e7e50。
3. 以 0x7c978a 入口为起点用 detail=True 线性解码至少 0xc0 字节，打印每条指令的地址/字节/文本，覆盖其调用的 0x7c9708（由首条 e8 rel32 算出）及返回分支；不得整段 .text detail 解码。
4. 对 .text 做与边界无关的 E8 rel32 穷举，统计所有直接调用 0x7c978a 的地址（预期不只一处）；列出全部地址、前 5 条指令窗口字节（capstone 按各地址已知起点 detail 解码）、push 立即数中等于 0x4e7e50 的次数。
5. 同样用 E8 穷举统计所有直接调用 0x4e7e50 的地址、间接引用（4 字节小端 0x4e7e50 出现在 .text/.rdata/.data 的全部位置）列出前 20 个。
6. 在导入表与符号表 out/reverse/symbols.json 中检索 atexit/onexit/msvcrt 类符号；说明 0x7c978a 是否可静态归为 CRT 注册 helper。
7. 正控：0x4e7e3f 字节 e846192e00 与 rel32 目标 0x7c978a；0x4e7e3a 字节 68507e4e00。反控：错锚 0x4e7e3f+1 解码不应为 call；随机错目标 0x7c978b 的 E8 调用数应为 0 或不相关。
8. 给出裁定 H1/H2，列出仍缺证据，禁止猜符号、禁止启动 gamemd.exe、禁止改任何文件（只写 EVIDENCE.md）。
