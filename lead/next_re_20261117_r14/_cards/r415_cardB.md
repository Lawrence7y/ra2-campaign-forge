# R415 Card B · atexit 全局数组 0xb78bc0/0xb78bbc 的消费者与注册循环静态取证

任务编号：R415-CARD-B。执行卡申请 80 轮；拿到可复算证据即交付。只做 t628 静态取证，禁止启动 gamemd.exe，禁止运行期推断，禁止猜测符号名。

产物唯一写入：/home/t628/projects/ra2-campaign-forge/_r415/S415-R415-B/EVIDENCE.md（不修改其它文件）。

待回答问题：R414 已证 0x7c970c 维护全局数组 [0xb78bc0, 0xb78bbc) 写入回调指针（atexit 风格注册）。判定该数组的消费者（遍历调用回调的代码）是否存在、位于何处、遍历方向，以及 0x4e7e50 析构回调在其中如何被调用。判别观察：对 0xb78bc0/0xb78bbc 的全部代码引用、是否存在从 0xb78bc0 向 0xb78bbc 递增遍历并 call [reg] 的循环、以及 0x4e7e50 作为注册值是否只能经此数组间接到达。

假设：H1 为存在明确消费者循环，从 0xb78bc0 遍历到 0xb78bbc 并逐个间接调用回调，0x4e7e50 只能经该数组间接到达；H2 为无独立消费者，数组只是登记簿，回调另有调用路径；H3 为静态证据不足。

一次取证纪律：用一条 python3 脚本一次输出所有证据，禁止逐条命令。脚本必须：
1. 读 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe，校验 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；解析 PE 节表，输出 .text VA/raw/size/sha256（应 c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738）与 ImageBase。
2. 穷举 .text 中所有引用全局地址 0xb78bc0、0xb78bbc 的位置：包括 4 字节小端常量出现（mov reg,[0xb78bc0] 等）、A1/A3 直接寻址编码、以及 modrm disp32 形式；输出每条命中的地址、原始字节窗口、capstone detail 解码指令文本（仅命中窗口开 detail）。统计数量。
3. 以 0x7c970c 为起点 detail 解码至少 0xc0 字节，输出完整注册函数逻辑：数组基址/结束指针读取、容量检查、写入与递增、失败分支；确认 0x7c978a 传入值落入 [0xb78bc0, 0xb78bbc)。
4. 对每个引用 0xb78bc0 或 0xb78bbc 的代码位置，在前后各 0x40 字节窗口 detail 解码，检查是否存在 call [reg]/jmp [reg] 间接调用（call dword ptr [eax] 等）及循环回跳（jne/jmp 负位移）；列出候选消费者地址及窗口指令。
5. 穷举 .text 所有 E8 rel32 直接调用 0x4e7e50 的数量（R414 已证为 0），并统计 .text/.rdata/.data 中 4 字节小端 0x4e7e50 出现位置；输出计数与前 20 地址。
6. 正控：0x7c970c 内对 0xb78bc0/0xb78bbc 的读取与对数组的写入指令必须命中；0x4e7e3a push 0x4e7e50 且 0x4e7e3f call 0x7c978a 必须命中；若发现消费者循环，输出具体地址与逐条指令。反控：错锚 0xb78bc1、0xb78bbd 引用计数应为 0；随机错目标 0x7c970d 的 E8 直接调用数应为 0。若反控不成立，如实记录。
7. 裁定 H1/H2/H3，列出排除理由与仍缺证据。所有数字先实测再填，禁止预估。

防 OOM 红线：严禁对整段 .text 开 detail=True 一次性 disasm；全节扫描只用纯字节查找或 disasm_lite；仅命中地址单独开 detail；后台命令带 timeout；收口确认无孤儿进程。
