# R268 审计卡 C（deepseek 只读复核）：五条主张的独立验证

## 角色
只读复核。不要修改任何文件，不要派生子代理。禁止写 _r268 之外的路径。
禁止对整段 .text 开 capstone detail=True。反汇编文本已在 /tmp/r268_text.dis（1392516 条指令，i686-w64-mingw32-objdump -d --no-show-raw-insn 产物），直接检索它，不要重新反汇编整个 .text。

## PE 事实（已实测，可直接用）
ImageBase 0x400000；.text VA 0x401000 VS 0x3df38d raw 0x1000；.rdata VA 0x7e1000 raw 0x3e1000；
.data VA 0x812000 raw 0x412000 RS 0x6c000（文件只有 0x49a110 字节，因此 VA 0x87e000 之后全在 BSS，不可从文件字节读值）。

## 需要你独立判定 TRUE / FALSE 的五条主张

### C1 静态构造表
主张：0x812000..0x815da4 是一张 3945 dword 的静态构造函数指针表，首项为 0，其余 3944 项全部落在 .text 且严格单调递增；驱动函数入口 0x7cbdaf，它先读 0x87beb8 并 call *eax，然后两次调用遍历器 0x7cbed3，参数分别是 (0x815da8,0x815dbc) 与 (0x812000,0x815da4)。

### C2 四个 tick 派生函数的到达路径
主张：0x4069f0 / 0x406a30 / 0x406a60 / 0x406a90 在整段 .text 里直接 call/jmp 站点数为 0，它们在文件里的 dword 立即数各只出现 1 次（都出现在上述表的第 20/21/22/23 项），因此静态唯一到达路径是这张表被 CRT 遍历器间接调用。

### C3 0x406de0 是静态不可达的死代码
主张：0x406de0 在全文件里没有任何形式的数据指针（dword 出现 0 次），没有导出表（PE 导出目录 RVA/Size 均为 0），没有异常目录（IMAGE_DIRECTORY_ENTRY_EXCEPTION 为 0），也不在 0x812000 表内；它的函数体与活的那份 0x406bc9 块是同源重复体（同一段源码编译两份），死的那份用 esp 相对 0x0 偏移而活的那份用 0x8 偏移（活的那份前面多压了 ebx）。

### C4 0x87e89c 是 DirectSound 创建出来的 COM 接口指针
主张：0x40947f 调用 InitializeCriticalSection(0x87e880)，随后 0x40948e call 0x7c89da，0x7c89da 只有一条 jmp *0x7e1050，IAT 0x7e1050 归属 DSOUND.dll!ord1；出参地址 0x87e89c 因此指向 DirectSound 创建的 COM 对象；该对象被使用的虚槽偏移集合为 0x0c、0x10、0x18。
注意：0x38 槽与 0x08 槽属于另一个全局对象 0x87e8a0，不计入 0x87e89c。

### C5 0x7edf50 是单槽虚表且其 slot0 是析构器
主张：0x7edf50 第 0 项为 0x5b4630（.text 内代码），第 1 项起全部不是代码地址，因此槽数 1；0x5b4630 入口执行 movl 0x7edf50,(esi) 又在 0x5b46a0 执行 movl 0x7e1b0c,(esi)，即逐层树立 vptr 后降为基类表，且结尾有 test byte [esp+0xc],1 与条件 call 0x7c8b3d 和 ret 4，判定为标量删除析构器。

## 必须给出的反控（每条都要数字）
1. 把 C1 的表基址整体 +4 与 -4 后重新统计落 .text 项数。
2. 取 0x81a000 起同长度 3945 dword 当伪表，统计落 .text 项数。
3. 随机 500 个 .data dword（seed 自选，写明 seed）落 .text 比例。
4. C2 里四个函数的前一字节是否属于 c3 c2 90 cc 00 之一。

## 输出
- 报告写到 _r268/work_C/AUDIT_REPORT.md（目录自己创建），开头写工具与环境，正文用一张表给出 C1..C5 的 TRUE/FALSE 与实测数字，之后列四组反控数字，最后一节写「我不采纳主会话的哪一条」以及「我另外发现的错误」。
- 全部结论必须来自你自己跑的命令输出，不得引用主会话给的数字当结论。
- 报告内不要出现反引号。
