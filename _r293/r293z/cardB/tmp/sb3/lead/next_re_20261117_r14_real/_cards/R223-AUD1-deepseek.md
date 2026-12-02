# 卡 R223-AUD1 · 跨家族只读复核（deepseek）：memmove 跳转表 / terminate 链 / 错误表 / 宽窄同步 20 条

你是 t628 本机只读复核审计员。**禁止**运行 gamemd.exe，**禁止**修改任何仓库文件，**禁止**派发子代理。
只允许：读二进制字节、反汇编、算算术、写你自己的工作目录产物。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 可复用库：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py
  提供：bytes_at(va,n) dword(va) u16(va) u8(va) cstr(va,n) _insn(va) cfg(entry) stats(entry)
        find_e8_calls_all_text(target) refs_dword(val)；模块级 SECS / PATH / SHA / TLO / THI
  cfg/stats 是有界 CFG（leader = 入口 并 jcc 目标 并 jcc/jmp 顺序后继），cap 30000。
- 输出目录：/home/t628/projects/ra2-campaign-forge/_r223_r17/audit_a/（自己 mkdir -p）
- pefile 反查 IAT：PE.DIRECTORY_ENTRY_IMPORT 里 imp.address -> imp.name

## 内存红线
- 严禁对整段 .text（4MB）开 detail=True 一次性 disasm，严禁一次性 cfg 全段。只用逐地址 _insn 或有界 cfg。
- 所有命令 timeout 300。**一次命令输出全部证据**，禁止逐条单点试探（你有 50 轮上限，别磨预算）。

## 任务
逐条判定下面 20 条断言，每条 verdict = TRUE / FALSE / DIFF / SKIP（SKIP 只用于确实无法取证，须说明）。
FALSE/DIFF 必须给：你实测值 + 取证地址 + 原始字节。**不要复述我的值** —— 独立算出来再比。

C1  0x7d0a20 的有界 CFG（lib cfg）只覆盖 53 条 / 491 字节 / 0 个 ret，末尾是 jmp dword ptr [ecx*4 + 0x7d0d00]。
C2  以「入口 并 各 jmp [reg*4+TAB] 的有效表项 并 jcc 目标 并 顺序后继」为闭包做图遍历，0x7d0a20 的完整指令集是 214 条 / 821 字节 / 8 个 ret。
C3  那 8 个 ret 恰为 0x7d0b7e / 0x7d0b8a / 0x7d0b9c / 0x7d0bb6 / 0x7d0d16 / 0x7d0d24 / 0x7d0d3a / 0x7d0d54。
C4  每个 ret 之前 5 条指令内必有 mov eax, dword ptr [ebp + 8]，即函数恒返回 dst（第 1 实参）。
C5  方向判定：0x7d0a34 cmp edi,esi（字节 3bfe）+ 0x7d0a36 jbe 0x7d0a40（7608）；0x7d0a38 cmp edi,eax（3bf8）+ 0x7d0a3a jb 0x7d0bb8（0f8278010000）。即 dst>src 且 dst<src+len 时走反向。
C6  反向路径用 std（0x7d0bd3 = fd）/ rep movsd（0x7d0bd4 = f3a5）/ cld（0x7d0bd6 = fc）。
C7  jmp dword ptr [ecx*4 + 0x7d0b78]（0x7d0a74，字节 ff248d780b7d00）**不是**一张独立表：它配合 0x7d0a63 sub ecx,4 + 0x7d0a66 jb，ecx 取值只能落在 {-4,-3,-2,-1}，实际读到 0x7d0b68..0x7d0b74，即表 0x7d0b68 的 4 个项 0x7d0b78/0x7d0b80/0x7d0b8c/0x7d0ba0。
C8  0x7d0b78 处 8 个 dword（8b45085e / 5fc9c390 / 8a068807 …）是代码字节，不是地址，没有一个落在 [0x7d0a20,0x7d0d60)。
C9  jmp dword ptr [ecx*4 + 0x7d0cb0]（0x7d0be2，ff248db00c7d00）前面的 0x7d0be0 是 neg ecx（f7d9），所以也是负索引：真正的 8 项表基址是 0x7d0c94，项为 0x7d0cb4/0x7d0cbc/0x7d0cc4/0x7d0ccc/0x7d0cd4/0x7d0cdc/0x7d0ce4/0x7d0cf7。
C10 表 0x7d0a80 的第 0 项是 0x90007d0a、表 0x7d0c08 的第 0 项是 0x90007d0d，二者都是陈旧槽（执行到那张表的 jmp 时 eax = dst&3 必不为 0），其余项分别是 0x7d0a90/0x7d0abc/0x7d0ae0 与 0x7d0c18/0x7d0c38/0x7d0c60。
C11 0x7cd917 = 10 条 / 37 字节 / 1 ret@0x7cd93b；0x7cd93c = 9 条 / 36 字节 / 1 ret@0x7cd95f；两者结构同构（cmp [0xb78230],1 / jne / call 0x7d5ef8 / push [esp+4] / call 0x7d5f31 / push 0xff）。
C12 两者尾部不同：0x7cd917 用 call dword ptr [0x87c2a0]（ff15a0c28700）而 0x87c2a0 静态值 = 0x7cbded；0x7cd93c 用 call dword ptr [0x7e1214]（ff1514127e00）且该 IAT 槽 = ExitProcess。
C13 0x7cd960 = 12 条 / 41 字节 / 1 ret@0x7cd988，用 InitializeCriticalSection（IAT 0x7e11f4）依次初始化 0x87c2ec / 0x87c2dc / 0x87c2cc / 0x87c2ac 四个槽。
C14 0x7cd989 = 34 条 / 108 字节 / 1 ret@0x7cd9f4，用 DeleteCriticalSection（IAT 0x7e11e4）遍历 0x87c2a8..0x87c368，跳过 0x87c2ac/cc/dc/ec 四槽，末尾再显式 DeleteCriticalSection 这四槽。
C15 0x7d5ef8 = 18 条 / 57 字节 / 1 ret@0x7d5f30，依次门控 [0xb78230] 与 [0x87c2a4]，命中则 push 0xfc + call 0x7d5f31、call [0xb78500]、push 0xff + call 0x7d5f31。静态 [0xb78230]=0 且 [0x87c2a4]=2 ⇒ 该函数静态路径直接 ret，是静态 no-op。
C16 0x87cba8 起 stride 8、上界 0x87cc38，恰 18 项；首 dword 序列为 2,8,9,a,10,11,12,13,18,19,1a,1b,1c,78,79,7a,fc,ff；第二 dword 是指向 R6xxx 串的指针（第 16 项 0xfc 指向 0x822050 的 CRLF，第 17 项 0xff 指向 0x7f998c 的 runtime error 空格）。
C17 0x7cbded = 6 条 / 17 字节 / 1 ret：push 0 / push 1 / push [esp+0xc] / call 0x7cbe1c / add esp,0xc / ret；即 3 参包装。
C18 0x7cbe1c = 53 条 / 165 字节 / 2 ret（0x7cbeae、0x7cbec0）。当静态 [0xb78204]==1 时走 GetCurrentProcess+TerminateProcess；否则走 ExitProcess。它取锁用 0x7cbec1（push 0xd / call 0x7cd9f5）、放锁用 0x7cbeca（push 0xd / call 0x7cda56），锁 id = 0x0d。
C19 0x7d461e = 58 条 / 110 字节 / 1 ret@0x7d4686。两处 WideCharToMultiByte（IAT 0x7e124c）调用在 0x7d4641 与 0x7d4663，**两处的 CodePage 实参都是立即数 1**（0x7d463f / 0x7d4661 的 6a01），lpDefaultChar 与 lpUsedDefaultChar 都是 NULL。
C20 0x7d461e 只有 malloc（0x7c9430 @0x7d464a），**没有任何 free 调用**（体内不存在 call 0x7c93e8），malloc 出来的窄缓冲在 0x7d465a/0x7d466a 传给 putenv 核心 0x7da9cd ⇒ 所有权转移，失败路径 0x7d4687 也不释放。

## 额外增量（可选，最多 3 条）
若发现上面没写但有价值的新事实，写 INCR-1..3，附地址与原始字节。

## 交付
- audit_a/a1.txt：逐条 C1..C20 的 verdict 行（C1 TRUE 或 C1 DIFF 实测=… 我的=…）+ 取证地址与原始字节
- audit_a/report.txt：汇总计数（TRUE / FALSE / DIFF / SKIP 各几）+ 你的脚本与 stdout 路径
