# 卡 R222-AUD1 · 跨家族只读复核（deepseek）：putenv/strchr/realloc/克隆块 20 条断言

你是 t628 本机只读复核审计员。**禁止**运行 gamemd.exe，**禁止**修改任何仓库文件，**禁止**派发子代理。
只允许：读二进制字节、反汇编、算算术、写你自己的工作目录产物。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 可复用库：/home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py
  提供：bytes_at(va,n) dword(va) u16(va) u8(va) _insn(va) cfg(entry) stats(entry) find_e8_calls_all_text(target) refs_dword(val)
  cfg/stats 是**有界 CFG**（leader = 入口 并 jcc 目标 并 jcc/jmp 顺序后继），cap 30000，不会扫全段。
- 输出目录：/home/t628/projects/ra2-campaign-forge/_r222_r17/audit_a/（自己 mkdir -p）
- pefile 可用来反查 IAT：pe.DIRECTORY_ENTRY_IMPORT 里 imp.address -> imp.name

## 内存红线
- 严禁对整段 .text（4MB）开 detail=True 一次性 disasm，严禁一次性 cfg 全段。只用逐地址 _insn 或有界 cfg。
- 所有命令 timeout 300。**一次命令输出全部证据**，禁止逐条单点试探（你有 50 轮上限，别磨预算）。

## 任务
逐条判定下面 20 条断言，每条给出 verdict = TRUE / FALSE / DIFF / SKIP（SKIP 只能用于你确实无法取证时，并说明原因）。
FALSE/DIFF 必须给：实测值 + 你取证的地址与原始字节。**不要复述我的值** —— 你要独立算出来再比。

C1  0x7da9cd 是 putenv/setenv 核心；stats = 155 条 / 391 字节 / 1 个 ret @ 0x7daa38。
C2  0x7da9cd 体内 call 共 14 条；直接 E8 目标去重 9 个：0x7dc378, 0x7dabac, 0x7d461e, 0x7c9430(3 次), 0x7dab54, 0x7c93e8(2 次), 0x7d0f45(2 次), 0x7d15a0, 0x7d4bf0；另 1 条 IAT 间接调用 SetEnvironmentVariableA，槽地址 0x7e132c。
C3  入口守卫三条都返回 -1：arg1==0（0x7da9d7）、strchr(arg1,0x3d) 返回 NULL（0x7da9ef）、strchr 返回 == arg1（0x7da9f4，即首字符就是 '='，名字为空）。
C4  ebx 是「空值标志」：0x7da9fd 处 cmp byte ptr [esi+1],bl / sete bl，esi = '=' 的地址；即 "NAME=" 后无字符时 ebx=1。
C5  写时复制判据：0x7daa03 cmp eax,dword ptr [0xb781e8]，相等则 0x7daa0c call 0x7dabac 克隆，克隆结果写回 0xb781e4（0x7daa12）。0xb781e8 全镜像仅 1 个引用站点（0x7daa05）。
C6  窄/宽两个 4 字节哨兵数组的 lazy 初始化：0x7daa41 push 4 / call malloc(0x7c9430) / 写 [eax]=0 / 存 [0xb781e4]；0x7daa5c push 4 / call malloc / 写 [eax]=0 / 存 [0xb781ec]。
C7  0x7dab54 是 env 索引查找，返回负数表示未命中；其匹配判据是「index 比较 + [entry+namelen] 为 '=' 或 NUL」。
C8  删除路径（ebx=1 且命中）：0x7daa95..0x7daaaf 先 free 命中条目，再顺序前移数组，最后把尾哨兵清零；移动循环里两条指令是 mov eax,[edi+4] / mov [edi],eax。
C9  覆盖路径（非空值命名命中）：0x7daac7 mov [edi+esi*4],eax 直接把新串指针换进数组，不做字符串复制。
C10 收缩/追加路径：0x7daad3..0x7daada 对 esi 取绝对值（test/jge/neg），0x7daad9 分配尺寸为 esi*4+8，realloc 成功后写 [eax+esi*4]=arg1 与 [eax+esi*4+4]=0，并写回 0xb781e4（0x7daafc）。
C11 增长路径 0x7daab1..0x7daac5：尺寸是 esi*4（注意：不是 esi*4+4），realloc 失败仍继续走 0x7dab01（不向调用者报错）。
C12 Win32 同步段 0x7dab01 起：仅当 [ebp+0xc]!=0 才执行；用 strlen(arg1)+2 分配；0x7dab23 处 call 0x7d4bf0 两个实参依次是 dest=新缓冲区、src=arg1；之后 eax = dest - arg1 + strchr指针 用来把 '=' 截成 NUL；再由 neg/sbb/not 把 ebx 折成 0 或 0xffffffff 后 and 上「值指针」；最终 SetEnvironmentVariableA(名字, 空值则 NULL) —— 即空值走删除。
C13 0x7dabac 是环境块深拷贝：stats = 49 条 / 103 字节 / 2 个 ret（0x7dabba 返回 eax=0；0x7dac12 返回 eax=ebp）；分配尺寸表达式是 ecx*4+4，且 ecx 的计数口径**包含哨兵读**（inc ecx 在 test edx 之前），所以 ecx 恰等于条目数 n，分配 n*4+4 = (n+1) 个 dword，刚好放下 n 条目 + 1 哨兵。
C14 0x7d5408 是 strdup：strlen(0x7d15a0)+1 → malloc(0x7c9430) → strcpy(0x7d4bf0)；stats = 23 条 / 43 字节 / 2 个 ret。0x7d5408 全镜像 E8 调用者 35 个。
C15 0x7d0f45 是 realloc：stats = 125 条 / 312 字节 / 1 个 ret @ 0x7d107c；arg1==0 转 malloc(0x7c9430)、arg2==0 转 free(0x7c93e8) 且返回 0；尺寸对齐是 add esi,0xf 与 and esi,0xfffffff0（16 字节）；增长路径直调 HeapAlloc（IAT 0x7e1278）并 push [0xb78b9c] 作堆句柄；0x7d0f77 处 cmp esi,-0x20 / ja 是上界拒绝。
C16 0x7dc378 是 strchr：stats = 62 条 / 151 字节 / 1 个 ret @ 0x7dc40e；快路径判据 [0xb7885c]==0 时转 0x7caf30；慢路径用的锁 id 是 0x19（25）；慢路径里 test byte ptr [eax+0xb78961],4 是前导字节判据；匹配返回 lea eax,[esi-1]（0x7dc3ee），失败返回 0。
C17 0x7d461e 是宽→窄 env 同步：stats = 58 条 / 110 字节 / 1 个 ret @ 0x7d4686；两条 WideCharToMultiByte（IAT 0x7e124c）调用站点在 0x7d4641 与 0x7d4663；逐条目在 0x7d466e 调 putenv 核心 0x7da9cd；返回 0 成功、返回 -1 于 0x7d4687。
C18 0x7d1311 两个 ret：0x7d137c（慢路失败，返回 eax=0）、0x7d1385；慢路 0x7d136f call 0x7d9729，其后 add esp,0x1c 即 7 个 dword 实参。
C19 0x7c9430 是 malloc 包装：stats = 6 条 / 18 字节 / 1 个 ret，首条指令是 push dword ptr [0xb782c4]（堆句柄）。
C20（正控，R221 已发布）0xb781e4 全 .text dword 引用 11 站、0xb781ec 5 站、0xb781e8 1 站。

## 额外增量（可选，最多 3 条）
若你在取证中发现上面没写但有价值的新事实，写 INCR-1..3，附地址与原始字节。

## 交付
- audit_a/a1.txt：逐条 C1..C20 的 verdict 行（格式：C1 TRUE / C1 DIFF 实测=… 我的=…）+ 取证地址与原始字节
- audit_a/report.txt：汇总计数（TRUE/FALSE/DIFF/SKIP 各几）
