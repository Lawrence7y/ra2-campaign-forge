# R209 跨家族只读复核卡（deepseek，只读，禁写任何文件，禁改代码）

工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe（sha256 前 8 位 73201cc0）
公共映射 _r185/pe185.py 提供 RAW / r2o / dw / cstr / sec_of；节表 .text 0x401000 / .rdata 0x7e1000 / .data 0x812000。

## 红线
1. 只读，不写文件（除 /tmp 下临时脚本）。禁止对整段 .text 开 detail=True；用 disasm_lite 64KB 分块或 count=1 单条。
2. 每条判定必须给地址+字节。禁止预估。最多 50 轮，一次命令输出全部证据。
3. 卡内不出现反引号（已遵守）。

## 待复核断言（A 组：主会话本轮新取得）
A1. 0x510fb0 是「名字转 House 键 id」函数：体 244 条（递归可达口径），跨度 [0x510fb0,0x5111d2)，9 个 ret（0x510ff5/0x511036/0x511077/0x5110b8/0x5110f9/0x51113a/0x51117b/0x5111ba/0x5111d1，末两个是 c3，前 7 个亦为 c3）。它把 0x825070/0x825060/0x825050/0x825040/0x825030/0x825020/0x825010/0x825000 八个字符串依次与入参 ecx 比较，命中分别返回 0x117b/0x117c/0x117d/0x117e/0x117f/0x1180/0x1181/0x1182，全不命中返回 -1（末段用 and eax,0xffffee7d / add eax,0x1182 实现 0 或 -1 的择一）。
A2. 0x825000..0x825070 八条字符串实测为 "<Player @ H>","<Player @ G>","<Player @ F>","<Player @ E>","<Player @ D>","<Player @ C>","<Player @ B>","<Player @ A>"（从低地址到高地址）。
A3. 0x510e10 是 A1 的逆映射（id 转名字串）：ecx=id、edx=目标缓冲、[esp+4]=缓冲长度；id 命中 0x117b..0x1182 时把对应 "<Player @ X>" 拷入 edx，全不命中时把 0x889f64 处字符串拷入 edx；长度参数 >=0x10 时不做 buffer[0]=0 预清零，1<=len<0x10 时先写 edx[0]=0 再继续。ret 4。
A4. 0x510f60 只是「id 是否落在 0x117b..0x1182 八值内」的成员测试：体 20 条、跨度 [0x510f60,0x510fa6)、两个 c3（0x510fa2 返回 al=0，0x510fa5 返回 al=1），八条 cmp ecx,0x117b..0x1182 全部跳到 0x510fa3。
A5. 0x475540 的语义是「从 INI 读 House」：ret 0xc（3 参），先 call 0x528a10(section,key,0x889f64,栈缓冲,0x80) 读字符串，失败（eax=0）时返回入参 section 指针；成功则 call 0x510fb0(name)；若 0x510f60(id) 为真直接返回 id；否则 call 0x5117d0(name) 在全局 House 数组里按 +0x64/+0x24 两个字段名匹配，命中返回 [obj+0xb8]，未命中 -1，名字等于 0x81c008("<random>") 时直接返回 -2。
A6. 0x475610 是 A5 的逆（写 INI）：ret 0xc，先把默认串 0x817474("<none>") 拷入栈缓冲；id 命中八值走 0x510e10 转名；id 为 -2 或 -3 时用 0x81c008("<random>")；-1、负值、或 >= [0xa83ca8] 时保持默认；最后 call 0x528660(section,key,buf) 写出。
A7. 0xa83c9c 是全局 House 指针数组基址、0xa83ca8 是数组元素个数（不是容量常量）：两者都无文件 raw（BSS 虚拟区），读写点判据为 0x5117d0 的 mov eax,[0xa83ca8] 后 test/jle、0x47568e cmp esi,[0xa83ca8] 后 jge 上界判定、0x475696 mov ecx,[0xa83c9c] 后 mov edi,[ecx+esi*4]。
A8. call 直接调用计数（全 .text 线性 disasm_lite 扫描，1,150,117 条）：0x410a60 共 6 处、0x410b90 共 2 处、0x475540 共 4 处、0x475610 共 4 处、0x510f60 共 18 处、0x510fb0 共 1 处（0x475574）、0x510e10 共 1 处（0x47565e）、0x5117d0 共 27 处。
A9. 0x889f64 在 0x528a10 的函数体（递归可达 174 条）内引用 0 次，它只作为调用方传入的「默认值字符串」参数出现（例 0x47555c push 0x889f64、0x510e9d mov edi,0x889f64），因此把它当作 0x528a10 的读缓冲是错的。

## 任务
逐条判定 A1..A9 为 TRUE / FALSE / PARTIAL，每条给：判定 + 你独立测到的关键数字 + 与你不同的地方（若有）。不要重复主会话的脚本，请用你自己的口径（例如用线性 disasm_lite 跨度与 count=1 单条交叉验证，或直接读原始字节）。
最后一行输出 VERDICT: TRUE=<n> FALSE=<n> PARTIAL=<n>。
