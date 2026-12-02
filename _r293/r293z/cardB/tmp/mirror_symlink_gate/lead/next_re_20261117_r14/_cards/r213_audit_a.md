# R213 审计卡（deepseek 只读复核）：CRT locale/退出序 15 条结论独立复核

工作目录：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe
助手：/home/t628/projects/ra2-campaign-forge/_r211/s0/pe_x.py（RAW / r2o / sec_of / B / SECS / iatn / md_d / md_l）
只读：禁止修改任何既有文件；只允许新建 /home/t628/projects/ra2-campaign-forge/_r213/audit/ 下的脚本与 JSON。

## 硬约束（违反即作废）
1. 一条命令跑完：把全部复核写进单个脚本 _r213/audit/a1.py，输出 JSON 到 _r213/audit/a1.json + 摘要到 a1.txt。
2. 禁止自写图遍历/工作表 CFG 循环（R212 有子代理在此死循环）。复核条数/体长一律用有界区间 md_d.disasm 线性解码（每段 <=0x800 字节）或 pe_x 助手，禁止 while 工作表。
3. 禁止对整段 .text 开 detail=True；全段计数只用 md_l.disasm_lite 64KB 分块。
4. 每条结论给 TRUE / FALSE / UNCLEAR + 一句依据（地址或数字）。禁止只给总结性文字。
5. 卡面与产物禁止反引号。

## 待复核结论（逐条独立算，不得照抄）
C1 函数 0x7d36d5（mbcp_init）：有界线性解码 389 字节内共 124 条指令、恰 1 个 ret、无未解码空洞。
C2 0x7d36e3 的 call dword [0x7e12d4] 的 IAT 名是 KERNEL32.dll.GetCPInfo；第二参 lea eax,[ebp-0x14]；返回非 1 时跳 0x7d380e 走非 CPINFO 兜底分支（0x7d3815..0x7d3855 只处理 A-Z/a-z）。
C3 mbcp_init 内直接 call 站点恰 3 个且目标为 0x7d376f->0x7d9729、0x7d3793->0x7d10c2、0x7d37bb->0x7d10c2（打印全部直接 call 站点地址与目标）。
C4 三处调用的目标缓冲：0x7d3752 lea eax,[ebp-0x514]、0x7d3776 lea eax,[ebp-0x214]、0x7d379a lea eax,[ebp-0x314]；源表统一 lea eax,[ebp-0x114]；长度 0x100；第三个调用标志 = 0x200，第二个 = 0x100（打印被 push 的立即数逐个）。
C5 0x7d37c5 起读 [ebp-0x514] 时步长为 2 字节（word），循环上界 0x100。
C6 0x100 项循环里 test dl,1 分支 or byte [eax+0xb78961],0x10 且 mov byte [eax+0xb78860],dl；test dl,2 分支 or ...,0x20；两者都不中的分支 and byte [eax+0xb78860],0。
C7 0x7cb3e5：可达指令 54 条 / 字节和 149 / 2 个 ret / 跨度 32925；其中 0x7cb3ea cmp byte [0xb781fc],0、0x7cb3f3 jmp 0x7d3401；0x7d3401..0x7d3481 段有界解码 129 字节 49 条 1 ret。
C8 0x7d3401 段逐条核对：0x7d3431 call 0x7ca75b、0x7d344e call dword [0x7e11e4]（IAT 名 KERNEL32.dll.DeleteCriticalSection）、0x7d345c call 0x7c93e8、循环体用 [0xb79be0] 作计数、[0xb78bc4] 作基址、下标 0x14 为分界（cmp edi,0x14; jl 跳过删除临界区）。
C9 0x7d5791：109 字节 / 44 条 / 1 ret；0x7cb428 内 cmp eax,0x14 分界，idx<0x14 时 push idx+0x1c 后 call 0x7cd9f5，否则 call dword [0x7e11e8]；0x7cb47a 对称（0x7cda56 / [0x7e11ec]）；并给出 [0x7e11e8]/[0x7e11ec] 的 IAT 名。
C10 0x7ca78c：76 字节 / 30 条 / 1 ret，体内 test byte [esi+0xc],0x83；调用 0x7cb1f9 / 0x7d2b54 / 0x7d2a74；[esi+0x1c] 非零时 call 0x7c93e8 并清零。
C11 0x7de12f：45 字节 / 18 条 / 1 ret；读 [0x87dd84] 与 [0x87dd80]，值等于 -1 或 -2 时跳过，否则 push + call dword [0x7e11e0]（给 IAT 名）；两 dword 初值均 0xfffffffe（打印 .data 文件偏移字节）。
C12 0x7de129 mov dword [0x87dd84],eax 是唯一写点、0x7de10a mov dword [0x87dd80],eax 是唯一写点（用线性扫描确认写点数量，[0x87dd80] 另有 0x7de184 的 cmp 与 0x7de148 的读）。
C13 0x7cbed3：26 字节 / 12 条 / 1 ret，形态为 (start,end) 每 4 字节取指针、非零就 call eax、走到 end 返回。
C14 0x7cbe1c 内 call 0x7cbed3 恰 2 处：0x7cbe8b 传 [0x815dc0,0x815dd0)、0x7cbe9c 传 [0x815dd4,0x815ddc)（打印两条 push 的立即数）。
C15 [0x815dc0..0x815dd0) = 0,0x7cb3e5,0x7d5791,0x7de12f,0 ；[0x815dd4,0x815ddc) = 0,0x7d9fbd,0；[0x815db8]=0x7d9fac、[0x815dd8]=0x7d9fbd。
C16 0x7d9fac 17 字节 / 4 条 / 1 ret（0x7d9fac push 0x7d9f66; call [0x7e1144]; mov [0xb7856c],eax; ret），0x7d9fbd 13 字节 / 3 条 / 1 ret（push [0xb7856c]; call [0x7e1144]; ret）；[0x7e1144] IAT 名；两者 E8 站点均 0、dword 立即数引用唯一位置分别为 0x815db8 / 0x815dd8。
C17 全 .text 线性解码条目 1394300（skipdata=True，64KB 分块），指令字节和 4063232 = .text rawsize。
C18 0x7d36d5 的 E8 入口站点恰 1 个 = 0x7d3613；0x7cb3e5 的 E8 入口站点 0 个。
C19 [0xb782b0] 在 .text 内的写点恰 2 处：0x7cde1c 与 0x7cde4f（都在 0x7cdd5a 体内）；0x7cdd5a 有界解码 283 字节 / 92 条 / 1 ret，E8 调用者 3 个 = 0x7cdb63/0x7cdc5c/0x7cdcf1。

## 交付
- _r213/audit/a1.py + a1.json + a1.txt。
- a1.json 结构：{"claims":{"C1":{"verdict":"TRUE|FALSE|UNCLEAR","why":"..."},...}}
- a1.txt 末尾 20 行以内列出所有非 TRUE 条目及其实测数字。
