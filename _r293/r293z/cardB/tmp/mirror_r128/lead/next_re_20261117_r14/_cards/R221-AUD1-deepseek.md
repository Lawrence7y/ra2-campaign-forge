# 卡 R221-AUD1 · 跨家族只读审计（deepseek）

你是只读审计员，不执行修改、不写结论文件以外任何东西。目标：独立复核主会话在 _r221_r17 已发布的事实，只输出 TRUE/FALSE/DIFF/SKIP 判定。

## 环境
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 库 /home/t628/projects/ra2-campaign-forge/_r220_r17/lib_r220.py（bytes_at / dword / u16 / _insn / cfg / stats / find_e8_calls_all_text，MD 已 detail=True，仅单地址解码）
- 主会话脚本：/home/t628/projects/ra2-campaign-forge/_r221_r17/v1_recompute.py，输出 /home/t628/projects/ra2-campaign-forge/_r221_r17/v1_out.txt
- 你自己的脚本/输出放 /home/t628/projects/ra2-campaign-forge/_r221_r17/audit_a/

## 红线
- 严禁对整段 .text（4MB）开 detail=True；只做单地址 _insn 或 refs 字节扫描。命令带 timeout 300。
- 每条判定必须给出你自己的实测命令输出片段（地址+字节），不得仅凭信任主会话。
- 不要修改任何已存在文件，不要运行 gamemd.exe。

## 待复核断言（逐条独立复算，一条命令内批量完成，不要一条命令只查一项）
C1 0x87d57c / 0x87d5b0 是「月首 0-based yday + 1」两张表（闰/平），0x87d580 是 0x87d57c 的 month+1 偏移处，即月末 0-based yday。
C2 0x7d5178 形参语义：a1=[ebp+8] 缓存槽选择(1=>写 0x87cafc/0x87caf8/0x87cb00)，a2=[ebp+0xc] rulemode(1=>按 nth/weekday 计算)，a3=[ebp+0x10] 年(tm_year)，a4=[ebp+0x14] 月，a5=[ebp+0x18] nth，a6=[ebp+0x1c] wday，a7=[ebp+0x20] day。
C3 0x7d5178 rulemode==1 分支公式：base1=tab[month]+1；v=365*year+((year-1)>>2)+base1-0x63db；r=v idiv 7 的余数；ecx=base1+7*nth-r+wday；若 r<=wday 则 ecx-=7；若 nth==5 且 ecx>tab[month+1] 则 ecx-=7。
C4 主会话对 C3 的日期对拍结论：1990..2006 共 34 个点（4月第1个周日 / 10月最后一个周日）全中，0 失配；且 2007..2030 与现行美国规则（3月第2周日 / 11月第1周日）全部错位。请独立重算（可用 datetime，也可自己写 yday 算法）。
C5 0x7d4fcc 是 _isindst(tm*)：首 cmp [0x87ca64],0；三分支 push => [esp+0x10]=arg1；比较字段是 tm+0x14(tm_year) 与 0x87caf8/0x87cb08，tm+0x1c(tm_yday) 与 0x87cafc/0x87cb0c；取 tm+8/+4/+0 组成秒并与 0x87cb00/0x87cb10 比较，末 setge/setl cl 返回 0/1。
C6 0x7d4fcc 兜底两次调用 0x7d5178 的 11 个实参（按 cdecl 逆序）：call1 = (1,1,tm_year,4,1,0,2,0,0,0,0) 起 DST；call2 = (0,1,tm_year,10,5,0,2,0,0,0,0) 止 DST。请按 0x7d50d6..0x7d50f8 的 push 序列自己重排。
C7 0x7d45df 是 7 参数 cdecl 包装：push [0xb78840],[ebp+0x10],[ebp+0xc],[ebp+0x10],[ebp+8],1,[0xb78a64] 后 call 0x7da725，add esp,0x1c；返回 0 时给 0x7fffffff，否则 eax-2。
C8 0x7da725 是 locale 感知的串比较：221 条 / 637 字节，IAT 用到 CompareStringA(0x7e1324)、CompareStringW(0x7e1328)、MultiByteToWideChar(0x7e11c4)、GetCPInfo(0x7e12d4)；返回值相等时是 2，失败 0。
C9 0x7d461e 读 [0xb781ec]（宽字符环境块），用 WideCharToMultiByte([0x7e124c]) 转换后逐条 call 0x7da9cd 挂入窄块；它不读 [0xb781e4]。
C10 0x7dab6c 不是函数入口，真实入口是 0x7dab54（前面 0x7dab4d 是 0xdaa34 尾部 jmp，填充处 0x7dab50 起为 56 8b 35 ...）。
C11 0x7dab54 是 getenv 的索引实现：遍历 [0xb781e4] 窄块，用 0x7d45df 做「名长度 = 索引处等号位置」比较，返回 esi-[0xb781e4] 再 sar 2，命中返回正值、未命中返回负值（neg）。
C12 0x7d4fab 是「加锁 + 调用 0x7d4fcc + 解锁」的 _isindst 包装（push 0xb / call 0x7cd9f5 / push [esp+0xc] / call 0x7d4fcc / push 0xb / call 0x7cda56），E8 调用者恰 1 个 0x7d4fb7，就是它自己调 0x7d4fcc。
C13 0x7c9b72 是 _atoi：空白跳过与数字判定都走 CRT 表 0x87c590 的位掩码（空白 0x8、数字 0x4），乘 10 用 lea eax,[ebx+ebx*4] / lea ebx,[esi+eax*2-0x30]，末尾按 '-' 取 neg；全函数无溢出检查魔数。
C14 0x7d1311 是 ctype 位取值的双路径实现：ch+1<=0x100 直接查 [0x87c590]+ch*2；否则按高字节判 [..+1]&0x80 双字节，走 call 0x7d9729；两条 ret 分别返回查表值与 and eax,[ebp+0xc]。

## 交付
- 审计脚本 audit_a/a1.py，原始输出 audit_a/a1_raw.txt，结论 audit_a/a1.txt。
- a1.txt 逐条格式：C<n> <TRUE|FALSE|DIFF|SKIP> | <证据地址/字节摘要> | <必要时差异说明>。
- 末尾给一行汇总：SUMMARY TRUE=<n> FALSE=<n> DIFF=<n> SKIP=<n>。
- 全部 14 条必须给出判定，禁止留空。若某项无法在预算内完成，写 SKIP 并说明原因。
