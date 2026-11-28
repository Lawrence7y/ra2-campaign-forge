# R208-QZJ 执行卡（hy4flash-free）：gamemd.exe 静态取证独立复算

## 环境
- 工作目录 /home/t628/projects/ra2-campaign-forge
- 工具：python3 + capstone + pefile 已装；rg 可用
- 公共 PE 映射模块：/home/t628/projects/ra2-campaign-forge/_r185/pe185.py
  提供 P.RAW（整个 exe 字节）、P.SECS、P.B[name]（含 lo / hi_file / rawptr / rawsize）、
  P.r2o(va) 文件偏移、P.dw(va) 读 dword、P.where(va) 段名（'.text'/'.data'/'.rdata'/'virt-only'）、P.cstr(va) 读 C 串。
- 反汇编必须用 md.disasm_lite() 做全段/大区间扫描（.text 4MB，
  严禁对整段开 detail=True 一次性 md.disasm()，会 OOM）；只对少量目标地址单独开 detail。
- 每条结论必须给「地址 + 字节 hex + 指令文本」三件套，禁止只给结论。
- 全部 8 项任务用尽量少的命令一次跑完（一次取证纪律），把输出直接贴回。

## 任务（每项都要打印地址、字节、指令）

T1. 函数 0x763610：从 0x763610 线性解码到函数结束（遇到 ret 后确认下一条是否 nop/int3/已知 call 目标再定尾），
    打印指令条数与起止地址；打印它调用的两个格式串内容：P.cstr(0x847f44) 与 P.cstr(0x847f3c)；
    打印 0x7e14b0 这个导入槽的真实 API 名（自行解析 PE 导入表，不要猜）。

T2. 函数 0x763690：打印完整指令（应 ~35 条），并代数验证它的返回值公式：
    设首字符大写后为 C0、次字符大写后为 C1，则返回值 = 26*(C0-0x41+1) + (C1-0x41)；
    用「常数 0x27 与 26*esi 的 lea 序列」逐条对上，并给出 C0='A'、C1='A' 时应得 26 的算式。
    另验证：首字符非字母时返回 -1；只有单字符（次字节为 0）时返回 (C0-0x41)。

T3. 函数 0x407860（体应为 109 条、区间 [0x407860,0x4079bb)）：
    精确推导 __thiscall + ret 8 的形参映射（注意 push ecx/ebx/ebp/esi/edi 后 esp 偏移变化），
    说明「0x1b58 是下限 floor 还是上限 cap」，并用 0x7522fb 处实参 0xbb8(=3000) 与 0x72072b 处实参 0x4e20(=20000)
    分别代入分支判定，给出各自最终写入 [obj+0x18] 与 [obj+0x1c] 的值。

T4. 全部 3 个 call 0x407860 站点：0x5bc8cd、0x7522fb、0x752ae6。
    逐站点打印前 8 条指令（含 push 的两条实参及其立即数）与调用的返回指针落点。
    确认 3 站点前序是否一律为 call 0x407010（全局池 getter）→ mov ecx,eax → call 0x407860。

T5. 函数 0x408080（体 [0x408080,0x40809e)）：打印逐条字节；确认它把 edx 指向的字符串拷进 esi+0xa4、
    长度上限 0x50，调用目标 0x7c91d0；并确认它只清 byte[esi+0xf3]、对 byte[esi+0xf2] 零站点。
    另统计全 .text 中 call 0x408080 的站点数与地址（应为 3 处）。

T6. 全局簇：统计全 .text 中引用 0xb1d4cc 与 0xb1d4d8 的指令站点数；
    逐个确认三处 call 0x408080 前一刻 edx 立即数指向的字符串：
    0x72073e 前 edx=0x844750、0x752311 前 edx=0x84667c、0x752afc 前 edx=0x846688，打印这三串内容。

T7. PE 导入表：解析出 IAT 槽数与 DLL 分布，打印 0x7e1494 / 0x7e14b0 / 0x7e14a4 / 0x7e11d4 / 0x7e11d8 / 0x7e1530 六个槽的 dll!函数名。

T8. 函数 0x5295f0：打印前 14 条指令与最终 ret 的立即数（应为 ret 0xc），
    据此说明它的实参个数；并说明「调用前 push 旧值 → push 键名 → push 段对象、返回后 al 存回字段」
    这一形态是 INI 读（带默认值）还是 INI 写。

## 负控（必须一并报告，用于证明检索没跑偏）
N1. 全 .text 中 push 0x4e20 的站点数（应为 1，地址 0x46ee09）。
N2. 全 .text 中 call 0x408080 的站点数（应为 3）。
N3. P.where(0x87e724) 的结果（应为 virt-only，即非文件后端）。

## 交付
一条命令输出全部证据，末尾用 8 行汇总 T1..T8 的关键数字（条数/地址/字符串）。
不许修改任何仓库文件（只读）。
