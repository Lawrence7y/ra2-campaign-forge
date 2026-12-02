# R230 X1 执行卡（只读静态取证，gamemd.exe）

工作目录：/home/t628/projects/ra2-campaign-forge
只读，禁止修改仓库任何文件；只写 _r230/x1_exec.txt 一个输出文件。

## 允许的工具
python3 + capstone + pefile；rg；i686-w64-mingw32-objdump。禁止启动 gamemd.exe。

## 必须遵守
- 一条 bash 命令完成全部取证并落 _r230/x1_exec.txt（命令内可用多个 python 片段，但只能一次执行）。
- 全段线性扫描只用 md.disasm_lite()；严禁对整段 .text 开 detail=True 一次性 md.disasm()（会 OOM）。
- 公共解析请 sys.path.insert(0,'_r227') 后 from lib_pe import DATA,f2o,sec_of,SECS,TEXT_VA0,TEXT_VA1,IMAGEBASE。capstone 用 Cs(CS_ARCH_X86,CS_MODE_32) 并设 md.skipdata=True。注意 .text 内 VA 与文件偏移用 f2o() 转换，读字节用 DATA[f2o(va):...]。
- 数字必须实测打印，禁止预估。

## 任务 T1　0x407860 的调用点上下文（4 处：0x5bc8cd 0x72072b 0x7522fb 0x752ae6）
对每个调用点，按线性反汇编结果打印该点前 20 条指令（地址 助记符 操作数）。然后回答：进入 call 前 ecx 类 this 指针是哪个寄存器（看前 20 条里对 call 前最后赋值的寄存器；若上一函数以 push 传参则说明是栈语义），以及该寄存器的赋值形式属下列哪一类：
A mov reg,[绝对地址]（有符号全局单例）
B lea reg,[绝对地址]
C mov reg,reg2（来自形参）
D 其他（写明）
最后打印紧随其后的 mov edx,imm32 常量（若该点后 8 条内存在）。

## 任务 T2　0x408080 的调用点上下文（3 处：0x720737 0x75230a 0x752af5）
同 T1 格式。并打印紧随其后的 mov edx,imm32 的值和该 imm32 指向的字符串（用 find 到 0 字节截止，latin1 解码，最多 64 字符）。

## 任务 T3　0x7c8e17 与 0x4036c0 0x4072d0 0x4084e0 0x4085a0 0x4087f0 0x407a90 各函数首 15 条
每个函数打印：起始 VA、首 8 字节 hex、所在段名、首 15 条指令。特别标注 0x7c8e17 体内是否出现 rep stos / rep movs / 立即数 0xcc 屏障，以及是否读取 eax 作尺寸。

## 任务 T4　call dword ptr [reg+0xb0/b8/bc] 全域普查
统计 .text 中操作数形如 dword ptr [<reg> + 0xb0]、[<reg> + 0xb8]、[<reg> + 0xbc] 的 call 指令：
每个偏移的总条数 + 基址寄存器分布计数（esi edi ebx eax ecx edx ebp）。另打印每个偏移下前 12 条的地址与完整操作数。
反控：再统计 [reg + 0xc4] 的 call 条数作为对照（预期与 0xb0/b8/bc 不同量级）。

## T5　自校验（脚本末尾必打）
打印 CHECKS <OK数> OK <FAIL数> FAIL，其中必须含：
1 正控：0x407860 首 3 字节等于 515355
2 正控：0x408080 首 5 字节等于 568bf16a50
3 正控：全 .text disasm_lite 条数大于 1300000
4 反控：0x7ed478 处的 dword 不等于任何已知类描述符（打印该 dword 值即可）
5 反控：任务 T4 中 0xbc 条数与 0xc4 条数不相等（打印两值）

## 交付
输出文件 /home/t628/projects/ra2-campaign-forge/_r230/x1_exec.txt，最后在回复里只报告：T1 四个点的 this 来源类别（A/B/C/D 各几处）、T2 三个 imm32 指向的字符串、0x7c8e17 的性质判断、T4 三个偏移的总数、CHECKS 行原文。
