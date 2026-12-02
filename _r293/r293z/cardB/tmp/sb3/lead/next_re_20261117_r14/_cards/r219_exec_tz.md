# R219 执行卡 A（hy4 免费）：0x7d4d24 TZ 解析本体逐条定体 + 时区槽写入时序

角色：exec。只读加自写脚本，禁止修改仓库内既有文件（只能写 _r219_r17/s1_exec/ 下你自己的文件），禁止运行 gamemd.exe。
工作目录 /home/t628/projects/ra2-campaign-forge。目标二进制 ra2bench/gamemd.exe
（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，先自行复算确认）。

## 方法约束（硬性）
- python3 + capstone + pefile。可直接 import _r219_r17/lib_r219.py 使用 cfg / stats / find_e8_calls_all_text / refs_dword / cstr / dword / u8 / u16 / bytes_at。
- 严禁对整段 .text 开 md.detail=True 一次性 disasm（4MB 会 OOM）。全段扫描用 md.disasm_lite() 或 64KB 分块流式迭代，仅命中地址单独开 detail=True。
- 所有命令带 timeout，禁止留孤儿进程。
- 一次命令输出全部证据，不要逐条试探命令。
- 脚本必须含正反控自测：正控用 lib 的 stats 复现 0x7d4ce0 = 13 条/46 B/1 ret@0x7d4d0d；反控至少两条（例如把某个不存在的 dword 槽当引用扫，必须得 0；把 stats 用在明显非函数体的地址上，必须与已知值不符）。

## 任务 T1：0x7d4d24 本体逐条定体（207 条 / 647 B / 1 ret@0x7d4faa）
主会话已实测的骨架（作为你的对照基线，如与你的实测冲突必须以你的实测为准并写明冲突）：
- 0x7d4ce0 是 13 条 / 46 B / 1 ret@0x7d4d0d 的惰性触发器：cmp dword ptr [0xb783a8],0 -> jne 早退 -> push 0xb + call 0x7cd9f5（锁）-> call 0x7d4d24 -> inc dword ptr [0xb783a8] -> push 0xb + call 0x7cda56（解锁）。
- 槽 0xb783a8 全 .text 仅 3 处：0x7d4ce2（cmp 读）、0x7d4cf2（inc 写）、0x7d4d01（是否还有一处，逐个定形态：读 / 写）。
- 时区名两槽 0x87caec / 0x87caf0：0x87caec 在 .text 出现 6 次（0x7cce65, 0x7d4df6, 0x7d4e14, 0x7d4e1f, 0x7d4ebf, 0x7d4ec9），0x87caf0 出现 5 次（0x7d4e2f, 0x7d4e55, 0x7d4f7e, 0x7d4f88, 0x7d4f96）。

请产出：
T1.1 0x7d4d24 体内全部 call（含 rel 目标地址、调用点地址、被调函数入口）与全部 ret 位置；被调函数各自条数/字节/ret 数（用 stats）。
T1.2 0x7d4d24 体内对下列槽的全部读写站点，逐站给地址 + 指令文本 + 读/写 + 相对函数的偏移：
     0xb783a8、0x87caec、0x87caf0，以及你在体内发现的其它全局 dword 槽（把所有形如 dword ptr [0x8xxxxx] 与非 [ebp-…] 的绝对 dword 内存操作数全部列出）。
T1.3 两个静态串的实际内容与地址：cstr(0x87caec) 与 cstr(0x87caf0) 分别是什么（预期 PST / PDT，请实测给字节与长度）。
T1.4 0x7d4d24 内是否存在 GetTimeZoneInformation 之类的导入调用（给出导入名到 IAT 槽地址的映射，至少列出该函数体内 call dword ptr [0x……] 形态的全部站点与其 IAT 指向的导入名）。
T1.5 写入时序：0x87caec 与 0x87caf0 的首个写入点相对 0xb783a8 的 inc（0x7d4cf2）是在前还是在后（给地址数值比较即可），以及这两个槽的写入是否都在 0x7d4d24 体内完成。
T1.6 0x7d4d24 的控制流分块：以 jcc 目标为界把 207 条切成基本块，输出块起始地址 / 条数 / 末指令，至少给出前 20 块与全部含绝对槽访问的块。

## 任务 T2：调用者与可达性
T2.1 find_e8_calls_all_text 扫 0x7d4d24 的直接调用点，给全部地址与其所属函数入口（只需给出包围它的最近已知入口，若无法判定就写 UNKNOWN 并给地址）。
T2.2 核对 R218 已发布结论：E8 直接调用 0x7d4ce0 的站点恰 3 个 = {0x7cce4c, 0x7cd2de, 0x7d29f1}。正控：这三个地址必须都在 .text 内且各自指令为 call。
T2.3 反控：扫一个不存在的目标（例如 0x7d4ff0，紧邻 ret 之后的填充区），必须得 0 站点。

## 输出
写 _r219_r17/s1_exec/report.txt：分 T1.1..T2.3 小节，每条给地址 + 指令文本或数值。末尾一行汇总：
ASSERT_PASS=n ASSERT_FAIL=m CONTROL_PASS=k CONTROL_FAIL=j
失败项必须写明实测值与期望值。同时保留脚本 _r219_r17/s1_exec/run.py 与原始输出 _r219_r17/s1_exec/stdout.txt。
