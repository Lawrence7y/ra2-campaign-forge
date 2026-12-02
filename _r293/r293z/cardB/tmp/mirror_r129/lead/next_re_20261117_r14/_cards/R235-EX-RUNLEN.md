# R235 执行卡（hy4）：虚表 runlen 与指针谓词假阳性独立复算

## 角色与环境
执行员。工作目录 /home/t628/projects/ra2-campaign-forge。可用 python3 + capstone + pefile。
产物只写 _r235_r17/e1/ 下，禁止改动任何既有文件。
复用 /home/t628/projects/ra2-campaign-forge/_r232_r17/lib.py 的 bytes_at / dword / sec_of /
insn_at / stream_sites / EM_STARTS / SECS / TEXT_VA0 / TEXT_VA1 与常量 IMAGEBASE。
防 OOM 硬约束：禁止对整段 .text 调 md.dasm detail=True；禁止一次性 md.disasm(整个段)；
只能用 lib.insn_at 逐点解码或 lib.stream_sites 线性流。脚本必须带 timeout 运行。

## 背景（R234 已落盘，你要独立复算，不得默认采信）
R234 声称：
  1) 用 .rdata 全扫 + 谓词「dword(p-4) 指向一个 COL 且 dword(p) 落在 .text」得到 1214 个虚表起点；
  2) symbols.json 的 954 个 vtable_va 全部包含在这 1214 里；
  3) runlen(vt) 定义为「从 vt 起连续多少个 dword 落在 .text」，则 runlen 与 symbols.json 的
     vfunc_count 在 954 个上完全相等（0 例外）；
  4) 因此「表尾下一 dword 非 .rdata」不是被相邻只读常量污染，而是这些表的孪生表把下一槽接着放。

## 你要交付的四件事
A. 独立重写谓词与 runlen（不要 import 我的脚本，只 import lib.py），复算：1214 与 954 两个数字、
   runlen 与 vfunc_count 的相等情况（给出不等例的地址与两个数）。
B. 关键新问题：落在 .text 的 dword 未必是真函数入口。用 lib.EM_STARTS（权威指令起点集合，
   已 pickle 在 _r228_r17/endmap.pkl，lib 已加载为排序列表，可用 bisect 判断成员）建立更强的
   谓词「dword 是权威指令起点」。给出：
     B1 954 个符号虚表内全部槽位有多少个不是权威指令起点（期望 0，若不为 0 逐例给出）；
     B2 那 260 个「在 1214 但不在 symbols.json」的虚表内全部槽位有多少个不是权威指令起点；
     B3 是否有任何一个虚表在强谓词下 runlen 变短（即旧谓词把它接长了）。逐例给出地址、
        旧 runlen、新 runlen、被误当槽位的那个 dword 与其处所字节（hex）。
C. 反控两条：
     C1 把「权威指令起点」换成「任意 .text 地址」时 B1 数字如何变化（说明强谓词确有必要）；
     C2 任取 5 个 dword 形如 0x00540054 / 0x00410053 这类高位与低位重复的值，指出它们实际是
        UTF-16 字符串还是浮点，用 lib.bytes_at 打印处所原始字节证明。
D. 结论一句话：runlen 是否可作为权威表长；若有例外，例外列表的精确地址。

## 交付格式
写 _r235_r17/e1/run.py（一次跑通输出全部数字）+ _r235_r17/e1/VERDICT.md（含 A/B/C/D 四段、
所有数字与地址、以及你自己的 PASS/FAIL 断言列表）。
一条命令一次输出全部证据，禁止逐条单点命令磨轮次。30 回合内完成。
