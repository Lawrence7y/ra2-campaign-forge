# R278-C-AUDIT — 跨家族只读审计：静态单例 0x87f7e8 与网格坐标基址的归属

## 身份

你是独立只读审计员（家族 deepseek，非 hy4）。只采信你自己反汇编/读字节得到的结果。禁止修改任何既有产物，只写 _r278/ 或 _r278_lead/audit/ 下的新文件。

## 环境

- 工作目录 /home/t628/projects/ra2-campaign-forge
- 二进制 ra2bench/gamemd.exe，ImageBase 0x400000，.text = [0x401000, 0x7e038d)，.data 文件原始数据止于 VA 0x87e000（其后为运行期 BSS，rd 返回 None 属正常）
- 公共库：sys.path.insert(0,'_r279'); from n_util import rd, u32, u8, txt, sec_of
- 已有全 .text 指令转储（capstone 5，skipdata=True，1392706 行）：_r281_lead/insn.tsv，4 列制表符分隔（地址 hex 无 0x / 字节 hex / 助记符 / 操作数）
- 内存红线：不得对整段 .text 开 detail=True 一次性 disasm；用该 tsv 或对命中地址开小窗口

## 待审断言（逐条独立复算，给 PASS/FAIL + 你自己的地址字节）

P1. 0x87f7e8 是静态单例，构造链四层透传 ecx：
  0x40d190 mov ecx,0x87f7e8 -> 0x40d195 call 0x5bda40 -> 0x5bda43 call 0x692290 -> 0x692293 call 0x6cfe20 -> 0x6cfe2b call 0x6a4e60。
  中间不得有指令改写 ecx（请逐条检查两调用点之间的指令）。

P2. 0x6a4e60 把虚表写为 0x7f3058（0x6a4edf mov dword ptr [edi],0x7f3058），且 0x7f3058 的 RTTI 为 .?AVSidebarClass@@（COL 在 vt-4，COL+0xc 是 TypeDescriptor、COL+0x10 是 ClassDescriptor，ClassDescriptor+8 是 numBase）。请给出你自己读到的类名与 numBase。

P3. 记录区几何：0x6a4e6c lea esi,[edi+0x1544]、0x6a4e72 mov ebp,4、0x6a4ea5 add esi,0xf94、0x6a4eac jne ⇒ 记录 0 基址 = 0x87f7e8+0x1544 = 0x880d2c，记录 3 尾 = 0x884b7c = 0x87f7e8+0x5394。

P4. 断言：0x880d4c 与 0x880d50 并不是独立的「原点全局数组」，而是记录 0 自身的 +0x20 / +0x24 两个字段（即 0x880d4c = 0x880d2c+0x20，0x880d50 = 0x880d2c+0x24）。请独立验证该等式，并判断二级表元素取址 [edx*4 + 0x880d4c] 中 edx 是否等于 997*记录序号（0x6a82a7..0x6a82b4 的乘法链：shl 5 / sub / lea 8x / lea 4x），从而该取址等价于 记录[r]+0x20。

P5. 记录 +0x20 与 +0x24 的写者：0x6a54fb mov ecx,dword ptr [0xb0b4f4] + 0x6a5502 mov dword ptr [esi-4],ecx，以及 0x6a5505 mov edx,dword ptr [0xb0b4f8] + 0x6a550e mov dword ptr [esi],edx，其中 esi 由 0x6a54f5 lea esi,[edi+0x1568] 给出。请判断：对记录 r，esi = rec_r+0x24，故 [esi-4] = rec_r+0x20、[esi] = rec_r+0x24。反控：0x880d4c / 0x880d50 作为立即数在 insn.tsv 里各有多少站点，其中有无写（store）？

P6. 函数边界断言：0x6a4e60 的函数体止于 0x6a4f10（c3），而 0x6a54f1..0x6a553b 那段 4 次调用 0x6a8220 的循环不在 0x6a4e60 内，而属于另一个函数（起点 0x6a5310，其前一条 0x6a530f 是 nop、0x6a5305 是 c20400 ret 4）。请独立给出函数边界证据，并给出 0x6a5310 的 E8 调用者。

P7. 断言：0x6a8220 的填充是「每条记录 2 列 × N 个竖直行」，线性下标 = 60*记录序号 + 2*外层计数 + 内层计数（内层计数 0..1），而不是「每条记录填满 60 格」。证据要点：0x6a827f xor esi,esi（内层计数）、0x6a8281 lea edi,[eax+eax]（外层计数×2）、0x6a828d lea eax,[edi+edx*4] 得 60r+2v、0x6a82f7 cmp esi,2 / 0x6a830e jl 内层回跳、0x6a8314..0x6a831f 外层自增回跳。请判断该断言成立与否，并给出你算出的「每条记录写入元素个数」关于 N 的式子。

P8. 断言：外层上界 N = (([0x886f9c] - [0xb0b4f8] - e) + [0x886f94] - 7) / 50，其中 e = 0x1a 或 0x12（0x6a8235/0x6a823c，由 [0xa8b230]+0x34b8 是否为零二选一）。请独立复算 0x6a8249..0x6a826f 的除法常量 0x51eb851f 配合 sar edx,4 的除数是否为 50，并说明 0x6a8330 段在同一算术上多出的 shl edx,1 意味着什么。

## 你要特别判断的两点

Q1. 若 P4/P7 成立，则 R281 轮记录的「二级表 = 4 行 × 60 格」应如何表述才不误导：是「跨记录步长 60 元素、总容量 240」还是「每次填充 60 列」？请给出你的表述建议与依据。
Q2. P5 中 rec+0x20/+0x24 的语义候选：屏幕原点（左/上）还是格子步进累加基？请给出能区分两者的静态观察点；若静态不足，明确写「不足」。

## 交付

脚本写 _r278_lead/audit/auditC.py，输出重定向 _r278_lead/audit/auditC.txt。每条断言给 CONFIRMED / REFUTED / UNDETERMINED 与自证地址字节。末尾给 CONFIRMED / REFUTED / UNDETERMINED 计数。卡面与报告中不要使用反引号字符。
