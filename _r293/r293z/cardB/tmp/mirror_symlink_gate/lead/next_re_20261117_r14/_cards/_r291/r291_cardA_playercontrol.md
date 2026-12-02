# R291 卡 A（执行 · work/cn:hy4flash-free）· HouseClass +0x1ED 与 INI PlayerControl 的落点链

## 角色与边界
只读加只写本卡指定产物目录。禁止修改仓库其它任何文件，禁止派发子代理，禁止追查 harness / server.py / re_guardian.py / re-tool 源码，禁止追查历史轮次取消原因。轮次申请 80，一条命令输出全部证据（检索+统计+校验一次完成），禁止把一个事实拆成多次单点命令。产物只写 /home/t628/projects/ra2-campaign-forge/_r291a/。

## 可用输入
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令索引 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（列：十六进制地址 TAB 字节 TAB 助记符 TAB 操作数；1392706 行）
- PE 辅助 /home/t628/projects/ra2-campaign-forge/_r287b/lib.py，用法 sys.path.insert(0,'_r287b'); from lib import rd, dis, r2o, sec_of。rd(va,n) 取字节，dis(va,size) 返回 (addr,size,mnemonic,op_str) 列表，sec_of(va) 返回段名。VA = 0x400000 + RVA，段归必须按 RVA。

## 防 OOM 硬红线
禁止对整段 .text 开 md.detail=True 一次性 disasm。一律读 insn.tsv 做全语料检索，只对命中地址用 lib.dis(addr, size<=256) 反汇编。脚本自带 timeout 200。

## 待核命题（逐条自己算，不要抄主会话结论）
P1. 0x500b40 是 HouseClass 的 INI 装载函数（函数体内含字面量 D:\ra2mdpost\House.CPP）。请在 0x500b40..首个 ret 区间内列出全部被 push 的 .data 立即数字符串（转成可读串），并指出每个字符串后紧跟的调用（若有）。
P2. 顺序断言：0x500bbe 处 push 立即数 0x824e28，该串等于 PlayerControl；0x500bd6 处 call 0x5295f0；0x500bdd 处 mov byte ptr [ebx + 0x1ed], al。请给出这三条指令的地址与原始字节，并判定「PlayerControl 这个键的读取结果被写入 HouseClass +0x1ED 字节」是否成立。
P3. 反证：+0x1ED 是否还有别的来源。请给出全语料中所有对象写站点（排除栈局部 [esp+..] 形态）的地址、字节、宽度、所属函数入口，并判定是否存在第二个 INI 键写 +0x1ED 的证据。
P4. 0x5295f0 的返回值语义：该函数被多少处直接调用？它的最后几条指令如何生成 al（给出 ret 前的字节与指令）？键缺失或读取失败时 al 是 0 还是别的值？请给出你的判据。
P5. 0x500b40 的直接调用点有几个、分别是哪些地址、各在什么上下文（前后 8 条指令里能看出是哪个类或哪个阶段调用）？

## 交付
写 /home/t628/projects/ra2-campaign-forge/_r291a/A_REPORT.md，逐项列出：命题、你算出的值、判据、CONFIRMED / PARTIAL / REFUTED、口径风险。附上你用的脚本 a_probe.py 与输出 a_probe.txt。卡面与产物不使用反引号字符。
