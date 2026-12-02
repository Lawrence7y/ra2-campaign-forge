# R286-B-SLOT8EXEC · 0x533f50 按名执行链：调用者 0x7779aa 消息语义与两个静态命令名

## 目标
静态测出 0x533f50（按名字查命令对象并调槽 8）的调用者 0x7779aa 所属窗口过程/消息处理函数的完整体与消息语义，以及 0x82767c / 0x82764c 这两个静态命令名的确切内容与它们对应到哪个命令类。禁止动态，禁止启动 gamemd.exe。

## 已确认前提（主会话本轮实测，可直接使用，不要重复验证）
1. 镜像 ra2bench/gamemd.exe，ImageBase 0x400000。段 .text RVA 0x1000 size 0x3df38d（VA = 0x400000 + RVA）。
2. 0x533f50 完整体（0x533f50..0x533fc3）：读 [0x87f668] 计数，循环 i<count，取 ecx=[0x87f65c + i*4]，call [edx+4]（槽 1 = INI 键串），与 esi=ebp（传入的名字串）做内联 strcmp，命中后 push 0 再 call [edx+0x20]（槽 8 = Execute）并返回。全镜像只有 1 个直接调用者：0x7779aa。
3. 0x7779aa 上下文已实测：0x777985 处 cmp byte [0xb73561], bl；0x777991 mov byte [0xb73561], 1（重入标志）；0x77798d mov ecx,[esp+0x1c]；0x777998 shr ecx,0x10；0x77799b test cx,cx；0x77799e mov ecx,0x82767c；0x7779a3 jl 0x7779aa；0x7779a5 mov ecx,0x82764c；0x7779aa call 0x533f50；0x7779af mov byte [0xb73561], bl（清重入标志）。
4. 消息 id 分支：0x77795a mov ecx,eax; sub ecx,0x20a; je 0x777985（即 msg==0x20a 走这条）；0x777964 sub ecx,0xc; jne 0x7779b9（即 msg==0x216 走另一分支）。函数以 ret 0x10 结尾，说明是 4 参数窗口消息处理函数。

## 具体任务
1. 用分支可达性 walk 定出包含 0x7779aa 的完整函数体（起点向前找 SEH 三连 push -1 或最近的函数入口填充边界；终点按所有 ret 与后续函数入口切割，注意不能停在第一个 ret）。输出函数起止地址与总指令数。
2. 读出 0x82767c 与 0x82764c 两处的字符串内容（读到 0x00 为止，给出原始字节十六进制与可打印 ASCII），并给出这两个地址的 dword 立即数在全镜像的其它引用点。
3. 判定消息语义链条：该函数的 4 个参数从哪来、msg 参数是 esp+什么偏移、msg==0x20a 与 0x216 分别做什么（给出两分支完整指令）。
4. 判定 0x777998 的 shr ecx,0x10 与随后的 test cx,cx / jl 取的是什么：原值是哪个参数（给出该参数相对 esp 的偏移与在函数入口的 push 顺序），符号位来自哪里。这是"选 0x82767c 还是 0x82764c"的唯一判据。
5. 判定重入标志 0xb73561 的全镜像读写点（所有出现地址），说明它的语义边界。
6. 用已知的 46 类槽 1 键串集合（例如 InfantryTab 来自 0x535ea0 返回 0x827048、TeamCreate_%d 来自 0x535c20 写 0xa8f5b4 等）反查：0x82767c 与 0x82764c 是否在 46 条键串之内，若不在则判定它们是什么（节名/命令名/其它）。做法：把 46 条键串地址都取出来比对，给出比对逻辑与结果。
7. 反控：
   - 正控：0x533f50 函数体必须被完整切出，且必须含 0x533f6d 的 call [edx+4] 与 0x533fbc 的 call [edx+0x20] 两处间接调用。
   - 正控：0x7779aa 前后必须同时扫到 0x777985、0x777991、0x7779a5、0x7779af 四处的具体指令。
   - 反控：函数边界若把紧邻的下一个函数（其入口以 push 立即数或 SEH 三连开始）吞进来，必须报告并修正。

## 输出与交付
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r286/B_slot8exec.py，输出 _r286/B_slot8exec.txt
- 一条命令完成：cd /home/t628/projects/ra2-campaign-forge && timeout 600 python3 _r286/B_slot8exec.py > _r286/B_slot8exec.txt 2>&1
- 脚本末尾打印 PASS/FAIL 汇总行，正反控全 PASS 才算交付。
- 内存纪律：只用 disasm_lite 建指令表，命中地址再单点 detail；带 timeout。
- 不得修改 _r286/ 以外的任何文件。

## 交付格式
最终回答给出：脚本与 txt 路径、0x7779aa 所属函数起止与指令数、两个静态串的内容与引用点、msg 双分支完整指令、shr/tc 判据来源、0xb73561 读写点、46 键串比对结果、PASS/FAIL 汇总。
