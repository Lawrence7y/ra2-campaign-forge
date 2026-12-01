R288-A-SLOTIMPL（执行卡 · t628 本机静态逆向 · 80 轮配额）

# 目标
确定 TabClass 命令槽对象（数组基址 0xb0c1c0，元素大小 0x60，共 25 个）的虚表 0x7e8088
在偏移 +0x20 / +0x24 / +0x2c / +0x30 / +0x34 五槽的实现函数入参与副作用，据此回答：
调用方 0x6d04a0 / 0x6d04d0 / 0x6d04f0 三个宿主函数通过 call [eax+0x20] / call [eax+0x34]
究竟让槽对象做了什么，槽的 +0x1c 状态字节被谁读。

# 已知事实（主会话已实测，不要重复推翻，只需引用）
- 槽元素虚表 = 0x7e8088（ShapeButtonClass COL 0x7fffb8，numBase 5）。
  槽值已实测：+0x20=0x5565f0、+0x24=0x4e1480、+0x2c=0x4e1570、
  +0x30=0x4e14c0、+0x34=0x4e1920、+0x38=0x488690。
- TabClass 主视图虚表 = 0x7edfb4；+0x30 槽=0x4f4410、+0x34 槽=0x4f4450、+0x38 槽=0x4f42f0。
- 0x4f4450 = mov eax,[ecx]; push esi; mov esi,[esp+8]; push esi; call [eax+0x2c];
  若 al!=0 则 mov edx,[esi]; mov ecx,esi; call [edx+0x24]; mov [0xa8ef54],eax; al=1; ret 4。
  即该函数把栈上参数（命令槽指针）当 this 调 [edx+0x24]。
- 0x4e1960 = c6411c01c3（mov byte [ecx+0x1c],1; ret），在 .rdata 出现 17 次全在虚表+0x48。

# 必须交付（一条命令内跑完，输出全部证据）
1. 五个实现者完整反汇编（起止地址由本卡自己定界：从入口到首个 ret / ret N，遇到 0xCC 或 nop 填充即止，
   若函数体含前向 jmp 则跟踪到目标再继续，直到控制流终结）：
   0x5565f0、0x4e1480、0x4e1570、0x4e14c0、0x4e1920。
   每个函数给出：起止地址、指令条数、末尾指令形态（ret/ret N/jmp 尾转发目标）。
2. 上述五个函数体内所有 [reg+0x1c] / [reg+0x2c] / [reg+0x2d] / [reg+0x34] / [reg+4] / [reg+8] / [reg+0x24]
   的读写站点（地址 + 指令文本 + 目标字段偏移 + 读还是写 + 基址寄存器来自哪个入参）。
3. 全镜像 0x7e8088 出现次数与每处地址（是否只有 6 处装表指令，有无数据段静态指针）。
4. 全镜像 dword 0x5565f0 / 0x4e1480 / 0x4e1570 / 0x4e14c0 / 0x4e1920 各自出现次数，
   以及每处所在的虚表基址（用「往前回溯到最近一个 MSVC COL：dword[vt-4] 落在 .rdata 且指向
   .?AV 字符串且其 offset 字段==0」的规则判定槽号）。
5. 明确判定：调用 0x6d04f0 循环体 call [edx+0x34]（edx=[esi]=TabClass 虚表，esi=TabClass this）
   时，0x4f4450 收到的栈参数是什么（是槽地址 0xb0c1c0+k*0x60 还是别的），
   以 0x6d05d3 push edi / 0x6d05d6 call 的实参链为证据。
6. 判定 +0x1c 是否有读者：若五个实现者体内 0 处读 +0x1c，则给出「在 25 槽元素类全部 35 个虚函数体内
   扫描 [reg+0x1c] 读写站点」的结果（35 个入口地址 = 0x7e8088 起 35 个 dword）。

# 硬性拒绝
- 禁止把整段 .text 一次性 md.detail=True 反汇编；必须按函数/按 64KB 分块，命中地址单独开 detail。
- 禁止预估任何数字；所有计数必须先实测。
- 禁止修改任何仓库文件，只读 ra2bench/gamemd.exe。
- 禁止反引号出现在本卡与你的回复中。
- 禁止追查 harness / re-tool / re_guardian 源码或历史轮次。

# 输出
把脚本写到 /home/t628/projects/ra2-campaign-forge/_r278/cardA.py，运行输出写到 _r278/cardA.txt。
每个结论行必须以 PASS 或 FAIL 开头，最后一行输出 TOTAL PASS=n FAIL=m。
