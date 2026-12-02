# R289-A-21CPTR：独立核验 TechnoClass+0x21c 是否为对象指针

## 目标（只看字节，不许猜测）

已有两个互相冲突的说法：
- R288 结论：偏移 +0x21c 的 10 个写站点里零处出现容器元素地址或 new 返回指针，判为标量。
- R289 主会话线索：热键命令 CreateTeam 0x731060 里 0x731083 mov ecx,dword ptr [esi + 0x21c] 之后 0x73108d 读 [ecx+0x1ed]，0x731095 call 0x50b6f0（该函数体内无条件读 [ecx+0x1ec] 与 [ecx+0x1ed]），而 esi 来自 0x731072 mov eax,[0xa8ec7c] / 0x731077 mov esi,[eax+edi*4]，0xa8ec78 的 RTTI 是 DynamicVectorClass<TechnoClass*>。

你要独立回答：偏移 +0x21c 在 TechnoClass 这一族里到底是标量还是对象指针？全镜像里有没有任何一处把 [obj+0x21c] 读进寄存器后直接用该寄存器做内存基址或做虚调用？

## 环境

- 工作目录 /home/t628/projects/ra2-campaign-forge
- 文件 ra2bench/gamemd.exe（ImageBase 0x400000，文件长 4825360）
- 可用 python3 + capstone + pefile；可复用 _r287b/lib.py 的 rd/dis/r2o/sec_of（先用 python3 -c 校验它能 import）
- 已有指令语料 _r281_lead/insn.tsv（TSV 四列：地址 十六进制字节 助记符 操作数，地址是 8 位十六进制，字节列无分隔）
- 内存红线：严禁对整段 .text 开 detail=True 一次性 disasm；只能流式读 TSV 或 <=64KB 分块；脚本必须带 timeout

## 必须完成的取证（一条命令输出全部结果也可以，但每项都要给出地址与字节）

1. 统计全镜像中操作数里出现 + 0x21c] 的行数；按「写（目的为内存）/读进寄存器/比较」三分类，给出各类计数与全部写站点的地址加 6 字节。
2. 对每个「读进寄存器」的站点，向后看 8 条指令：判断该寄存器有没有被当作内存基址（形如 [reg]、[reg+...]、[reg*4]）或作为 ecx 传给 0x50b6f0。给出「直接解引用」与「传给 0x50b6f0」两类站点计数，并各列出至少 12 个站点地址加后续 3 条指令。
3. 0x50b6f0 全体反汇编（到第一个 ret 为止）：写出它对 ecx 的第 1 条解引用指令地址与字节，并说明入口处有没有 test ecx,ecx 之类的空指针守卫。
4. 在 0x731060 函数体内逐字节确认 0x731072 / 0x731077 / 0x731083 / 0x73108d / 0x731095 / 0x73109a 这 6 条指令；再用 0xa8ec78 的 vptr 0x7e17ac 走 RTTI（vptr-4 取 COL，COL+0xc 取 TypeDescriptor，TD+8 取名字）验证元素类型是不是 TechnoClass。
5. 反控：找一个确定是标量的同偏移用例（提示：0x669a54 所在函数，附近有 0x7514d0 与字符串 ChronoInSound 0x83a9a4、ChronoOutSound 0x83a994、BombTickingSound 0x83a980）。给出该函数里写 +0x21c 的值来自哪条指令（比如 0x7514d0 的返回值），并证明这条链里 ecx 没有被当作内存基址。

## 交付

把脚本写到 _r289/cardA2.py，输出写到 _r289/cardA2.txt，最后在回复里给一张表：结论项 / 地址 / 字节 / 判定。若证据与上面任何一种说法都不符，直接说哪一条被推翻，不要迁就。
