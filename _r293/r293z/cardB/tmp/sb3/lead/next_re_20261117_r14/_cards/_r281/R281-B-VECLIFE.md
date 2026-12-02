# R281-B · 0x884dc0 与 0x884de0 两个登记向量的填充与销毁闭环

## 角色与预算
执行卡，role=exec，预算 80 轮，模型 work/cn:hy4flash-free。纯静态，禁止动态调试。
一次命令输出全部证据，禁止逐条试。只用文本指令表与定点小窗口反汇编，不要整段 .text 开 detail。

## 可用地面真值（主会话实测，直接引用，不要重测）
- 镜像 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe。
- 指令文本表 /home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv，四列 address_hex / bytes_hex / mnemonic / op_str，1394186 行。旧表 _r281_lead/insn.tsv 在 0x530ffd 处解码失步，不要用。
- 四个同构登记向量：0x884d90（元素数组 0x884d94、容量 0x884da4=0xa、计数 0x884da0、标志字节 0x884d9c/0x884d9d、vtable 0x7e1a44→0x7e1a64），0x884da8（数组 0x884dac、容量 0x884dbc、计数 0x884db8），0x884dc0（数组 0x884dc4、数组上限 0x884dc8、容量 0x884dd4=0xa、计数 0x884dd0），0x884de0（数组 0x884de4、容量 0x884df4、计数 0x884df0）。
- 构造与 atexit 注册函数：0x40d340/0x40d380（0x884d90）、0x40d440/0x40d480（0x884da8）、0x40d3c0/0x40d400（0x884dc0）、0x40d4c0/0x40d500（0x884de0）。配对的 atexit 回调会 call 0x7c8b3d 释放元素数组。
- 关机释放段 0x6be5d0..0x6bea00 内含两段带元素析构的循环：0x6be7b3 起（0x884d90 家族，计数 0x884da0），0x6be8b8 起（0x884dc0 家族，计数 0x884dd0）。

## 待回答的问题
1. 0x884dc0 向量的元素由谁 push（用户态唯一写点是否为 0x699d43 的 mov [ecx+eax*4],edi），该站点所在函数的入口与唯一调用者是谁，它处理的文件格式串是什么。
2. 0x884dc0 的元素在关机段 0x6be8c8..0x6be90b 是否逐个走虚析构并做前移压缩；压缩循环的边界条件在计数为 1 时是否正确（重点核对 dec edx 之后再次判 jle 的分支）。
3. 0x884de0 向量的两个 push_back 站点（0x531028 与 0x531153，位于装载器 0x530460 内）分别对应哪个 MIX 名；该向量是否在关机释放段内有元素析构循环（与 0x884d90/0x884dc0 不同）。
4. 0x884d90 与 0x884da8 两个向量的元素析构循环是否存在（或只有 0x884d90 一个），给出结论与站点地址。

## 必须交付的数字
- 0x884dc0 元素写入站点总数，及其所在函数入口地址与函数内 ret 地址。
- 0x6be8b8 到 0x6be90d 之间指令条数，与其中 call [reg] 的条数；并给出计数为 1 与为 2 时循环的行为（用指令逐条走一遍，不得口算）。
- 0x884de0 的 push_back 站点在关机段内对应释放站点（地址或明确写无）。

## 输出与自测
脚本 /home/t628/projects/ra2-campaign-forge/_r281/B_veclife.py，结果 /home/t628/projects/ra2-campaign-forge/_r281/B_veclife.txt，两文件都要落地。
必须带正反控：
- 正控 1：0x884da4、0x884dbc、0x884dd4、0x884df4 四个容量初值必须都等于 0xa（0x40d367/0x40d467/0x40d3e7/0x40d4e7 四条 mov 立即数）。
- 正控 2：0x40d340 与 0x40d380 必须各命中 1 次 atexit 注册或回调（push 立即数 0x40d380 出现在 0x40d342）。
- 反控 1：0x884da0 与 0x884db8 是两个不同地址，不得合并计数。
- 反控 2：0x884d9c/0x884d9d 是字节，不得按 dword 读。

## 最终消息格式
不超过 45 行：逐条结论 + 地址 + 指令原文。不得复述任务描述。
