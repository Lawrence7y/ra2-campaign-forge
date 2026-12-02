# R290 卡 C（跨家族只读审计 · deepseek-v4.1-flash）· 复算本轮三条主结论

## 角色与边界
只读。只允许读文件与跑脚本统计，禁止修改仓库任何文件，禁止派发子代理，禁止追查 harness / server.py / re_guardian.py / re-tool 源码，禁止追查历史轮次取消原因。轮次上限 50，一条命令取全证据，禁止逐条试探。产物只写 /home/t628/projects/ra2-campaign-forge/_r290c/AUDIT_REPORT.md。

## 可用输入
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 指令索引 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv（列：十六进制地址 TAB 字节 TAB 助记符 TAB 操作数）
- PE 辅助 /home/t628/projects/ra2-campaign-forge/_r287b/lib.py（rd / dis / r2o / sec_of / show）
- 主会话复算 /home/t628/projects/ra2-campaign-forge/_r290/m02_final.py 与 m02_final.txt、m03_offsets.py 与 m03_offsets.txt
- 执行卡 A 产物 /home/t628/projects/ra2-campaign-forge/_r290a/（a_probe.py / a_probe.txt / A_REPORT.md）
- 执行卡 B 产物 /home/t628/projects/ra2-campaign-forge/_r290b/（b_probe.py / b_probe.txt / B_REPORT.md）

## 防 OOM 硬红线
禁止对整段 .text 开 md.detail=True 一次性 disasm。一律读 insn.tsv 全语料检索，只对命中地址用 lib.dis(addr, size<=256) 反汇编。审计脚本自带 timeout 300。

## 待审命题（逐条给出你自己算出的值，不要抄）
P1. 0x50c170 是 DynamicVectorClass<HouseClass*> 的按名查索引成员：内部 mov ebp,[0xa8022c] 取 Items、mov edi,[ebp] 取首元素、add edi,0x15ff4 取 HouseClass 名字字段、逐字节比较入参字符串、命中返回 edx（从 0 起 inc）、未命中返回 -1。请复算：两条 ret 地址与各自的 eax 来源、循环步长、名字字段偏移，并判定该命题成立与否。
P2. 0x68ace9 的 dword ptr [0xa83d4c] 写入值来自 [0xa8022c] + idx*4，idx 由 0x50c170 返回，且 idx==-1 时该站点把它改写成 0 再索引。另：0x50c170 全语料共 8 个直接调用点，其中 7 个紧跟 cmp x,-1，唯一不判空的 0x4752ad 把返回值当移位位数（shl edx,cl）而不是数组下标。请复算 8 个调用点的地址、各自紧随的判空指令、以及 -1 是否可能被用作数组索引。
P3. 0xa80228 = DynamicVectorClass<HouseClass*>：ctor 0x4e6ce0 写 vptr 0x7e9ee4（RTTI .?AV?$DynamicVectorClass@PAVHouseClass@@@@）、清零 Items 0xa8022c 与 Count 0xa80238、置 Growth 0xa8023c=0xa；dtor 0x4e6d20 把 vptr 改成 0x7e9f04（RTTI .?AV?$VectorClass@PAVHouseClass@@@@，基类视图）。字段布局：+0 vptr / +4 Items / +8 Capacity / +0xc 与 +0xd 两标志字节 / +0x10 Count / +0x14 Growth。请复算三段 RTTI 名与六个偏移，判定布局是否有误。
P4. 0xa83d4c 全语料只有 4 个 mov dword ptr 写站点：0x52d9de 与 0x685231 写 0（前均有 xor ebx,ebx），0x688109 写 ebp（HouseClass 构造返回值），0x68ace9 写 eax（向量元素）。两个非零写点附近 8 条内分别有 byte +0x1ed=1（0x68810f）与 byte +0x1ec=1 / +0x1ed=1（0x68ad0c / 0x68ad18）。请复算 4 个写站点与 4 条标志位指令的地址与字节，判定是否还有其它形态（如 push 地址后 call 写、inc/dec、xchg）被漏掉。
P5. 0x50b6f0 是三返回谓词：mov eax,[0xa8b238] / test / jne 到「ecx 与 [0xa83d4c] 比较取 sete」；若 [0xa8b238]==0 则读 byte[ecx+0x1ec] 与 byte[ecx+0x1ed]，两者皆 0 返 0 否则返 1。全语料 217 个直接调用点，且该地址从不作为立即数被 mov/push/lea 存储（即不进任何 vtable）。请复算三条 ret 地址、217 这个数字、以及「0 处立即数引用」。
P6. +0x1ec 有 13 个对象写站点且跨至少 5 个类的 RTTI 名（DynamicVectorClass@PAVTagClass、ObjectTypeClass、XSurface、TypeList@PBVVoxelAnimTypeClass、以及无法归属者），因此该偏移是多类复用而非 HouseClass 专属字段；+0x1ed 的 5 个写站点与 +0x1ee 的 8 个写站点全为 byte 宽度。请复算三个偏移的写站点数与类归属，特别复核：你的「所属函数的第一条 RTTI 立即数写」判据是否可能把外层无关函数算进来而误判类名。
P7. 全局 0xa8b238 是游戏模式：30 个 mov 写站点，立即数值集合含 0/3/4/5，117 处 cmp dword ptr [0xa8b238],4，0 处 cmp ...,0。请复算两个计数与值集合。

## 交付
写 /home/t628/projects/ra2-campaign-forge/_r290c/AUDIT_REPORT.md，逐项列出：主会话断言、你算出的值、你的判据、一致/不一致（CONFIRMED / REFUTED / PARTIAL）、以及你认为的口径风险。若你的结果与主会话不一致，直接写不一致，不要迎合。卡面与产物不使用反引号字符。
