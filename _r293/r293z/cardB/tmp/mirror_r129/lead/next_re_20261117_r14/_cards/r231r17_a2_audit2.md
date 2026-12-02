# R231R17 A2 跨家族只读审计卡（续，只审 C5..C10，deepseek 只读）

工作目录：/home/t628/projects/ra2-campaign-forge
只读：禁止修改或新建仓库任何文件。禁止启动 gamemd.exe。禁止联网。禁止追查 harness/server.py/re_guardian.py/re-tool 源码。
本卡是上一张审计卡的续卡，只审 6 条，务必在 3500 字符内答完。

## 工具（复用，不要重写 PE 解析）
python3 + capstone + pefile。sys.path.insert(0,'_r231_r17')；import lib_r231 as L
L.bytes_at(va,n) / L.dword / L.u16 / L.u8 / L.sec_of / L.off_of / L.cfg / L.extent / L.insn_at / L.fmt / L.TEXT_VA0 / L.TEXT_VA1
一次性 D 函数：D(){ python3 -c "import sys;sys.path.insert(0,'_r231_r17');import lib_r231 as L;[print(L.fmt(i)) for i in L.extent(int(sys.argv[1],16))[3]]" $1; }
防 OOM：禁止整段 .text 开 detail=True。命令带 timeout。

## 待核 6 条（逐条 TRUE / PARTIAL / FALSE + 实测数字）
C5. 静态表臂把表项 +0x04 起 12 字节用 3 条 movsd 拷到 0xb78850：0x7d35ab lea esi,[esi+0x87c95c]（= 表项基址 + 4）、0x7d35b1 mov edi,0xb78850、0x7d35b6/0x7d35b7/0x7d35be 三条 a5。
    并核：.text 内 0xb78850 的 imm32 出现数为 3，且 0xb78852 / 0xb78854 / 0xb78856 / 0xb78858 / 0xb7885a 各为 0。

C6. mbctype 表 0xb78960 共 257 字节（rep stosd 0x40 + stosb 1），基址 0xb78960 的 imm32 出现数为 3（0x7d34f0 / 0x7d3540 / 0x7d36b2，全是 mov edi,0xb78960）。
    位表在 0xb78961：imm32 出现数 19，其中 or 形态 7 处、test 形态 12 处；0xb78961 起偏移 +1..+0xff 共 255 个地址的 imm32 出现数全为 0。
    请验证这 5 个数（3 / 19 / 7 / 12 / 0）。

C7. 0x7d3679 是「代码页 -> 默认 LCID」五臂：sub eax,0x3a4 后依次 sub 4 / sub 0xd / dec，命中返 0x411 / 0x804 / 0x412 / 0x404，未命中 xor eax,eax 返 0。
    请打印 19 条全文并指出五条 mov eax,imm32 各在哪、四个 je 各跳哪、失败臂地址。

C8. 0x7d385a 是 5 条指令的访问器：mov eax,[0xb7885c] → neg eax → sbb eax,eax → and eax,[0xb78840] → ret。
    请用 0 / 1 / 0x1234 三个值分别代入说明它等价于「DBCS 未使能返 0，使能返当前代码页」，并确认体内无 call、无栈帧。

C9. 0x7d9729（CFG 117 / 唯一 ret 0x7d9871）是 GetStringType 包装器：状态字 0xb78568 三态，写点 0x7d9793；首次调用先试 GetStringTypeW（IAT 0x7e1320）再试 GetStringTypeA（IAT 0x7e131c）；
    宽路直转 W，ANSI 路经 0x7ca650 分配宽缓冲 + 二次 W 调用；SEH 注册 0x7d9733 push 0x7cc1d4。
    请验证：0x7e1320 与 0x7e131c 各被调用 2 次、0xb78568 的写点只有 0x7d9793、形参最大位移是 [ebp+0x20]（7 个 dword 实参）。

C10. 负控（各给实测值）：
   N1 0x87c948..0x87c94f 应全 0。
   N2 0x87c958 的 imm32 出现数应为 1，位于 0x7d34bb，其真实指令起点应是 0x7d34ba（mov eax,0x87c958）。
   N3 0x7d3482 在 0x7d3537..0x7d35bf 区间内不得出现对 [0x7e12d4] 的 call。
   N4 0x7d36d5 体内对 [0x7e12d4] 的 call 恰 1 次（0x7d36e9）；对 0x7d10c2 的 E8 恰 2 次（0x7d3793/0x7d37bb）。
   N5 0x7d34c7 的 cmp 上界 0x87ca48 应恰好等于 0x87c958 + 5*0x30。

## 交付
逐条 C5..C10：判定 + 实测数字 + 一句话理由。最后一行 TOTAL TRUE=<n> PARTIAL=<n> FALSE=<n> UNKNOWN=<n>。
