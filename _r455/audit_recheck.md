# S455-R455-AUDIT deepseek 跨家族只读复核：H1 地址链 / H2 叶子非构造

角色 auditor，家族 deepseek，model work/cn:deepseek-v4.1-flash。只读复核，未修改任何托管文件（EXE / FACT_INDEX / 门禁 / 四件套均未触碰），仅写本文件。

- 目标：ra2bench/gamemd.exe，PE32，ImageBase 0x400000，size 4825360
- sha256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- .text：VA 0x401000，VirtualSize 0x3df38d，PointerToRawData 0x1000，SizeOfRawData 0x3e0000，尾 0x7e038d
- 内存配额：harness-mem-budget 实测 MAX_SUBAGENTS=4（MemAvailable 1456.5MB），仅本会话单线取证，未派生任何子代理。

## 结论先行

| 项 | 卡A/卡B 原结论 | 复核结果 | 判定 |
|---|---|---|---|
| H1 | 0x7CF7E8 段内 imul 目的寄存器在 lea 中被用作源，构成单基址地址合成链 | imul 目的 ecx 确为 lea 的 base；中间两条指令不改 ecx；eax 基址自 0x7CF7F6 装载后到 lea 之间零改写 | **H1 维持，未被反证** |
| H2 | 叶子 0x7CF7BD 函数体 43 字节内内存写=0，[+0xC] 仅一次 READ，[+0x10] 零访问 | 14 条指令逐字节覆盖 43 字节、无解码空洞、无写内存指令；[eax+0xC] READ×1（0x7CF7D5），[eax+0x10] 访问×0 | **H2 维持，未被反证** |

存的存疑点见文末第 7 节（不影响 H1/H2 判定的定性，但属于口径收敛项）。

## 1. H1 地址链精确解码（反证点 1：imul 目的是否真的进入 lea 源）

反汇编 0x7CF7E8..0x7CF830（含操作数读写属性，W=写，R=读）：

    007cf7e8  55                       push     ebp
    007cf7e9  8bec                     mov      ebp, esp
    007cf7eb  83ec14                   sub      esp, 0x14
    007cf7ee  8b550c                   mov      edx, [ebp+0xc]          edx W
    007cf7f1  8b4d08                   mov      ecx, [ebp+8]            ecx W
    007cf7f4  53                       push     ebx
    007cf7f5  56                       push     esi
    007cf7f6  8b4110                   mov      eax, [ecx+0x10]         eax W | MEM R base=ecx disp=0x10
    007cf7f9  8bf2                     mov      esi, edx                esi W
    007cf7fb  2b710c                   sub      esi, [ecx+0xc]          esi W | MEM R base=ecx disp=0xc
    007cf7fe  8b5afc                   mov      ebx, [edx-4]            ebx W
    007cf801  83c2fc                   add      edx, -4                 edx W
    007cf804  57                       push     edi
    007cf805  c1ee0f                   shr      esi, 0xf                esi W
    007cf808  8bce                     mov      ecx, esi                ecx W
    007cf80a  8b7afc                   mov      edi, [edx-4]            edi W
    007cf80d  69c904020000             imul     ecx, ecx, 0x204         ecx W | ecx R
    007cf813  4b                       dec      ebx                     ebx W（不涉 ecx）
    007cf814  897dfc                   mov      [ebp-4], edi            MEM W base=ebp disp=-4（不涉 ecx）
    007cf817  8d8c0144010000           lea      ecx, [ecx+eax+0x144]    ecx W | MEM R base=ecx idx=eax scale=1 disp=0x144
    007cf81e  895df4                   mov      [ebp-0xc], ebx          MEM W
    007cf821  894df0                   mov      [ebp-0x10], ecx         MEM W
    007cf824  8b0c13                   mov      ecx, [ebx+edx]          ecx W
    007cf827  f6c101                   test     cl, 1
    007cf82a  894df8                   mov      [ebp-8], ecx            MEM W
    007cf82d  757f                     jne      0x7cf8ae

编码字节级独立核验（不依赖 capstone 的助记符解释）：

- 0x7CF80D 处 69 C9 04 02 00 00：opcode 0x69 为 imul r32, r/m32, imm32；ModRM=C9 = mod 11 / reg 001(ecx 目的) / rm 001(ecx 源)；imm32 = 0x00000204。
- 0x7CF817 处 8D 8C 01 44 01 00 00：opcode 0x8D lea；ModRM=8C = mod 10 / reg 001(ecx 目的) / rm 100(SIB)；SIB=01 = scale 0(×1) / index 000(eax) / base 001(ecx)；disp32 = 0x00000144。
- 即 lea 的 base 寄存器与 imul 的目的寄存器同为 X86_REG_ECX，index 为 EAX，scale=1，disp=0x144。卡A 所述链 0x7CF805 → 0x7CF808 → 0x7CF80D → 0x7CF817 成立。
- 中间两条：0x7CF813 dec ebx 只写 EBX；0x7CF814 mov [ebp-4],edi 只写内存、只读 EDI。capstone 报出的写入寄存器集合分别为 {ebx} 与 {}，均不含 ecx。

等价代数式（供复算对照）：
addr = [ [ebp+8] + 0x10 ] + ((([ebp+0xc] - [[ebp+8]+0xc]) >> 15) * 0x204) + 0x144

结论：卡A 的反证条件"lea 实际源寄存器不是 imul 目的"不成立，H1 维持。

## 2. 反证点 2：0x7CF7F6 → 0x7CF817 之间 eax 基址是否有隐含改写

原始字节（0x7CF7F6..0x7CF817，共 33 字节）：
8b4110 8bf2 2b710c 8b5afc 83c2fc 57 c1ee0f 8bce 8b7afc 69c904020000 4b 897dfc

逐条写寄存器统计（capstone detail）：

    addr      bytes             mnemonic+ops              写入寄存器集合
    7cf7f6    8b4110            mov eax,[ecx+0x10]        {eax}
    7cf7f9    8bf2              mov esi,edx               {esi}
    7cf7fb    2b710c            sub esi,[ecx+0xc]         {esi}
    7cf7fe    8b5afc            mov ebx,[edx-4]           {ebx}
    7cf801    83c2fc            add edx,-4                {edx}
    7cf804    57                push edi                  {}
    7cf805    c1ee0f            shr esi,0xf               {esi}
    7cf808    8bce              mov ecx,esi               {ecx}
    7cf80a    8b7afc            mov edi,[edx-4]           {edi}

- eax 在 0x7CF7F6 之后到 0x7CF817 之间零次写入。
- 区间内无 call（字节流 grep 0xE8 结果为 False）、无 pushad(0x60)/popad(0x61)、无 rep/repne 前缀（区间内唯一的 0xF2 是 0x7CF7F9 指令 8B F2 的 ModRM 字节，非指令前缀）、无 lods/stos/movs 串操作。
- 唯一的栈操作是 0x7CF804 push edi（写 [esp-4]）：eax 持有的是对象指针（来自 [ecx+0x10]），与栈帧 [ebp-0x14..) 不在同一区；且 push 只动 esp 与栈内存，不改 eax。
- 控制流旁路检查（防止"从中间跳进来绕过 F6 的装载"）：全 .text 原始扫描 E8/E9/0F8x/EB/7x 分支共 113694 个候选，命中 0x7CF7E9..0x7CF81F 区间的仅 2 个真实指令边界目标，分别是 0x7CF7CF→0x7CF7E5 与 0x7CF7E3→0x7CF7CD，均位于叶子 0x7CF7BD 内部（属卡B 函数体），不构成进入 fnA 中段的入口；其余 5 个原始命中（0x7CF7FC 的 0x71、0x7CF80B 的 0x7A、0x7CF815 的 0x7D、0x7CF82E 的 0x7F、0x7CF860 的 0x7C）经指令边界校验全部为"指令中段字节噪声"，不是真实分支。因此不存在从 0x7CF817 之前进入、跳过 eax 装载的路径。

结论：单基址成立（eax 装载一次、区间内零改写、无旁路入口），H1 维持。

## 3. 反证点 3：叶子 0x7CF7BD 函数体全指令与写内存普查

原始 43 字节（0x7CF7BD..0x7CF7E7，file offset 0x3CF7BD）：
a1948bb700 8d0c80 a1988bb700 8d0c88 3bc1 7314 8b542404 2b500c 81fa00001000 7207 83c014 ebe8 33c0 c3

完整线性解码（14 条，逐字节覆盖，无空洞）：

    007cf7bd  a1948bb700        mov  eax, [0xb78b94]        eax W  | MEM R abs 0xb78b94
    007cf7c2  8d0c80            lea  ecx, [eax+eax*4]       ecx W
    007cf7c5  a1988bb700        mov  eax, [0xb78b98]        eax W  | MEM R abs 0xb78b98
    007cf7ca  8d0c88            lea  ecx, [eax+ecx*4]       ecx W
    007cf7cd  3bc1              cmp  eax, ecx               —（仅读）
    007cf7cf  7314              jae  0x7cf7e5               —（仅读标志）
    007cf7d1  8b542404          mov  edx, [esp+4]           edx W  | MEM R
    007cf7d5  2b500c            sub  edx, [eax+0xc]         edx W  | MEM R base=eax disp=0xc   ← [+0xC] 唯一一次访问
    007cf7d8  81fa00001000      cmp  edx, 0x100000
    007cf7de  7207              jb   0x7cf7e7
    007cf7e0  83c014            add  eax, 0x14              eax W（寄存器自增，非访存）
    007cf7e3  ebe8              jmp  0x7cf7cd
    007cf7e5  33c0              xor  eax, eax
    007cf7e7  c3                ret

- 首 ret 与函数体边界：0x7CF7E7 为 ret（1 字节），函数体长 0x7CF7E7-0x7CF7BD+1 = 0x2B = 43 字节，与卡B 的"43 字节"一致。0x7CF7BC 处的 ret 属前一函数（0x7CF7A8..0x7CF7BC：push 1 / mov [0xb78b8c],eax / mov [0xb78b84],0x10 / pop eax / ret），说明叶子不可能是前函数尾部的自然落入（fallthrough），而是由 E8 直接进入的独立函数。
- 写内存指令数 = 0。capstone detail 统计为 0；并用 8 条指令长度求和独立核对解码无漏字节：5+3+5+3+2+2+4+3+6+2+3+2+2+1 = 43 = 函数体总长，说明不存在被漏解码的字节窗口（若存在漏字节，宽度和必小于 43）。
- 字节级写模式普查（与 capstone 解释无关）：在 43 字节内检索 89400c / 88400c / 894010 / 884010 / c7400c / c74010 / 8900 / 8800 / ff00 / fe00 / 8808 / 8908，全部命中数 = 0。
- [+0xC]：仅 0x7CF7D5 一次 READ（sub edx,[eax+0xc]），无写。
- [+0x10]：整个 43 字节内零访问（无论读或写）；0x7CF7E0 的 0x14 是寄存器自增步长，不是 [eax+0x14] 访存。
- 等价基址别名检查：函数体内除 eax 外没有任何寄存器在本体内建立指向同一记录的地址（ecx 由两次 lea 算出的是"表尾/上界"，只参与 0x7CF7CD cmp，未用作访存基址；edx 来自 [esp+4] 参数后立即被改写），故不存在以等价基址写入 [rec+0xC]/[rec+0x10] 的隐式路径。
- 语义侧写（供定性对照，不影响判定）：叶子是 20 字节记录（步长 0x14）的只读取表函数——上界 = [0xb78b98] + [0xb78b94]*20，条件 arg - rec[0xC] < 0x100000 命中即返回记录指针，否则 xor eax,eax 返回 0。属"查表/取得"型，非构造型。这与卡B 的 H2 定性一致。

结论：反证条件"存在内存写或被漏解码的写内存指令"不成立，H2 维持。

## 4. 反证点 4：三条字节锚 + 叶子入口锚 + E8 直调列表（全镜像命中数 / 错锚数）

检索口径：整个文件 4825360 字节全量字节匹配，命中地址换算为 VA。

| 锚 | 期望 VA | 全镜像命中数 | 命中 VA 列表 | 错锚数 |
|---|---|---|---|---|
| 8b4110 (mov eax,[ecx+0x10]) | 0x7CF7F6 | 61（全部位于 .text，非 .text 为 0） | 0x4085b0,0x409245,0x411630,0x42a460,0x47671b,0x49fb60,0x4a2061,0x4a206e,0x4a20f1,0x4a20fe,0x4a5169,0x4a5297,0x4a5314,0x4bad60,0x4c93e0,0x4c948a,0x4c94bb,0x4c94fb,0x4c9540,0x4c95e0,0x4e25ef,0x507c44,0x507e34,0x508024,0x52b4d0,0x52b600,0x55f6c0,0x58e79d,0x58e7a6,0x5906ee,0x5a01c2,0x5a01cf,0x5a26f0,0x5c0286,0x5c02f0,0x5c0340,0x5c034a,0x626d8b,0x633e60,0x65c4a0,0x67a730,0x67a7c0,0x67a8a0,0x69dc9a,0x6ffb9a,0x724fa0,0x732211,0x73316d,0x746ea0,0x756f02,0x7570ac,0x75752c,0x757b64,0x757dda,0x7585fa,0x7674f1,0x76f607,0x77a700,0x7bedf9,**0x7cf7f6**,0x7cffe2 | 0（期望位 0x7CF7F6 在位；其余 60 处为真实同形指令，非错误锚点） |
| 69c904020000 (imul ecx,ecx,0x204) | 0x7CF80D | 3 | 0x7CF80D, 0x7CFC6A, 0x7CFFED | 0 |
| 8d8c0144010000 (lea ecx,[ecx+eax+0x144]) | 0x7CF817 | 3 | 0x7CF817, 0x7CFC70, 0x7CFFF3 | 0 |
| a1948bb7008d0c80（叶子入口两连） | 0x7CF7BD | 1 | 0x7CF7BD | 0 |

补充口径（必须与卡A 的措辞区分）：

- 6 字节 imul 锚 69C904020000 共 3 处，全部 reg=ecx。若放宽为 69 xx 04 02 00 00（reg 任意），共 4 处：额外一处 0x7CFEEC 为 69 C0 04 02 00 00 = imul eax,eax,0x204（同族同 0x204 步长的兄弟链，目的寄存器不同）。因此"0x204 步长 imul 家族 = 4 处、其中 ecx 目的 = 3 处"，卡A 的单点锚仍然唯一可定位。
- 0x7CFC6A/0x7CFC70 与 0x7CFFED/0x7CFFF3 是两处同构兄弟链（前者 8BCA/33FF 后 imul，后者 shr edx,0xf→mov ecx,edx→imul→相同 lea）。它们不是错锚，反而佐证该 0x204/0x144 合成范式在本模块内反复出现，H1 的链形态属该函数的固定代码型，而非偶合字节。

E8 直调列表（5 字节 rel32 精确计算，target = src+5+rel，逐条校验）：

| 调用点 | 编码 | rel | 目标 |
|---|---|---|---|
| 0x7C93F9 | e8 bf630000 | 0x63BF | 0x7CF7BD（叶子入口） |
| 0x7D0F88 | e8 30e8ffff | 0xFFFFE830 | 0x7CF7BD（叶子入口） |
| 0x7D108A | e8 2ee7ffff | 0xFFFFE72E | 0x7CF7BD（叶子入口） |
| 0x7C9406 | e8 dd630000 | 0x63DD | 0x7CF7E8（卡A 函数入口） |
| 0x7D0FD8 | e8 0be8ffff | 0xFFFFE80B | 0x7CF7E8 |
| 0x7D101C | e8 c7e7ffff | 0xFFFFE7C7 | 0x7CF7E8 |

- 直调叶子入口 0x7CF7BD：3 处；直调卡A 函数入口 0x7CF7E8：3 处。
- 指向 0x7CF7BD / 0x7CF7E8 / 0x7CF7F6 / 0x7CF817 的绝对 dword 指针：0 处（不在指针表/虚表里）。
- 0x7CF805 / 0x7CF7CD / 0x7CF7D5 作为 E8 目标：0 处 —— 即链中段与叶子循环头都不是可从外部进入的独立入口，函数边界成立。

错锚合计：0。

## 5. 反证点 5：imul 6b??04 统计口径 7 vs 8

实测（全文件字节扫描，模式 0x6B + 1 字节 ModRM + imm8=0x04；两套独立实现一致）：

- 全文件命中 = 8；其中 .text 内 = 7；非 .text = 1。
- .text 内 7 处 VA：0x43DDE1, 0x520AC1, 0x5BE1D3, 0x5ECEEC, 0x6E5451, 0x768FB1, 0x784996。
- 非 .text 那 1 处：file offset 0x465980 = VA 0x865980，位于 .data；上下文 16 字节 7c4d0400 6b4f0400 5b510400 可读为 dword 0x0044D7C / 0x0044F6B / 0x00451 5B 形式的跳转表项，命中位置落在 dword 中段（0x6B 4F 04 恰为三个 dword 的中间字节），属数据区字节巧合，非指令。

判定：7 vs 8 的差异完全由统计窗口造成——限定 .text 可执行段 = 7，全镜像原始字节扫描 = 7 加 1 个 .data 假阳性 = 8。两组数字互不矛盾，也与 H1 无关：H1 中的 0x204 乘法使用 opcode 0x69（imm32），根本不在 6B??04 模式内，因此该口径既不支持也不削弱 H1。若要一句话固化口径：imul r,r,4（6B xx 04）在 .text 内 7 处、全文件 8 处（含 .data 中段字节噪声 1 处 0x865980）。

## 6. 可复算的最小命令

单条命令重现本文全部关键数字（只读，无写盘，无进程派生；输出为纯文本摘要）：

    cd /home/t628/projects/ra2-campaign-forge && python3 - <<'PY'
    import pefile,struct,re,hashlib
    from capstone import *
    d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
    S=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
    def fo(a):
        for n,v,vs,p,r in S:
            if v<=a<v+max(vs,r): return p+(a-v)
    def va(o):
        for n,v,vs,p,r in S:
            if p<=o<p+r: return v+(o-p)
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
    print('size',len(d),'sha256',hashlib.sha256(d).hexdigest())
    t=[s for s in S if s[0]=='.text'][0]; tp,trs=t[3],t[4]
    # 1/2: chain operand reality
    for i in md.disasm(d[fo(0x7cf7f6):fo(0x7cf817)],0x7cf7f6):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str,'W=',[i.reg_name(o.reg) for o in i.operands if o.type==1 and o.access&CS_AC_WRITE],
              'MEMbase=',[i.reg_name(o.mem.base)+'/'+i.reg_name(o.mem.index) for o in i.operands if o.type==3])
    # 3: leaf full coverage + mem writes
    lb=d[fo(0x7cf7bd):fo(0x7cf7bd)+43]; n=0; mw=0
    for i in md.disasm(lb,0x7cf7bd):
        n+=len(i.bytes); mw+=any(o.type==3 and o.access&CS_AC_WRITE for o in i.operands); print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    print('leaf decoded_bytes',n,'body_len',43,'memwrite_insns',mw)
    # 4: anchors
    for nm,b in (('8b4110',bytes.fromhex('8b4110')),('69c904020000',bytes.fromhex('69c904020000')),('8d8c0144010000',bytes.fromhex('8d8c0144010000')),('leaf8',bytes.fromhex('a1948bb7008d0c80'))):
        h=[m.start() for m in re.finditer(re.escape(b),d)]
        print(nm,'hits',len(h),[hex(va(o)) for o in h][:8],'...' if len(h)>8 else '')
    for i in range(tp,tp+trs-4):
        if d[i]==0xE8:
            g=va(i)+5+struct.unpack_from('<i',d,i+1)[0]
            if g in (0x7cf7bd,0x7cf7e8): print('E8',hex(va(i)),'->',hex(g))
    # 5: imul census
    a=[m.start() for m in re.finditer(rb'\x6b[\x00-\xff]\x04',d,re.S)]
    print('6b??04 total',len(a),'text',len([o for o in a if tp<=o<tp+trs]),'nontext',[(hex(o),hex(va(o))) for o in a if not tp<=o<tp+trs])
    b=[m.start() for m in re.finditer(rb'\x69[\xc0-\xff]\x04\x02\x00\x00',d,re.S)]
    print('69 xx 04 02 00 00 total',len(b),[hex(va(o)) for o in b])
    PY

预期关键输出（本次实测值，供比对）：leaf decoded_bytes 43 / body_len 43 / memwrite_insns 0；69c904020000 hits 3；8d8c0144010000 hits 3；leaf8 hits 1 [0x7cf7bd]；E8 到 0x7cf7bd 三处 0x7c93f9/0x7d0f88/0x7d108a；E8 到 0x7cf7e8 三处 0x7c9406/0x7d0fd8/0x7d101c；6b??04 total 8 text 7 nontext [0x465980 → 0x865980]；69 xx 04 02 00 00 total 4。

## 7. 仍存疑点（不影响 H1/H2 维持，但需在台账中保留不确定性标记）

1. "单基址"一词的严格含义。复核确认的是"基址指针 eax 只从 [ecx+0x10] 装载一次且到 lea 前零改写"，但合成地址同时依赖第二参数 edx（经 esi 右移 15 位后乘 0x204 作索引）。因此该链准确表述应为"单基址指针 + 由 arg2 派生索引，scale=0x204，disp=0x144"，不应简写为"只依赖单一输入"。若卡A 的 H1 措辞隐含"只依赖单一输入"，则该措辞需修正（属表述级，不是事实级反证）。
2. 0x204 与 0x144 的语义未定。三处同构链（0x7CF80D、0x7CFC6A、0x7CFFED）共存，说明这是记录表的固定布局常量（0x204 字节/行 + 0x144 头偏移），但"0x144 是哪个结构成员偏移、行大小 0x204 对应几列"尚缺独立证据，本次未做结构反推。
3. 叶子读取的两个全局（0xB78B94、0xB78B98）的写入方，本次只用粗糙编码模式做了负向扫描（89 xx* <abs> / C7 05 <abs> 两类）未命中，但该负向结论**不足以证明无人写入**：其他基址寄存器形式的别名写入、以及 .data 段初始化数据（PE 初始映像里 0xB78B98 表指针可能由文件数据直接落地）均未穷举。相邻函数尾 0x7CF7B1 写 0xB78B84=0x10、0x7CFAF8 与 0x7CFC08 写 0xB78B8C，说明该组全局由 0x7CF7A8..0x7CFC20 一带的初始化例程建立，但仍需专门核查方能断言"表内容在读时不变"。此为卡B 未覆盖的边界，H2 的"非构造"不依赖表内容，故不影响 H2。
4. 叶子返回 0（xor eax,eax）与返回记录指针两种返回值并存，0x7CF7E7 单点 ret 同时承担"未命中"返回。若下游对 0 返回值做解引用，则属另一类缺陷，本次未追踪下游（超出本卡范围）。
5. 6B??04 模式扫描为朴素字节匹配，未做指令边界校验；本次仅给出"1 处 .data 假阳性"的上下文证明，未逐个把其余 7 处校验为合法指令起始（对 H1 无影响，故未纳入本轮预算）。

## 8. 合规声明

- 只读：未修改 gamemd.exe（sha256 复核前后一致 73201cc0...fcf67476）、未改 FACT_INDEX、门禁、四件套（R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE 未被触碰），本文件为唯一写入产物。
- 未启动 gamemd.exe；未做整段 .text detail 常驻扫描（.text 全段仅做原始字节 rel32/短跳扫描与逐条 decode，detail=True 只用于 0x7CF700..0x7CF900 与 0x7CFC50..0x7D0004 两个小窗口）；未派生后台进程，无孤儿进程；未使用 pkill -f / kill $(pgrep -f)。
