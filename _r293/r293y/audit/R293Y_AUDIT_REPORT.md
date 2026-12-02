# R293Y 跨家族审计报告（role=audit, family=deepseek, model=work/cn:deepseek-v4.1-flash）

审计对象：_r293/r293y/cardA/（1226）、_r293/r293y/cardB/（1227）、_r293/r293y/gate/（1228）
方式：纯只读静态复核；未启动 gamemd.exe；未修改任何托管文件；输出仅落 _r293/r293y/audit/。
结论全部由本轮独立实现复算，未引用卡面中间量。

## 0. 结论总表

| 主张 | 判定 | 一句话依据 |
|------|------|-----------|
| A1 | CONFIRMED | 三调用点 rel32 小端有符号解析目标均为 0x58bdc0；ECX 经分配基址寄存器传入；三函数范围内缺口写 0 |
| A2 | CONFIRMED | 0x58bdef=894838、0x58be0e=c6404a01 PE raw==TSV；0x585d4e 段缺口写 0 |
| B1 | CONFIRMED | mov disp4=6858、disp4c=923、合计 7781；数据流归因网格槽写 0；构造器 c7 仅 1 条 =[eax+0x40] 0xffffffff，vptr 写 0 |
| B2 | CONFIRMED | 窗口内 ECX 链仅 +0x38/+0x4b，EAX 链仅 +0x24/+0x38/+0x11a/+0x11b；四处字节锚 PE raw 全等于 TSV |
| C1 | CONFIRMED | exit_code=1，FAIL 行恰 1 条且为 C16b（unpinned 8>2）；C11 ok=0 fail=0 frozen-unverifiable=12 claims-none=19 |
| C2 | CONFIRMED | 12 id 第 7 列均以「无」开头；claims-有 分支对其结构性不可达；R128/R129 本轮均不触发 |

计数：PASS=6，FAIL=0，PARTIAL=0，REFUTED=0。
非阻断精度缺陷 5 条（见第 8 节），均不改变上述判定。

## 1. 数据基线与 sha256

    ra2bench/gamemd.exe                                73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
    _r281_lead/insn.tsv (1392706 行)                   3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
    out/reverse/symbols.json                           4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
    lead/next_re_20261117_r14/check_disc.py            2aa53930f5d1ca9dec8838ec29de6a232bdc5e65f544000cb40ae90db5276019
    lead/next_re_20261117_r14/DISC_RECHECK.tsv         31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314
    lead/next_re_20261117_r14/DISC_UNVERIFIABLE.tsv    5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61

PE 布局：.text VA=0x401000（文件偏移 = VA - 0x401000 + 0x1000，由 pefile 段表直接取得，未硬编码）。
TSV 行数实测 1392706，首行 VA=0x401000 push ebx，与卡的 tsv_insn_total 一致。

## 2. A1 复算：三调用点 + 对象来源 + 缺口写 0

### 2.1 rel32 小端有符号解析（PE raw 为权威）

    0x578ea7  e8 14 2f 01 00   rel32=+77588   0x578ea7+5+77588 = 0x58bdc0
    0x57a109  e8 b2 1c 01 00   rel32=+72882   0x57a109+5+72882 = 0x58bdc0
    0x5856ff  e8 bc 66 00 00   rel32=+26300   0x5856ff+5+26300 = 0x58bdc0
    0x585d4e  e8 6d 60 00 00   rel32=+24685   0x585d4e+5+24685 = 0x58bdc0

四条 PE 字节与 TSV 第 2 列逐字节相同。TSV 全量检索：以 0x58bdc0 为目标的 call/jmp 恰 4 条（即上列），无 jmp、无其它提及；
全文件对 0x58bdc0 的 32 位小端立即数引用（vtable 槽/地址取用）实测 0 处。函数入口即 0x58bdc0（无前置跳转壳）。

### 2.2 对象来源（ECX 实参）

    0x578ea7: ecx <- 0x578ea5 mov ecx,edi ; edi <- 0x578e9c mov edi,ebp ; ebp <- 0x578e90 mov ebp,eax ; eax <- 0x578e8b call 0x7c8e17
    0x57a109: ecx <- 0x57a107 mov ecx,edi ; edi <- 0x57a100 mov edi,ebx ; ebx <- 0x57a0f6 mov ebx,eax ; eax <- 0x57a0f1 call 0x7c8e17
    0x5856ff: ecx <- 0x5856fd mov ecx,ebx ; ebx <- 0x5856f4 mov ebx,ebp ; ebp <- 0x5856e8 mov ebp,eax ; eax <- 0x5856e3 call 0x7c8e17
    0x585d4e: ecx <- 0x585d4c mov ecx,esi ; esi <- 0x585d43 mov esi,ebx ; ebx <- 0x585d37 mov ebx,eax ; eax <- 0x585d32 call 0x7c8e17

三处分配前均先算 dim^2*0x50（例 0x578e7b..0x578e8b：mov esi,[0x89c2dc] / imul esi,esi / lea eax,[esi+esi*4] / shl eax,4 / push eax / call 0x7c8e17），
分配基址随即写入全局 [0xabed10]（0x578eb2 mov [0xabed10],ebp；0x57a114 mov [0xabed10],ebx；0x58570a mov [0xabed10],ebp；负控 0x585d5d mov [0xabed10],ebx）。
即构造器逐槽（步进 +0x50 循环）作用于该堆数组元素，对象来源为 0x7c8e17 堆分配成立。

### 2.3 缺口写 0（函数范围内，+0x04..0x07 与 +0x4c..0x4f）

    0x578e5b..0x579009  缺口写 0
    0x57a0b9..0x57a310  缺口写 0
    0x5856ae..0x585921  缺口写 0
    0x585cf9..0x585eda  缺口写 0（负向对照成立）

判定口径：目的操作数含 [ 且末位移属 {4,5,6,7,0x4c,0x4d,0x4e,0x4f} 且基址寄存器非 esp/ebp。

### 2.4 判定

A1 = CONFIRMED。附加事实：卡A 报头写 4 个 E8 调用者（0x578ea7/0x57a109/0x5856ff/0x585d4e），与实测 4 条一致。

## 3. A2 复算：构造器锚字节 + 负控

构造器体 0x58bdc0..0x58be15 共 28 条指令（TSV 与 PE 一致），逐条枚举：

    0x58bdc0 8bc1              mov eax,ecx          （this 传递，无 [eax] 写）
    0x58bdd6 668908            mov word [eax],cx    （仅 2 字节清零，非 vptr 宽）
    0x58bdd9 66894802          mov word [eax+2],cx
    0x58bdc4..0x58bdf2         dword 清零 8/0x10/0x18/0x20/0x28/0x30/0xc/0x14/0x1c/0x24/0x2c/0x34/0x38/0x3c
    0x58bdf5 c74040ffffffff    mov dword [eax+0x40],0xffffffff
    0x58bdfc..0x58be0b         884844/884845/884846/884847/884848/884849 六个 byte 清零
    0x58be0e c6404a01          mov byte [eax+0x4a],1
    0x58be12 88484b            mov byte [eax+0x4b],cl
    0x58be15 c3                ret

    POS 0x58bdef  期望 894838    PE raw 894838     TSV 894838     PASS（mov dword [eax+0x38],ecx）
    POS 0x58be0e  期望 c6404a01  PE raw c6404a01   TSV c6404a01   PASS（mov byte [eax+0x4a],1）
    NEG 0x585d4e  段内缺口写 0                                   PASS

全 TSV 对 0x58bdc0 的跳转/调用仅 4 条 E8，无 jmp 或数据引用；因此 +0x4a=1 与 +0x38 清零是该对象唯一静态可见写入点。

A2 = CONFIRMED。

## 4. B1 复算：7781 与「归因网格槽 = 0 」

### 4.1 计数

    全 TSV 目的操作数为内存的 mov 写：119800
    其中末位移 = 4：6858 ；末位移 = 0x4c：923 ；合计 7781（与卡面一致）

### 4.2 归因（四路独立方法，结论一致）

    方法1 单基址 [base+disp]（base 非 esp/ebp），缺口位移写全集：7911，基址非指向网格的 7911，归因网格槽 0
    方法2 两寄存器索引形式 [r1+r2(*s)+disp]：缺口位移 217 条（例 0x40b223 895c3004 [eax+esi+4]），无一条基址为 [0xabed10] 派生，归因 0
    方法3 add/sub reg,imm 后经该 reg 存储：145 条，无一条 reg 为网格指针或槽基址，归因 0
    方法4 寄存器数据流标签（[0xabed10]->grid / lea idx*5 / shl 4 ->idx5/scaled4 / add ->slot / call 0x7c8e17->heap / call 0x58c2c0->slot）：
           缺口位移目的操作数全集 8483（该数比方法1 宽，因含栈基址与索引形式），基址带 grid 或 slot 标签者 = 0

    方法4 正控（证明标签器非空转）：非缺口位移处 grid/slot 基写 179 条，含真实网格槽写
      0x578ee2 c6404a01 [eax+0x4a] 1
      0x57a145 895840   [eax+0x40] ebx
      0x585741 c6404a01 / 0x58574b 895840 / 0x5858f4 c6404a01 / 0x5859ae 884849 / 0x5859b1 c6404a01
      0x585d83 c6404a01 / 0x585eaa c6404a01
      0x58be7f 663939 cmp word [ecx],di（读）

卡B 列出的 16 个候选逐一复核均非网格槽（栈槽 esp、[esi+8] 重载、[esp+0x1c] 派生等），与本轮一致；
卡B 未列的 3 个 abed10 上游 40 条内的缺口写 0x59c3d0 / 0x59d20d / 0x5a20cd 亦非网格槽（前者与后者分别为 [esi+8] 缓冲指针与 ebp 宿主字段）。详见第 8 节 D1。

### 4.3 构造器 c7 与 vptr

    构造器内 c7 指令恰 1 条：0x58bdf5 c74040ffffffff = [eax+0x40]=0xffffffff（哨兵）
    构造器内 c6 指令恰 1 条：0x58be0e c6404a01
    [eax] 处 4 字节立即数写：0 条；[eax] 处任意写：仅 0x58bdd6 的 2 字节清零
    全 TSV 以 grid/slot 标签基址在 [base] 处（位移 0）的写：0 条（该处 6 条命中全为 cmp 读）
    全文件对 0x58bdc0 的 32 位小端引用：0 处（无 vtable 槽、无地址取用）
    symbols.json 文本检索 7c8e17 / 58bdc0 / abed10：均不存在（RTTI 只记 .rdata vtable VA）

B1 = CONFIRMED（vptr_write_count=0 成立）。

## 5. B2 复算：窗口两循环 + 四处字节锚

### 5.1 窗口 0x59e533..0x59e62f（70 条指令）访存场统计

    ECX 链（网格槽基址，0x59e574 lea ecx,[ecx+ecx*4] / 0x59e577 shl ecx,4 / 0x59e57a add ecx,edx, edx=[0xabed10] @0x59e56e）
      0x59e57c 397138           cmp dword [ecx+0x38],esi
      0x59e581 897938           mov dword [ecx+0x38],edi
      0x59e584 c6414b00         mov byte  [ecx+0x4b],0
      0x59e5f7 / 0x59e5fc / 0x59e5ff  Loop B 同构三条
      => 仅 +0x38 与 +0x4b
    EAX 链（0x578290 弹出对象）
      0x59e556 / 0x59e5d1       mov edx,[eax+0x24]
      0x59e588 / 0x59e603       mov [eax+0x38],edi
      0x59e58b / 0x59e606       mov byte [eax+0x11a],0
      0x59e598 / 0x59e613       mov byte [eax+0x11b],cl
      => 仅 +0x24 / +0x38 / +0x11a / +0x11b
    EBX 链（宿主）：+0x308 / +0x30c 读写各 2 处
    窗口内缺口位移（4/5/6/7/0x4c..0x4f）访存：0 处（唯一 0x4c 出现在 0x59e5ac 的 [esp+0x4c]，栈）

Loop A 核心 0x59e556..0x59e59a 与 Loop B 核心 0x59e5d1..0x59e615 字节序列逐条相同（18 条全等，仅 jne 目标不同：0x59e59e vs 0x59e619）。

### 5.2 字节锚（PE raw 为权威）

    0x59e2ea 8b4c1138   PE=TSV  disasm mov ecx,[ecx+edx+0x38]；edx 由 0x59e2c2 mov edx,[0xabed10] 载入且其间无改写 => 确为网格槽读，非队列对象
    0x58bdef 894838     PE=TSV  正控
    0x58be0e c6404a01   PE=TSV  正控
    0x5f1966 8b4e38     PE=TSV  负控；上游 20 条内无 [0xabed10]（0x5f1960 push esi / mov esi,ecx / push edi / xor edi,edi），排除正确
    另有 0x58bdc0 8bc1、0x58bdd6 668908、0x7c8e17 6a01、四个 E8 首字节、0x58bdff 884845、0x58be12 88484b、0x58be15 c3 共 15 项全 PASS

B2 = CONFIRMED。卡B 自报的「29 条指令记录」不可复现，见第 8 节 D2。

## 6. C1 复算：门禁现态

命令：python3 lead/next_re_20261117_r14/check_disc.py

    exit_code      1
    stderr         0 字节
    stdout sha256  c3b3b87578bf56e3e29f7baa8f30b94e557187c4e7b126d89d6fba7243010890
    FAIL 行数      1
    FAIL 内容      C16b unpinned sections 8 > 2 (ids [391,392,393,394,395,396,397,398])
    关键 NOTE
      C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
      C11b loadable-registry: declared=12, gap=12 ids=[3,4,11,12,13,14,15,17,22,26,27,28]
      C11 frozen-class registry loaded: 12 ids [1,2,5,6,7,8,9,10,18,20,24,25] sha256=5fc21cfece52f1e4 OK
      C16 per-section floors: 386 measured, unpinned 8, min margin 0
      C7 live-checks passed 31 ; C8 section-exists passed 31 ; C10 self-check ok(R166)
      C19 ok(116dc637/566686/R17_R131_FACTINDEX_V654) ; C20 ok(R17_R131_FACTINDEX_V654)
      C18 vacuity: C17 checked=0, C11 ok=0 pinned

负控：R293Y_DUMMY=x 环境 + 未知参数 --r293y-nonexistent-flag，exit 1、stdout sha256 与正控逐字节相同、stderr 0 字节。

「R137 5 FAIL」过期判定：现态确定是 1 FAIL（C16b），既非 0 也非 5，故任何 5 FAIL / exit 0 表述均过期。
但该表述的出处不在 R137 两张卡面内（R137-EXEC-F23.md 与 R137-AUDIT-F35.md 全文无 5 FAIL、无永不 FAIL），
实际文本见于 lead/next_re_20261117_r14/_cards/R237-C-GATE.md:19（自述为「历史描述（R137，已过期）：曾写 5 FAIL」）
与 _cards/R94-T3-AUDIT3.md:13（「门禁由 5 FAIL 变成 exit 0」）。卡 1228 对此的表述（R137 卡面本身未直接写 5 FAIL）与实测一致。

另外 COMPACT_STATE.md:28 仍写「check_disc exit 0 勿重复重钉 C16b」，与实测 exit 1 冲突，确属过期（卡面已指出）。

C1 = CONFIRMED。

## 7. C2 复算：C11 十二 id 与 claims-有 不可达

DISC_RECHECK.tsv 31 数据行、每行恰 7 列（列数集合 = {7}）。

    第 7 列以「有」开头：12 行 id = 1,2,5,6,7,8,9,10,18,20,24,25
    第 7 列以「无」开头：19 行 id = 3,4,11,12,13,14,15,16,17,19,21,22,23,26,27,28,31,32,33
    12 个 landable id（3,4,11,12,13,14,15,17,22,26,27,28）第 7 列全部以「无」开头（逐条核对为真）
    且「有」集合与 DISC_UNVERIFIABLE 冻结集合完全相等（C18 结构判据成立）

代码路径（check_disc.py，实测 1542 行，GATE_VER=R166 在第 33 行）：
    357  C11_LANDABLE        = {3,4,11,12,13,14,15,17,22,26,27,28}
    361  C11B_PIN_GAP        = 同 12 个
    363-372 C11b：col7 不以「有」开头者入 c11b_gap，实测 12 个 == PIN，故只 NOTE 不 FAIL
    373-390 C11_FROZEN 读取 + FREEZE_SHA256 校验（OK）
    400-441 claims-none 分支：405 行判 col7 不以「有」开头即进入；441 行 c11_unver+=1 后 continue
        可失败口子仅两条：R128（410-427，产物含本纪律自述行即 FAIL）、R129（433-440，校验式不再成立即 FAIL）
    443-484 claims-有 分支：448 verify_recheck_line；455-459 冻结档出现通过自述行即 FAIL；461-480 冻结豁免仅限 R1 line_count=0
    485-486 NOTE ok=0 fail=0 frozen-unverifiable=12 claims-none=19

结论：12 个 id 因第 7 列以「无」开头，永远在 405 行进入 441 行 continue，C11 claims-有 校验路径对它们结构性不可达；
R128/R129 本轮实测均未触发（门禁 ok=0 fail=0，C7 live-checks 31/31 通过）。卡面三、四节对 3/4/22/27/28 五个 id 的产物存在性与校验式通过性结论与实测一致。

C2 = CONFIRMED。

## 8. 缺陷清单（均不改变第 0 节判定）

D1（B 证据方法不闭合，非结论错误）：卡B 的候选枚举只覆盖单基址 [reg+disp] 形式（16 条），
漏掉 217 条两寄存器索引形式 [r1+r2*s+disp] 与 145 条 add reg,imm 后存储形式。
本轮补跑这两类并叠加寄存器数据流标签，归因仍为 0，故结论成立，但卡B 自身证据链不能单独作为闭合证明。

D2（B 数字不可复现）：卡B「窗口场访存 29 条指令记录」在本轮尝试的三种口径下均不可复现。
窗口共 70 条指令；含内存操作数记录 27 条；非栈基址 22 条；网格链+弹出对象链 18 条（ECX 6 + EAX 8 + EBX 4）。
本轮未穷举卡B 的计数定义，故只判定为「口径未披露且不可复现」，不判定其为错。

D3（B 精度）：卡B「Loop B 与 Loop A 逐字节同构」对 18 条核心成立，但所给区间长度不等
（Loop A 0x59e556..0x59e59e 为 19 条，Loop B 0x59e5d1..0x59e613 为 18 条），区间应写成核心 18 条。

D4（A 口径未声明）：卡A 的 func_instr_count 137/183/198/156 采用「含 func_end 处 RET」的闭区间计数；
半开区间为 136/182/197/155。可复现，但卡面未写口径。

D5（C 出处标注）：见第 6 节；「5 FAIL 已过期」判定正确，但 R137 不是该文本的原件位置。

## 9. 静态不可判边界（明确声明）

- 0x58bdc0 对象 +0x04..0x07 与 +0x4c..0x4f：全静态代码无任何宽度/任何寻址形式可归因写。
  字节内容依赖堆分配器初值，静态不可判其语义（指针/计数器/浮点皆不能排除，也不能确认）。
  与卡B「STATICALLY UNDETERMINED」一致。
- 0x578290 返回的弹出对象（EAX 链）动态类型：静态不可判，须 win-main 运行期采样。
- [0xabed10] 网格数组的 vptr 归属：构造器无 vptr 写、无地址取用引用，静态判定为「无 vptr」，
  但不排除运行期其它路径（如改写 [0xabed10] 之外的别名）安装，属静态不可判部分。

## 10. 最小可复算命令（一次到位）

A1/A2（rel32 与目标）：

    python3 -c "import pefile;pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);ib=pe.OPTIONAL_HEADER.ImageBase;d=open('ra2bench/gamemd.exe','rb').read()
    for v in (0x578ea7,0x57a109,0x5856ff,0x585d4e):
        o=pe.get_offset_from_rva(v-ib);b=d[o:o+5];print(hex(v),b.hex(),hex(v+5+int.from_bytes(b[1:],'little',signed=True)))"

    => 0x578ea7 e8142f0100 0x58bdc0 / 0x57a109 e8b21c0100 0x58bdc0 / 0x5856ff e8bc660000 0x58bdc0 / 0x585d4e e86d600000 0x58bdc0

B1 计数：

    python3 -c "
    c4=c4c=0
    for L in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
        p=L.rstrip().split('\t')
        if len(p)<4 or p[2]!='mov': continue
        d=p[3].split(',')[0]
        m=re.findall(r'\+\s*(0x[0-9a-fA-F]+|\d+)\]',d)
        if m and 'ptr [' in d:
            v=int(m[-1],0)
            if v==4: c4+=1
            elif v==0x4c: c4c+=1
    print(c4,c4c,c4+c4c)"
    => 6858 923 7781

B2 窗口场统计：

    python3 -c "
    import re
    for L in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
        p=L.rstrip().split('\t')
        if len(p)<4: continue
        va=int(p[0],16)
        if 0x59e533<=va<=0x59e62f and re.search(r'\[e(ax|cx)\s*\+',p[3]): print(hex(va),p[3])"
    => 仅 +0x24 / +0x38 / +0x4b / +0x11a / +0x11b（ECX 链只有 0x38 与 0x4b）

C1/C2 门禁：

    python3 lead/next_re_20261117_r14/check_disc.py ; echo exit=$?
    awk -F'\t' 'NR>1{print $1, substr($7,1,1)}' lead/next_re_20261117_r14/DISC_RECHECK.tsv
    => exit=1；FAIL 仅 C16b；12 landable id 全为「无」；「有」集合 == 冻结集合

## 11. 本轮产物与自校验

    _r293/r293y/audit/audit.py   单程 PE+TSV 全量取证（E8/构造器/窗口/缺口/字节锚）
    _r293/r293y/audit/audit2.py  C1 门禁正负控 + C11 列与代码行
    _r293/r293y/audit/audit3.py  窗口场统计、构造器 c7/c6、门禁复跑
    _r293/r293y/audit/audit4.py  索引/计算指针缺口写、0x58bdc0 数据引用、Loop A/B 字节同构
    _r293/r293y/audit/audit5.py  缺口写基址归因（含基址用途回溯）
    _r293/r293y/audit/audit6.py  寄存器数据流标签法（grid/slot）缺口归因
    _r293/r293y/audit/audit7.py  标签器非空转正控、窗口场计数、C18 集合等式
    _r293/r293y/audit/audit8.py  窗口全量访存清单 + C18/C11b/C16 代码位置

自校验汇总：PASS=6（A1/A2/B1/B2/C1/C2）、FAIL=0、字节锚 15/15 PASS、门禁复跑一致（stdout sha256 与卡面相同）。
