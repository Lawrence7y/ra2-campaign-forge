# R293AA 跨家族只读审计报告 (audit, deepseek)

审计员：R17 子代理，角色 audit，家族 deepseek，provider magpie-anthropic，model work/cn:deepseek-v4.1-flash
性质：只读复核。未修改 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE，未启动 gamemd.exe。
产物：本文件与同目录 verdict.json。文本无反引号。

## 0. 权威输入与自校验

- ra2bench/gamemd.exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，文件长度 4825360 字节。与调度卡一致。
- _r281_lead/insn.tsv sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，非空行 1392706，四列格式核对 0 行坏列，地址范围 0x401000..0x7e038c，与调度卡一致。
- PE 段表（本轮独立解析）：.text VA 0x401000 VSize 0x3df38d Raw 0x1000 RawSize 0x3e0000；.rdata VA 0x7e1000 Raw 0x3e1000；.data VA 0x812000 Raw 0x412000；.rsrc VA 0xb7a000；.detour VA 0xb93000。ImageBase 0x400000。
- 地址换算：VA = fileoff + 0x400000（在 .text 内精确成立，因 .text 的 VA-Raw = 0x400000）。

### 0.1 必须先声明的 TSV 缺陷（影响 D2、D3 的表述）

insn.tsv 在 VA 0x5a0fff 处发生一次解码失步。TSV 内该处记录为两条伪指令：

    5a0fff  0f      .byte 0x0f
    5a1000  af      scasd eax, dword ptr es:[edi]
    5a1001  05dcc28900  add eax, 0x89c2dc

真实字节流（file off 0x1a0ff8 起，原始字节 74230fbf4424160faf05dcc289000fbf4c241403）用两个独立解码器（自写 chunked Capstone 线性扫描、i686-w64-mingw32-objdump 字节模式）一致给出：

    5a0ff8  7423              je      0x5a101d
    5a0ffa  0fbf442416        movsx   eax, word ptr [esp + 0x16]
    5a0fff  0faf05dcc28900    imul    eax, dword ptr [0x89c2dc]
    5a1006  0fbf4c2414        movsx   ecx, word ptr [esp + 0x14]
    5a100b  03c1              add     eax, ecx
    5a100d  8d1480            lea     edx, [eax + eax*4]

即 0x5a1001 处不存在 add 指令；0x5a1001 是 imul 指令 ModRM 字节的偏移。TSV 中 5a1000 的 scasd 与 5a1001 的 add 均为幻影行，其字节列 af 与 05dcc28900 是被错误切分的真实 imul 的残片。TSV 共 138 行助记符以点开头（.byte 等伪指令），说明这类失步不是孤例，但本轮仅对 0x5a0fff 一处做了字节级订正，其余未逐条核验。

### 0.2 全 .text 独立地面真值（不依赖 TSV）

用 Capstone 0x4000 字节分块线性扫描整个 .text（VA 0x401000，长度 0x3df38d），共解出 1392527 条指令，未消费字节 65（均为对齐填充/坏字节边界）。对绝对地址 0x89c2dc 的访问按 Capstone detail 与 op_str 双重判据统计，结果在 0.3 节。

### 0.3 三类访问的地面真值

- 写（方括号操作数在逗号之前、或 Capstone 记 CS_AC_WRITE）：1 条，即 0x42ac60 a3dcc28900 mov dword ptr [0x89c2dc], eax。
- mov 读（方括号操作数在逗号之后）：63 条。形式分布 eax 28、ecx 17、esi 9、edi 5、edx 2、ebx 2。
- imul 读：163 条。形式分布 eax 140、ecx 21、edi 1、esi 1。其中 0x5a0fff 一条被 TSV 漏记，见 0.1。
- 合计内存访问 227 条 = 1 写 + 63 mov 读 + 163 imul 读。
- 不存在把 0x89c2dc 作为基址或变址的引用（Capstone 与 TSV 两种口径均为 0 条），也不存在把它当立即数参与计算的指令（0.1 所述 add 为幻影）。

## 1. 逐条裁决

### D1 写 0x89c2dc 是否唯一，是否为 42ac60 a3dcc28900 mov dword ptr [0x89c2dc], eax

裁决：CONFIRMED。0x89c2dc 的写指令数为 1，地址 0x42ac60，字节 a3dcc28900，汇编 mov dword ptr [0x89c2dc], eax。

独立复算与加强证据：
- TSV 口径：227 条引 0x89c2dc 的行中，方括号在逗号前的仅 1 条，即 0x42ac60。
- 全 .text Capstone 口径：同样 1 条。
- 字节模式穷举（非 TSV 口径，直接扫文件）：a3+disp32 形式命中 1 处（file off 0x2ac60，即 VA 0x42ac60）。其余全部写形态均 0 命中：8905、0105、0905、1105、1905、2105、2905、3105、8705、c705、ff05，以及 reg 字段 0/1/2/3/4/5/6/7 的全部 8 种 ModRM（05/0d/15/1d/25/2d/35/3d）组合，另 0fc105（xadd）亦为 0。故不存在被漏掉的 内存写入变体。
- 负控：disp 为 0x89c2dd 的形态（ddc28900）全文件 0 命中。

可复算最小命令：
    python3 -c "import struct;d=open('ra2bench/gamemd.exe','rb').read();D=struct.pack('<I',0x89c2dc);print('moffs_a3_write',d.count(b'\xa3'+D),'at',hex(d.find(b'\xa3'+D)+0x400000));print([ (hex(o),d.count(bytes([o,mm])+D)) for o in (0x89,0x01,0x09,0x11,0x19,0x21,0x29,0x31,0x87,0xc7,0xff) for mm in (0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d) if d.count(bytes([o,mm])+D)])"
预期输出：moffs_a3_write 1 at 0x42ac60，其后列表为空。

### D2 mov 读是否 63 条、imul 读是否 162 条、合计 225 条

裁决：PARTIAL。拆分如下：
- mov 读 63 条：CONFIRMED。TSV 与全 .text Capstone 地面真值一致，均为 63。
- 合计"读" 225 条：CONFIRMED（63 + 162 = 225，作为 A1 卡的读分类口径成立，但见下条）。
- imul 读 162 条：REFUTED，地面真值为 163 条。缺失的一条正是 0x5a0fff 0faf05dcc28900 imul eax, dword ptr [0x89c2dc]，被 TSV 在 0x5a0fff 的解码失步吞掉（见 0.1）。
- 因此"读写合计 225 条"应以 226 条（1 写 + 63 mov 读 + 162 imul 读，TSV 口径）与 227 条（地面真值）区分陈述。TSV 口径下 225 是正确的 TSV 统计结果，但不是二进制的事实。
- "另有一条 add eax,0x89c2dc，VA 5a1001，字节 05dcc28900"：REFUTED。0x5a1001 处不存在独立指令；0x5a1001 是 0x5a0fff imul 的 ModRM 字节偏移，05 属于该 imul 的 ModRM，dcc28900 属于其 disp32。TSV 的 add 行是失步产生的幻影。VA 0x5a1002 落在该 imul 的 disp32 内部（见 D3 对 0x1a1002 的独立验证），这一点 A 卡表述正确，但归因错误：该字节不是 add 的立即数，而是 imul 的内存取址位移。

可复算最小命令（地面真值，不依赖 TSV）：
    python3 -c "
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read();md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=False
o,va,end=0x1000,0x401000,0x1000+0x3df38d;c={'w':0,'r_mov':0,'r_imul':0};wr=[]
while o<end:
    used=0
    for i in md.disasm(d[o:min(o+0x40000,end)],va):
        used=i.address-va+i.size;op=i.op_str;cm=op.find(',')
        if '0x89c2dc' in op:
            if '[' in op and (cm==-1 or op.index('[')<cm): c['w']+=1;wr.append((hex(i.address),i.bytes.hex()))
            elif i.mnemonic=='imul': c['r_imul']+=1
            elif i.mnemonic=='mov': c['r_mov']+=1
    o,va=(o+used,va+used) if used else (o+1,va+1)
print(c,wr,'total',c['w']+c['r_mov']+c['r_imul'])"
预期输出：{'w': 1, 'r_mov': 63, 'r_imul': 163} [('0x42ac60', 'a3dcc28900')] total 227

### D3 裸字节 dc c2 89 00 是否出现 227 次，分类是否 226 指令 + 1 内部字节，数据段引用是否为 0

裁决：PARTIAL，需分项定性：
- 裸字节 dc c2 89 00 出现 227 次：CONFIRMED。独立全文件扫描 227 次，按段归属全部落在 .text（.text 227，其余段 0）。字节最少出现位置 file off 0x29c2a，最大 0x1a985a。
- "226 次是 225 条读写指令加 1 条 add 立即数"：REFUTED 其结构，CONFIRMED 其总数。地面真值结构是 227 条独立指令各贡献 1 次：1 写（mov，VA 0x42ac60）+ 63 mov 读 + 163 imul 读。逐命中归属验证：227 次命中各自落且仅落在一个 Capstone 指令区间内，无孤立命中（orphan 0），无一条指令贡献 2 次。因此不存在"某条指令内部多出的一次"，也不存在 add 立即数。
- "file offset 0x1a1002，VA 0x5a1002 是 add 指令内部的立即数字节"：关于坐标 CONFIRMED（0x1a1002 确实命中裸字节，且 0x1a1002 + 0x400000 = 0x5a1002），关于归属 REFUTED（该偏移是 0x5a0fff imul 的 disp32 内部第 3 字节，该 disp32 为 dc c2 89 00 位于 file off 0x1a1001..0x1a1004；0x1a1002 只是四个 disp 字节之一，而四个字节作为整体构成一次命中）。
- 数据段引用是否为 0：CONFIRMED。227 次命中全部在 .text；按段边界统计 .data/.rdata/.rsrc/.detour 命中数为 0。

可复算最小命令：
    python3 -c "
import struct
d=open('ra2bench/gamemd.exe','rb').read();pat=b'\xdc\xc2\x89\x00'
pe=struct.unpack('<I',d[0x3c:0x40])[0];ns=struct.unpack('<H',d[pe+6:pe+8])[0];opt=pe+0x18;ib=struct.unpack('<I',d[opt+28:opt+32])[0]
secs=[]
for i in range(ns):
    o=opt+struct.unpack('<H',d[pe+20:pe+22])[0]+i*40
    vs,va,rs,ro=struct.unpack('<IIII',d[o+8:o+24]);secs.append((d[o:o+8].rstrip(b'\x00').decode(),ro,rs))
h=[];i=0
while True:
    j=d.find(pat,i)
    if j<0: break
    h.append(j);i=j+1
def s(x):
    for n,ro,rs in secs:
        if ro<=x<ro+rs: return n
c={}
for x in h: c[s(x)]=c.get(s(x),0)+1
print(len(h),c)"
预期输出：227 {'text': 227}

### D4 0x42ac56..0x42ac8b 的 dim 表达式、平方、4 倍、四处 0x7c8e17 调用

裁决：CONFIRMED（全部四点）。0x42ac56 至 0x42ac8b 的指令序列经 Capstone detail=False 与 objdump 双解码一致：

    42ac52  8b44240c           mov  eax, dword ptr [esp + 0xc]
    42ac56  8b480c             mov  ecx, dword ptr [eax + 0xc]
    42ac59  8b5008             mov  edx, dword ptr [eax + 8]
    42ac5c  8d441101           lea  eax, [ecx + edx + 1]
    42ac60  a3dcc28900         mov  dword ptr [0x89c2dc], eax
    42ac65  0fafc0             imul eax, eax
    42ac68  8d3c8500000000     lea  edi, [eax*4]
    42ac6f  57                 push edi
    42ac70  e8a2e13900         call 0x7c8e17
    42ac75  57                 push edi
    42ac76  89461c             mov  dword ptr [esi + 0x1c], eax
    42ac79  e899e13900         call 0x7c8e17
    42ac7e  57                 push edi
    42ac7f  894618             mov  dword ptr [esi + 0x18], eax
    42ac82  e890e13900         call 0x7c8e17
    42ac87  57                 push edi
    42ac88  894624             mov  dword ptr [esi + 0x24], eax
    42ac8b  e887e13900         call 0x7c8e17
    42ac90  894620             mov  dword ptr [esi + 0x20], eax

逐条确认：dim = dword[eax+0xc] + dword[eax+8] + 1（0x42ac5c，ecx+edx+1 顺序为 0xc 先、8 后）；写入 0x89c2dc（0x42ac60）；imul eax,eax 得 dim 平方（0x42ac65）；lea edi,[eax*4] 得 4 倍（0x42ac68，disp32=0 无基址变址）；push edi 后四个调用点 0x42ac70、0x42ac79、0x42ac82、0x42ac8b，全部 e8 rel32 小端解码为 0x7c8e17（分别 e8a2e13900、e899e13900、e890e13900、e887e13900；rel32 为 0x0039e1a2 等，0x42ac70+5+0x39e1a2 = 0x7c8e17）。0x42ac75 是 push edi，不是调用点，B 卡对该点的更正是正确的。

可复算最小命令：
    python3 -c "
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read();md=Cs(CS_ARCH_X86,CS_MODE_32)
for i in md.disasm(d[0x42ac52-0x400000:0x42ac93-0x400000],0x42ac52): print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)"
预期输出：上表 14 条。

### D5 四个返回值是否存入 esi+0x1c/0x18/0x24/0x20，是否存在写循环或 rep stosd，是否独立同尺寸

裁决：CONFIRMED（三项全部）。
- 返回值落点：0x42ac70 调用后 eax 存 [esi+0x1c]（0x42ac76）；0x42ac79 调用后存 [esi+0x18]（0x42ac7f）；0x42ac82 调用后存 [esi+0x24]（0x42ac88）；0x42ac8b 调用后存 [esi+0x20]（0x42ac90）。四个字段互不重叠，均为 dword 存储。
- 函数体内无 rep stosd、无 rep movs：对 0x42ac00..0x42acea（共 72 条指令）做 Capstone detail 全扫，助记符以 rep 开头或含 stos/movs 的指令数为 0。反向跳转（可能的循环）数为 0。
- 存储目标穷举：函数体内全部内存写指令 17 条，为 4 条清零旧指针（[esi+0x18]/[esi+0x1c]/[esi+0x24]/[esi+0x20] 各 1，0x42ac16/29/3c/4f）、1 条写全局 dim（0x42ac60）、4 条装新指针（0x42ac76/7f/88/90）、8 条写派生全局（0x89a304/310/308/30c/314/318/31c/320）。没有任何一条写入这四个被分配缓冲区内部，即本函数不初始化缓冲区元素。
- 独立且同尺寸：四次调用前均为 push edi，edi 在 0x42ac68 由 lea edi,[eax*4] 一次赋值后不再修改（函数内 edi 的其他写点仅 0x42ac04 xor edi,edi 与 0x42acc3 pop edi 恢复）。调用方与被调用方均保持 edi：alloc 包装 0x7c8e17 本体（0x7c8e17..0x7c8e24）仅 push 1 / push [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret，不触及 edi；其真实分配路径 0x7c946e 在 0x7c9479 push edi、0x7c94b9 pop edi 成对保存恢复。故四次分配请求尺寸完全相同，均为 4*dim*dim 字节，四个缓冲区为独立同尺寸数组。

可复算最小命令：
    python3 -c "
from capstone import *
from capstone.x86 import *
d=open('ra2bench/gamemd.exe','rb').read();md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
seq=list(md.disasm(d[0x42ac00-0x400000:0x42acea+3-0x400000],0x42ac00))
print('insn',len(seq))
print('rep/stos/movs',[(hex(i.address),i.mnemonic,i.op_str) for i in seq if i.mnemonic.startswith('rep') or 'stos' in i.mnemonic or 'movs' in i.mnemonic])
print('mem_dest',[(hex(i.address),i.op_str) for i in seq if i.operands and i.operands[0].type==X86_OP_MEM])
print('bwd_jmp',[(hex(i.address),i.mnemonic,hex(i.operands[0].imm)) for i in seq if i.mnemonic.startswith('j') and i.operands and i.operands[0].type==X86_OP_IMM and i.operands[0].imm<i.address])"
预期输出：insn 72；rep/stos/movs []；mem_dest 17 条如正文；bwd_jmp []。

### D6 全 insn.tsv 中 call 0x7c8e17 是否恰好 2832 条，文本匹配与 E8 rel32 解码是否一致

裁决：CONFIRMED。
- TSV 文本匹配（mnemonic=call 且 operand=0x7c8e17）：2832 条。
- TSV 字节解码（E8 rel32 小端，rel32 = int.from_bytes(b[1:5],'little',signed=True)，目标 = addr+5+rel32）：2832 条。
- 两者集合差：以字节解码为基准，仅在文本出现或仅在字节出现的条数均为 0；不一致条数 0。
- 不依赖 TSV 的独立原生扫描：逐字节扫全文件 4825360 字节，遇 0xe8 解码 rel32，目标为 0x7c8e17 的命中恰 2832 处，首五个 file off 0x11d5、0x12c5、0x1341、0x17e4、0x19ed（VA 0x4011d5 等）。与 TSV 的 2832 个 call 行做集合比对：仅原始有 0，仅 TSV 有 0，交集 2832。三轮口径（TSV 文本、TSV 字节、原生扫描）齐平。
- 附：全 TSV 中 call 指令总数 94776，E8 形式总数 68245，2832 为其子集。

可复算最小命令：
    python3 -c "
import struct
d=open('ra2bench/gamemd.exe','rb').read();t=0x7c8e17;h=[]
for o in range(len(d)-5):
    if d[o]==0xe8:
        r=struct.unpack('<i',d[o+1:o+5])[0]
        if o+0x400000+5+r==t: h.append(o+0x400000)
t2=[int(l.split('\t')[0],16) for l in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace') if len(l.split('\t'))==4 and l.split('\t')[2]=='call' and l.split('\t')[3].strip()=='0x7c8e17']
print('raw',len(h),'tsv',len(t2),'raw_only',len(set(h)-set(t2)),'tsv_only',len(set(t2)-set(h)))"
预期输出：raw 2832 tsv 2832 raw_only 0 tsv_only 0

### D7 函数入口 0x42ac00、eax 在 0x42ac52 装入、0x89c2dc 全表唯一写入点即初始化路径、直接调用者数量

裁决：CONFIRMED（四项全部）。
- 入口 0x42ac00：0x42abf0 为 c3 ret，0x42abf1..0x42abff 为 15 个 0x90 nop 对齐填充，0x42ac00 为 56 push esi，其后 8bf1 mov esi,ecx、57 push edi、33ff xor edi,edi 构成标准 prologue。函数出口 0x42acea c20400 ret 4，其后 0x42aced..0x42acef nop，0x42acf0 83ec28 sub esp,0x28 为下一函数入口。函数体共 72 条指令，首 0x42ac00，末 0x42acea。
- eax 在 0x42ac52 装入：8b44240c mov eax, dword ptr [esp + 0xc] 确为函数体内该位置唯一把外部参数指针装入 eax 的指令；随后 0x42ac56/0x42ac59 以 eax 为基址取 +0xc 与 +8 字段，0x42ac5c lea eax,[ecx+edx+1] 覆盖 eax 为 dim。严格说明：eax 在 0x42ac06/0x42ac19/0x42ac2c/0x42ac3f 也曾被装入为旧指针字段值（用于判空与释放），因此"eax 由 [esp+0xc] 装入"应限定为"dim 计算链的起点是 0x42ac52"，A 卡表述在此点上是准确的。
- 0x89c2dc 全表唯一写入点即初始化路径：CONFIRMED，但需精确表述。唯一写点是 0x42ac60 这一条指令；它位于 0x42ac00 函数内，而 0x42ac00 恰有 2 个直接调用者（见下），本身并非程序入口式的初始化函数。称"以指令事实看该函数同时设定 dim 并完成四个分配，属初始化风格路径"成立；称"0x89c2dc 只在该函数的初始化路径中被写"亦成立。不建议把该函数命名为 map 初始化函数，卡面未命名，审计员也不命名。
- 直接调用者数量：2。0x5671a5 e8563aecff call 0x42ac00；0x6851a7 e8545adaff call 0x42ac00。原生字节扫描（全文件逐字节找 e8 且 rel32 解出目标 0x42ac00）同样为 2 处，与 TSV 集合一致。另：全文件把 0x42ac00 作为 4 字节数据出现（字节序 00 ac 42 00）的次数为 0，故不存在函数指针式的间接调用者；函数地址在代码中仅以 call rel32 形式出现。

可复算最小命令：
    python3 -c "
import struct
d=open('ra2bench/gamemd.exe','rb').read();h=[]
for o in range(len(d)-5):
    if d[o]==0xe8:
        r=struct.unpack('<i',d[o+1:o+5])[0]
        if o+0x400000+5+r==0x42ac00: h.append(hex(o+0x400000))
print('callers',len(h),h,'addr_taken',d.count(b'\x00\xac\x42\x00'))"
预期输出：callers 2 ['0x5671a5', '0x6851a7'] addr_taken 0

### D8 另四处分配点尺寸是否为 0x50 乘 dim 平方（80 倍），与本处 4 倍不一致

裁决：CONFIRMED（三处成立、一处为同构但寄存器来源不同，已按 PARTIAL 标注细分）。四处调用的目标先用字节解码确认全部是 0x7c8e17：0x578e8b e887ff2400 -> 0x7c8e17；0x57a0f1 e821ed2400 -> 0x7c8e17；0x5856e3 e82f372400 -> 0x7c8e17；0x585d32 e8e0302400 -> 0x7c8e17。

尺寸链关键指令（Capstone 与 TSV 一致）：

0x578e8b：
    578e7b  8b35dcc28900   mov  esi, dword ptr [0x89c2dc]
    578e81  0faff6         imul esi, esi
    578e84  8d04b6         lea  eax, [esi + esi*4]
    578e87  c1e004         shl  eax, 4
    578e8a  50             push eax
    578e8b  e887ff2400     call 0x7c8e17
尺寸 = 5*dim^2 << 4 = 80*dim^2。

0x57a0f1：
    57a0e1  8b35dcc28900   mov  esi, dword ptr [0x89c2dc]
    57a0e7  0faff6         imul esi, esi
    57a0ea  8d04b6         lea  eax, [esi + esi*4]
    57a0ed  c1e004         shl  eax, 4
    57a0f0  50             push eax
    57a0f1  e821ed2400     call 0x7c8e17
尺寸 = 80*dim^2。

0x5856e3：
    5856d3  8b35dcc28900   mov  esi, dword ptr [0x89c2dc]
    5856d9  0faff6         imul esi, esi
    5856dc  8d04b6         lea  eax, [esi + esi*4]
    5856df  c1e004         shl  eax, 4
    5856e2  50             push eax
    5856e3  e82f372400     call 0x7c8e17
尺寸 = 80*dim^2。

0x585d32：
    585d0c  8b3ddcc28900   mov  edi, dword ptr [0x89c2dc]
    585d16  0fafff         imul edi, edi
    585d2b  8d04bf         lea  eax, [edi + edi*4]
    585d2e  c1e004         shl  eax, 4
    585d31  50             push eax
    585d32  e8e0302400     call 0x7c8e17
尺寸 = 5*edi << 4 = 80*edi，且 edi 在 0x585d0c 由 [0x89c2dc] 装入、0x585d16 自乘，故 edi = dim^2，尺寸 = 80*dim^2。此处 B 卡的保守表述（称未追溯到 edi 来源）在本轮被完全追溯确认。

对比结论：三处为 80*dim^2 且乘法链完全同构（imul 自乘 -> lea [x+x*4] -> shl 4），第四处为同一表达式的寄存器变体；本处 0x42ac65/0x42ac68 为 dim^2 -> lea [eax*4]，即 4*dim^2。80 倍对 4 倍，比值为 20，与本处不一致，成立。

可复算最小命令：
    python3 -c "
from capstone import *
d=open('ra2bench/gamemd.exe','rb').read();md=Cs(CS_ARCH_X86,CS_MODE_32)
for lo,hi in [(0x578e7b,0x578e8c),(0x57a0e1,0x57a0f2),(0x5856d3,0x5856e4),(0x585d0c,0x585d33),(0x42ac65,0x42ac70)]:
    print('--',hex(lo))
    for i in md.disasm(d[lo-0x400000:hi-0x400000],lo): print('  ',hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)"
预期输出：正文所列五段指令，最后一段为 42ac65 imul eax,eax、42ac68 lea edi,[eax*4]、42ac6f push edi。

## 2. 与两卡及主会话复算的差异汇总

| 项 | A 卡/B 卡/lead_recalc | 本轮地面真值 | 差异性质 |
|---|---|---|---|
| 0x89c2dc 写指令数 | 1，0x42ac60 | 1，0x42ac60 | 一致 |
| mov 读 | 63 | 63 | 一致 |
| imul 读 | 162 | 163 | TSV 失步漏记 0x5a0fff |
| add eax,0x89c2dc | 存在，5a1001 | 不存在，为 imul 幻影行 | TSV 失步 |
| 裸字节 dc c2 89 00 | 227 | 227 | 一致 |
| 227 的结构 | 226 指令 + 1 指令内部字节 | 227 条指令各 1 次 | 结构表述错误，总数正确 |
| 数据段引用 | 0 | 0 | 一致 |
| 0x42ac70/79/82/8b 四处调用 0x7c8e17 | 四处 | 四处 | 一致 |
| 返回值落点 1c/18/24/20 | 一致 | 一致 | 一致 |
| rep stosd / 写循环 | 无 | 无 | 一致 |
| call 0x7c8e17 总数 | 2832 | 2832（TSV 文本、TSV 字节、原生扫描三口径齐平） | 一致 |
| 函数入口 | 0x42ac00 | 0x42ac00 | 一致 |
| 直接调用者 | 2 | 2，且无函数指针引用 | 一致并加强 |
| 四处 0x50 倍 | 80*dim^2（第四处不确定） | 80*dim^2（第四处确认 edi=dim^2） | 一致并加强 |

lead_recalc.py 的 19 项 PASS 中，read_imul_162 与 raw_in_operand_226 两项依赖 TSV 口径，与二进制地面真值不符；其余 17 项经本轮独立复算成立。lead_recalc.py 的 other_add 计数把幻影 add 行计入，亦应随 TSV 缺陷一并订正。

## 3. 未完成项

无 PARTIAL 因轮次不足而遗留。D2、D3 的 PARTIAL 是结论本身的定性（数字对、结构错），不是取证未完成。TSV 其余 137 行点开头伪指令未逐条核验是否造成其他地址的漏记，这超出本轮 D1-D8 范围，作为风险登记：凡以 insn.tsv 为唯一证据的计数结论，均建议补一次 chunked Capstone 地面真值扫描。

## 4. 正反控自测

- 正控：0x42ac60 被 byte 扫描（a3 形式）、TSV 方括号位置判据、Capstone CS_AC_WRITE 三种独立手段都识别为写，PASS。
- 正控：0x7c8e17 的 call 计数由 TSV 文本、TSV 字节解码、不经 TSV 的原生逐字节扫描三种口径齐平 2832，PASS。
- 负控：0x89c2dd（ddc28900）全文件 0 命中；0x42ac00 作为 4 字节数据 0 命中；除 a3 外全部绝对地址写形态 0 命中。三项 PASS。
- 负控复核：曾用错误的地址换算（va2off 多加 0x1000）得到 0x5a1001 处为 test 指令的错误片段，该次结果已在证据收集阶段作废并以 va-0x400000 重算，本轮所有结论不引用该次输出。
