# R268 审计卡 C（deepseek，audit 角色）—— 五条主张的独立复核报告

## 0. 工具与环境（全部数字由本会话亲自执行得到）

| 项 | 值 |
|---|---|
| 主机 | t628，Linux x86_64，Celeron J1900 / 4 GB |
| Image 文件 | /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe |
| Image 大小 | 4825360 字节 = 0x49a110 |
| Image sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| 反汇编文本 | /tmp/r268_text.dis（既存产物，本轮未重新反汇编） |
| dis 大小 / 行数 | 36285888 字节，1392528 行，其中 1392516 行是有效指令行 |
| dis sha256 | 8ab7fe4ec2248c8f756d877104c11d13175a73ef9d52a14bbeeb274de6fd8194 |
| 工具 | python3 + pefile 2024.8.26、capstone 5.0.7（本轮未调用 capstone；只做 pefile 解析 + 对 dis 文本做正则流式扫描 + 原始字节搜索），sha256sum |
| 内存纪律 | 全程未派生子代理；harness-mem-budget 报告 MAX_SUBAGENTS=3，实际用 0 |
| 写入范围 | 仅 _r268/work_C/（本报告 + probe1..probe12.py 取证脚本） |

PE 事实复核（pefile 直读，与调度卡一致）：ImageBase 0x400000，SizeOfImage 0x796000，5 个段；
.text VA 0x401000 VS 0x3df38d RAW 0x1000 RS 0x3e0000；.rdata VA 0x7e1000 RAW 0x3e1000；
.data VA 0x812000 VS 0x367be4 RAW 0x412000 RS 0x6c000；另有 .rsrc（RVA 0x77a000，VA 0xb7a000）与 .detour（RVA 0x793000，VA 0xb93000，VS 0x2718，RAW 0x497000）。
.data 文件可读区间为 VA 0x812000..0x87e000，故 0x87e880 / 0x87e89c / 0x87e8a0 / 0x87beb8 虽在 BSS 侧，
但 0x87beb8 恰好仍落在文件映射内（fileoff 0x47beb8，初值 0x7c8f46）。数据目录：导出 RVA/Size = 0/0，
异常 RVA/Size = 0/0，重定位 = 0/0（无重定位，固定基址）；AddressOfEntryPoint = 0x3cd80f（VA 0x7cd80f）。

本文所用"落在 .text"判据统一为 0x401000 <= v < 0x7e038d（.text 的 VA 全区间）。

## 1. 五条主张判定

| 主张 | 判定 | 关键实测数字 |
|---|---|---|
| C1 静态构造表 0x812000..0x815da4 + 驱动 0x7cbdaf | **TRUE**（但"统计判据"不充分，见第 7 节第 2 条与第 2 节） | 3945 dword：0 值 1 个（仅 index 0），落 .text 3944 个，单调递增对 3944/3944，首项 0x0，末项 0x7bc950；第 20/21/22/23 项 = 0x4069f0/0x406a30/0x406a60/0x406a90 |
| C2 四个 tick 派生函数唯一静态到达 = 该表间接调用 | **TRUE**（不可排除间接计算地址） | 四目标 call/jmp 站点各 0 个；四个 dword 立即数在整文件各出现 1 次，fileoff 0x412050 / 0x412054 / 0x412058 / 0x41205c = 表 index 20/21/22/23；全 .text 无任何指令的操作数里出现这四个值 |
| C3 0x406de0 静态不可达死代码 | **TRUE**（死代码结论成立；"同源重复体"成立；但给出的成因说明是错的，见第 7 节第 1 条与第 8 节第 1 条） | dword 出现 0 次（含非对齐搜索，4 字节子串计数也是 0）；导出目录 0/0；异常目录 0/0；不在表中（3945 项命中 0）；全 .text 无任何指令引用；.detour 段内也 0 次；函数体 0x406de0..0x406e59 共 30 条指令，以 ret 结束 |
| C4 0x87e89c 是 DirectSound 创建的 COM 接口指针 | **TRUE** | 0x40947a push $0x87e880 → 0x40947f call *0x7e11f4 = KERNEL32!InitializeCriticalSection；0x40948e call 0x7c89da；0x7c89da 函数体只有一条 jmp *0x7e1050；IAT 0x7e1050 = DSOUND.dll!ord1；实参序列 push 0 / push $0x87e89c / push 0；0x87e89c 的虚槽集合恰为 {0x0c, 0x10, 0x18}（3 个） |
| C5 0x7edf50 单槽虚表，slot0 = 标量删除析构器 | **TRUE**（"第 1 项起全部不是代码地址"这句只对紧邻下一项成立，见第 7 节第 3 条） | slot0 0x7edf50 = 0x005b4630（.text 内）；slot1 0x7edf54 = 0x00000000 → 槽数 1；0x5b4639 movl $0x7edf50,(%esi)；0x5b46a0 movl $0x7e1b0c,(%esi)；0x5b46c8 testb $0x1,0xc(%esp)，非零则 push %esi / call 0x7c8b3d；0x5b46dc ret $0x4 |

补充证据（把 C1 与 CRT 连接起来，主会话未提及）：0x7cbdaf 在整个 .text 里只有 1 个调用点，
位于 0x7cd8b4，而 0x7cd8b4 在 PE 入口点函数 0x7cd80f（AddressOfEntryPoint = 0x3cd80f）体内。
即链条为：入口点 0x7cd80f → 0x7cd8b4 call 0x7cbdaf → 读 0x87beb8（初值 0x7c8f46）call *eax →
0x7cbdc4 call 0x7cbed3(0x815da8,0x815dbc) → 0x7cbdd3 call 0x7cbed3(0x812000,0x815da4)。

遍历器 0x7cbed3 的真实语义（逐条读过）：push %esi；esi = [esp+4]；cmp [esp+8],esi；jae 结束；
循环体 mov (%esi),%eax；test；非零则 call *%eax；add $4,%esi；jmp 回比较。即对 [lo,hi) 逐 dword
调用非空项，与 C1 的描述完全吻合。

## 2. 反控一组：表基址 ±4 重统计

| 窗口 | 落 .text 项数 | 0 值个数 | 首项 | 末项 | 单调对 |
|---|---|---|---|---|---|
| 0x811ffc..0x815da0（-4） | 3943 | 2 | 0x0 | 0x7ba5c0 | 3943/3944 |
| 0x812000..0x815da4（基准） | **3944** | **1** | **0x0** | **0x7bc950** | **3944/3944** |
| 0x812004..0x815da8（+4） | **3944** | **1** | 0x403ce0 | 0x0 | 3943/3944 |

结论要点：+4 偏移窗口的"落 .text 数 = 3944、0 值数 = 1"与真表**完全相同**。
真正能区分的只有两点：(a) 0 值的位置（真表在首项，+4 窗口在末项）；(b) 单调性（真表 3944/3944，+4 窗口 3943/3944，唯一违例就是末项的 0）。
所以 C1 若只用"3944 项落 .text + 1 个 0"当证据，是会被 +4 滑动窗口冒充的；必须连同"首项为 0 且整链严格单调"一起用。

## 3. 反控二组：0x81a000 起同长度伪表

| 伪表基址 | 落 .text（3945 项） | 百分比 | 0 值 | 单调对 | 恰好落在 objdump 指令边界 | 前一字节属于 (c3 c2 90 cc 00) |
|---|---|---|---|---|---|---|
| 0x81a000 | 127 | 3.2% | 500 | 1829/3944 | 36/3944 | 174/3944 |
| 0x81c000 | 59 | 1.5% | 536 | 1751/3944 | 11/3944 | 180/3944 |
| 0x812000（真表） | 3944 | 99.97% | 1 | 3944/3944 | 3941/3944 | 3944/3944 |

伪表命中率反而**低于**随机基线（见第 4 节随机基线），因为 .data 里有大量 0 与浮点常量。

## 4. 反控三组：随机 .data dword

随机取 500 个 dword，索引范围 0..(0x6c000/4-1)，基址 0x812000（即 .data 文件可读区）。

| seed | 落 .text | 百分比 |
|---|---|---|
| 20261117 | 53/500 | 10.6% |
| 42 | 63/500 | 12.6% |
| 7 | 50/500 | 10.0% |

基线：整个可读 .data（0x812000..0x87e000，110592 个 dword）里落 .text 的有 13067 个 = **11.82%**。
真表 99.97% 约为随机基线的 8.5 倍，且 100% 单调，随机基线单调对只有约 46%，二者不可混淆。

## 5. 反控四组：C2 四目标的前一字节 + 表的同判据

| 目标 | 前一字节 | 紧邻前的 nop 连续字节数 | 前一指令 | 是否属于 (c3 c2 90 cc 00) |
|---|---|---|---|---|
| 0x4069f0 | 0x90 | 13 | 0x4069ef nop | 是 |
| 0x406a30 | 0x90 | 15 | 0x406a2f nop | 是 |
| 0x406a60 | 0x90 | 15 | 0x406a5f nop | 是 |
| 0x406a90 | 0x90 | 4 | 0x406a8f nop | 是 |

同一判据放到整张表：3944 个非空项**全部**满足"前一字节属于 (c3 c2 90 cc 00)"（3944/3944），
所以该判据对本表无区分力（任何被 nop 或 ret 或 0x00 填充隔开的地址都能通过；0x00 入集合使判据进一步失效）。
更强的同类判据是"是否恰好落在 objdump 指令边界"：真表 3941/3944 命中，伪表 36/3944 与 11/3944。

## 6. 可复算的最小命令（每段均已在本机实跑）

判据统一定义：本文"落 .text" = 0x401000 <= v < 0x7e038d（.text 的 VA 全区间）；"dword 出现" = 原始字节 4 字节串
全文件**非对齐**搜索；"call/jmp 站点" = dis 中助记符为 call 或 jmp 且操作数等于该值（已排除地址前缀误匹配）。
下列四段已在本机逐段实跑，输出与正文数字一致。为便于复制，每段用波浪号围栏给出，正文本身不含反引号。

### （1）PE 段表/数据目录 + 表窗口 ±4 + 伪表 + 随机基线

~~~bash
python3 - <<'PY'
import struct,random,pefile
E='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(E,'rb').read(); pe=pefile.PE(E,fast_load=True)
for s in pe.sections: print('SEC',s.Name.rstrip(b'\0').decode(),hex(0x400000+s.VirtualAddress),hex(s.Misc_VirtualSize),hex(s.PointerToRawData),hex(s.SizeOfRawData))
for i,d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY[:13]): print('DIR',i,hex(d.VirtualAddress),hex(d.Size))
LO,HI=0x401000,0x401000+0x3df38d
tx=lambda v: LO<=v<HI
for base,n in ((0x812000,3945),(0x811ffc,3945),(0x812004,3945),(0x81a000,3945),(0x81c000,3945)):
    P=[struct.unpack_from('<I',b,base-0x400000+4*i)[0] for i in range(n)]
    print('WIN 0x%x txt=%d zero=%d incr=%d/%d first=0x%x last=0x%x'%(base,sum(1 for v in P if tx(v)),sum(1 for v in P if v==0),sum(1 for i in range(n-1) if P[i]<P[i+1]),n-1,P[0],P[-1]))
for sd in (20261117,42,7):
    random.seed(sd); sel=[struct.unpack_from('<I',b,0x412000+4*random.randrange(0,0x6c000//4))[0] for _ in range(500)]
    print('SEED',sd,sum(1 for v in sel if tx(v)),'/500')
P=[struct.unpack_from('<I',b,0x412000+4*i)[0] for i in range(0x6c000//4)]
print('DATA_BASE_RATE',sum(1 for v in P if tx(v)),'/',len(P))
PY
~~~

### （2）C2：四目标 call/jmp 站点 + 整文件 dword 出现位置 + 前一字节

~~~bash
python3 - <<'PY'
import re,struct
E='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(E,'rb').read(); pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
T=['0x4069f0','0x406a30','0x406a60','0x406a90']; c={t:0 for t in T}
for line in open('/tmp/r268_text.dis',errors='replace'):
    m=pat.match(line)
    if not m or m.group(2) not in ('call','jmp'): continue
    for t in T:
        if t in m.group(3): c[t]+=1
print('calljmp',c)
for t in T:
    v=int(t,16); p=struct.pack('<I',v); o=[]; i=0
    while True:
        j=b.find(p,i)
        if j<0: break
        o.append(hex(j)); i=j+1
    print(t,'dword_occ',len(o),o,'prev_byte',hex(b[v-0x400000-1]))
PY
~~~

### （3）C4：IAT 归属 + 按"取 (%reg) 的那条 mov 的基址来源"做槽归属

~~~bash
python3 - <<'PY'
import re,pefile
E='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
pe=pefile.PE(E); pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for im in e.imports:
        if im.address in (0x7e1050,0x7e11f4): print(hex(im.address),e.dll.decode(),im.name.decode() if im.name else 'ord%d'%im.ordinal)
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
L=[(int(m.group(1),16),m.group(2),m.group(3)) for m in (pat.match(l) for l in open('/tmp/r268_text.dis',errors='replace')) if m]
for g in ('0x87e89c','0x87e8a0'):
    res={}
    for i,(a,mn,ops) in enumerate(L):
        if g not in mn+' '+ops or re.search(g+'[0-9a-f]',mn+' '+ops): continue
        for j in range(i,min(i+12,len(L))):
            a2,m2,o2=L[j]; r=re.search(r'\*(0x[0-9a-f]+)\(%',o2)
            if m2=='call' and r: res.setdefault(r.group(1),[]).append(hex(a)); break
            if m2 in ('ret','jmp') and 'call' not in m2+' '+o2: break
    print(g,sorted(res.items(),key=lambda x:int(x[0],16)))
PY
~~~

### （4）C3/C5：死代码与虚表的数据指针计数 + 目标切片原文

~~~bash
python3 - <<'PY'
import re,struct
E='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b=open(E,'rb').read()
for v in (0x406de0,0x5b3f50,0x7edf50,0x7edf40,0x5b45c0):
    p=struct.pack('<I',v); o=[]; i=0
    while True:
        j=b.find(p,i)
        if j<0: break
        o.append(hex(j)); i=j+1
    print(hex(v),'dword_occ',len(o),o)
print('vt40',[hex(struct.unpack_from('<I',b,0x3edf40+4*i)[0]) for i in range(4)])
print('vt50',[hex(struct.unpack_from('<I',b,0x3edf50+4*i)[0]) for i in range(2)])
pat=re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
for line in open('/tmp/r268_text.dis',errors='replace'):
    m=pat.match(line)
    if m and (0x5b4630<=int(m.group(1),16)<0x5b46e0 or 0x406de0<=int(m.group(1),16)<0x406e60): print(line.rstrip())
PY
~~~

补充（C1 驱动链、C5 析构器关键三条）：以下三条单独 grep 即可复核，无需重新反汇编。

~~~bash
grep -n -E '7cbdaf|7cbdc4|7cbdd3|7cbed3|7cd8b4|7cd80f' /tmp/r268_text.dis
grep -n -E '5b463[0-9a-f]:|5b46a[0-9a-f]:|5b46c[0-9a-f]:|5b46d[0-9a-f]:' /tmp/r268_text.dis
grep -n 'push   \$0x812000' /tmp/r268_text.dis
~~~

本报告所有数字均为上列命令在同一 Image（sha256 73201cc0...f67476）与同一 dis（sha256 8ab7fe4e...fd8194）上的可复现输出。
## 7. 我不采纳主会话的哪一条

对五条主张的**判定**（TRUE）我不反对，数字我全部自测复现。但以下三处我不采纳其表述：

1. **不采纳 C3 的成因句**"死的那份用 esp 相对 0x0 偏移而活的那份用 0x8 偏移（活的那份前面多压了 ebx）"。
   偏移事实成立：死份 0x406e00 movl $0x5622,0x8(%esp) 等 6 条栈写全部以 esp+0 为基，活份 0x406beb movl $0x5622,0x10(%esp)
   等对应 6 条全部 +8，差值恰为 8。但**成因不是 ebx**：活份所在函数的入口只在 0x406b16 push %esi、0x406b17 push %edi，
   而 push %ebx 发生在 0x406c3f、pop %ebx 在 0x406c8e，时间上晚于全部 esp 相对写（最后一条是 0x406bff movl $0x4,0x8(%esp)）。
   也就是说 ebx 入栈时这个 +8 偏移早已存在，ebx 不可能是它的来源。

2. **不采纳 C1 的"统计判据充分性"**（见第 2 节）：+4 滑动窗口给出完全相同的 3944/1 计数，
   必须叠加"0 值位置"与"整链单调"才有区分度。

3. **不采纳 C5 的"第 1 项起全部不是代码地址"作为槽数依据**。紧邻的第 2 项 0x7edf54 = 0x00000000 确实不是代码地址，
   但再往后的 40 个 dword 里有 18 个落在 .text 值域（0x7edf90=0x726569、0x7edfac=0x6d1770、0x7edfb4=0x4f4240、
   0x7edfb8=0x40d230 …… 0x7edff0=0x4f4480）。单槽结论正确，但其唯一可靠依据是 0x7edf54 == 0，
   而不是"其后全部非代码地址"。

## 8. 我另外发现的错误 / 主会话漏掉的事实

1. **C3 的"同源重复体"其实是截断变体，不是等价两份**：死份 0x406de0..0x406e59 只有 30 条指令，
   活份 0x406bc9..0x406cf7 有 75 条指令。死份复现了活的块头（0x816514 / call 0x402af0 / call 0x4085a0 /
   movl $0x5622 / movl $0x4 / call 0x4085b0 / call 0x402c70 / mov 到 0x87e728 / call 0x403530 / cmp $0x10）
   就直接 mov $1 / xor eax / ret 收尾，缺少活份后续从 0x406c31 起的全部逻辑。按 +8 对齐并以立即数归一化后，
   死份 29 条躯体只能按序匹配上活份 7 条，说明它更像"另一份被裁掉的早退实现"，而不是完整复制。
   结论"死代码"不受影响，但把它当作"同一段源码编译两份"的干净样本会误导后续的编译器指纹推断。

2. **0x406bc9 不是函数入口，是 0x406b10 函数体内的一个分支落点**：0x406bc3 je 0x406cf8 之后紧接 0x406bc9，
   该函数真正的入口是 0x406b10（sub $0x8c,%esp；push %esi；push %edi；mov %ecx,%esi；call 0x409360）。
   把 0x406bc9 当作"活的那份函数"会把 0x406b10..0x406bc8 这段（9 次 call 0x401000 的静态构造 + 全局链
   0x87e73c/0x87e744/0x87e740/0x87e748/0x87e74c/0x87e754/0x87e750/0x87e758）排除在外。

3. **表内 3 项不是合法函数入口，只是落在 .text 值域**：0x42ff80、0x4cb990、0x723e40 都不是 objdump 的指令起点
   （这三处附近的线性反汇编已是 (bad)/垃圾指令，属于 .text 内嵌数据或跳表被误当成代码）。因此"3944 项全部落在 .text"
   是成立的，但"3944 项全部是函数入口"不成立；反控四组的"前一字节"判据之所以 3944/3944 通过，
   是因为其允许集合含 0x00（0x42ff7f 处正是 0x00）。

4. **0x7edf50 前面紧贴另一张 3 槽虚表 0x7edf40**：0x7edf40=0x005b45c0、0x7edf44=0x006c9890、0x7edf48=0x00438210
   （三项都是 .text），0x7edf4c=0x00805de0 才离开 .text。而 0x5b45c7 有 movl $0x7edf40,(%esi)，
   即 0x5b45c0 带自己的 vptr 设置 + testb $0x1,0xc(%esp) + call 0x7c8b3d + ret $0x4，与 0x5b4630 结构同型。
   复核 C5 时应把这 3 槽表一并记账，否则 0x7edf40/0x7edf50 会被误认为两张无关的表。

5. **存在一个与 0x5b4630 逐字节同构、却无人指向的析构器副本 0x5b3f50**：把立即数归一化后，
   0x5b3f50..0x5b3faf 与 0x5b4630..0x5b468f 的 38 条指令**完全相同**（含 movl $0x7edf50,(%esi)），
   而 dword 0x005b3f50 在整文件出现 **0** 次，全 .text 也无任何指令引用它。这与 C3 描述的
   "同一段源码编译两份、一份成为孤儿"是同一种现象，可作为 C3 结论的独立佐证，但主会话未记录。

6. **0x87e8a0 与 0x87e89c 不是无关的两个对象**：0x40a12a mov 0x87e89c,%eax → 0x40a164 mov (%eax),%ecx →
   0x40a166 push $0x87e8a0 → 0x40a16d call *0xc(%ecx)。也就是说 0x87e8a0 是 0x87e89c 的第 0x0c 号虚槽
   （IDirectSound::CreateSoundBuffer，偏移 0x0c = 槽 3）写出的接口指针。C4 的"0x38 与 0x08 槽属于另一个全局对象
   0x87e8a0"这句是对的，但不完整：0x87e8a0 实际被用到 7 个槽 {0x08, 0x0c, 0x24, 0x30, 0x38, 0x48, 0x50}
   （site：0x40a23f / 0x40a166 / 0x40a951 / 0x40a1cf,0x40a82b,0x40a8e5,0x40a97e / 0x40a189,0x40a81b,0x40a8d0 /
   0x40a230,0x40a85b,0x40a940 / 0x40a96c），而 0x87e89c 恰为 {0x0c,0x10,0x18} 三个。
   另外 0x87e89c 全部 7 处数据引用已清点：0x409488(push 出参)、0x4094a5(slot 0x18)、0x409fff(清零)、
   0x40a12a(slot 0x0c 前的取指针)、0x40a1bb(slot 0x10)、0x40a570(slot 0x0c)、0x40a7a0(仅读取后 ret)。

7. **C4 的排错口径需要收紧一次**：0x38 槽的施加对象在 0x40a189 处是 mov 0x87e8a0,%eax / mov (%eax),%ecx /
   call *0x38(%ecx)，0x08 槽在 0x40a23f 处同样是 0x87e8a0，二者确属 0x87e8a0，与 0x87e89c 无关；
   但 0x87e89c 的 0x0c 槽（0x40a570）与 0x87e8a0 的 0x0c 槽（0x40a166）是两个不同对象的**同一槽号**，
   若只按槽号做归并统计会互相污染，必须按"取 (%reg) 的那条 mov 的基址来源"逐个归属（本报告即按此法）。

