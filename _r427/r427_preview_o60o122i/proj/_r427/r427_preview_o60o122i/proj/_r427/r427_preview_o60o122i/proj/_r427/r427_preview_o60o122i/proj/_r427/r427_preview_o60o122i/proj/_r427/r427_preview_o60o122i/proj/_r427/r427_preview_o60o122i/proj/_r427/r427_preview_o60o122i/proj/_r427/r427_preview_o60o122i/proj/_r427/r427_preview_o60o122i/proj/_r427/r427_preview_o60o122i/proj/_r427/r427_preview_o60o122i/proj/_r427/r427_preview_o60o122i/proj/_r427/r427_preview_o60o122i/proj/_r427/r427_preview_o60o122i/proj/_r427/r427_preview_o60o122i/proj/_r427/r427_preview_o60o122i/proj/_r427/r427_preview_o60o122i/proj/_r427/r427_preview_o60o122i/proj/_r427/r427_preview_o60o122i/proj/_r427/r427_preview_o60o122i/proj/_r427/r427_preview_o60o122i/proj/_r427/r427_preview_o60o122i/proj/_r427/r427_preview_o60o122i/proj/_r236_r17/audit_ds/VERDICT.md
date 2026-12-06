# R236 跨家族只读审计结论（角色=audit，家族=deepseek）

- 审计对象：`ra2bench/gamemd.exe`（sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, 4825360 B）
- 符号表：`out/reverse/symbols.json`（sha256 `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`, 531890 B）
- 脚本：`_r236_r17/audit_ds/audit.py`；原始输出：`_r236_r17/audit_ds/audit.out`（以 `DONE` 结尾）
- 全程只读：仅读上述两文件，仅写本目录；无 detail=True 批量反汇编，单指令逐点 `lib.insn_at`。

## 结论表

| # | 结论 | 我方数字 | 判定 |
|---|---|---|---|
| A1 | 谓词扫出的 COL 恰好 1214 | 1214（但字面 `?A` 读法 = 0） | PASS（谓词文字有缺陷，见下） |
| A2 | 1214 条两两间隔 >= 0x18 | min gap = 0x18，违例 0（1213 对） | PASS |
| A3 | vt 恰好 1214 且与 COL 一一对应 | 1214 vt，一对一、无重复无遗漏 | PASS |
| A4 | 1214 COL 指向 954 个 TD | 954 | PASS |
| A5 | both 非空 954 / 失配 88 / 最低 88 / 最高 82 | 954 / 88 / 88 / 82 | PASS |
| A6 | 未登记 vt = 260，其中 88 条为 TD 最低 COL | 260 / 88 | PASS |
| A7 | 未登记 vt 的 slot0 `sub [esp+4],imm` 形态与 mdisp 一致 | 形态 89，全等 89 | PASS |
| R1 | 把 `bytes(td+8)` 换成 `bytes(td)` 应塌到 0 | 1214 -> 0 | PASS |
| R2 | 删掉「`.text` 指针」条件 vt 应显著变大 | 1214 -> 1218（+4，0.3%） | **FAIL（控制项无区分力）** |
| R3 | 0x7ee8e8 前一条是 COL 且 TD 名以 `?A` 开头 | 前一条 = COL 0x008065d0，TD 名 `.?AVMSAnim@@` | PASS（须按 `.?A` 读） |

**A1~A7 六条主张全部复算成立；反控项 R2 的预期不成立，A1/R3 的谓词文字需要修正。**

## 逐条证据

### A1：COL = 1214 成立，但卡面谓词字面执行得 0

谓词按字面 `bytes_at(td+8)` 以 `b"?A"` 开头，实测为 **0 条**。原因是 MSVC TypeDescriptor 名字前有前导点，实际字节为 `2e 3f 41 56 ...`（`.?AV...`）。改用 `b".?A"` 后得 1214。等价读法：`bytes_at(td+9)` 以 `b"?A"` 开头，同样是 1214。这属于**措辞缺一个字节**，不是结论错误，但照抄卡面谓词的人会得 0 并误判。

- 分布：1214 条的 COL 全在 `.rdata`；TD 全在 `.data`；CHD 全在 `.rdata`；`distinct p = distinct COL = 1214`，`distinct TD = distinct CHD = 954`。
- 敏感性：删掉 CHD 条件得 1216（CHD 条件只排除 2 条）；把名字收紧为 `.?AV`（只留 class、剔掉 struct）得 1212。
- 扫描面：`.rdata` 文件域 0x7e1000..0x812000、`.data` 文件域 0x812000..0x87e000，均 4 字节步进。**注意**：`.data` 虚拟尺寸到 0x b79be4，而文件只覆盖到 0x87e000，尾部约 3 MB 是纯虚拟区不可扫；本轮所有数字都只覆盖文件域。

### A2：互不重叠成立

1213 对间隔，min = 0x18（正好等于一条 COL 的长度，即 260 条 `gap==0x18` 的紧邻组），max = 0x180，`< 0x18` 的违例 **0** 条。间隔直方图与「94 个 TD 拥有 2~7 条 COL」相容。

### A3：一一对应成立

`dword(vt-4)` 落在 COL 集合、且 `dword(vt)` 落在 `.text`（0x401000..0x7e1000）的 vt 恰好 1214 个；vt 全在 `.rdata`。映射 vt -> COL 为单射：拥有 >1 个 vt 的 COL = 0，没有 vt 的 COL = 0，1214 个 COL 与 1214 个 vt 完全双射。

> 我方首轮曾把该谓词误写成 `(vt-4) in colset`（漏了 `dword(`），得到 0 vt 的假 FAIL；已修正，此条为修正后复算结果。

### A4：954 个 TD 成立

`distinct dword(COL+0xc) = 954`。每 TD 的 COL 数直方图：`{1: 860, 2: 10, 3: 6, 4: 76, 5: 1, 7: 1}`；即 94 个 TD 贡献 354 条 COL。**860 个 TD 只有一条 COL**，这是 954 与 1214 之差的主要来源。

### A5：954 / 88 / 88 / 82 全部成立，6 个例外可点名

- `symbols.json` 共 988 个 class，其中 `vtable_va` 与 `col_va` 都非空 = **954**。
- `dword(vtable_va-4) != col_va` = **88**；相等 = 866（= 954-88）。
- 88 个里 `col_va` 是其 TD 下地址**最低**那条 COL = **88/88**（无例外）；`dword(vtable_va-4)` 是**最高**那条 = **82**。
- 88/88 满足 `TD(col_va) == class.type_descriptor_va`，即符号表 TD 与真值一致。
- 88 个的 COL-per-TD 直方图：`{2: 4, 3: 6, 4: 76, 5: 1, 7: 1}` —— 与 A4 的多 COL 组完全吻合：**只有多 COL 的 TD 才可能失配，且除 6 例外都取最高条**。
- 那 6 个（`dword(vt-4)` 取中间条而非最高条）全部是 3-COL 的 Locomotion 类：

| class | vtable_va | col_va | TD 下全部 COL | dword(vt-4) |
|---|---|---|---|---|
| DriveLocomotionClass | 0x7e7eb0 | 0x7ffdd0 | 0x7ffdd0 / 0x7ffde8 / 0x7ffeb0 | 0x7ffde8 |
| DropPodLocomotionClass | 0x7e8278 | 0x800028 | 0x800028 / 0x800040 / 0x8000a8 | 0x800040 |
| JumpjetLocomotionClass | 0x7ecd68 | 0x804c70 | 0x804c70 / 0x804c88 / 0x804cf0 | 0x804c88 |
| ShipLocomotionClass | 0x7f2d8c | 0x809388 | 0x809388 / 0x8093a0 / 0x809408 | 0x8093a0 |
| TeleportLocomotionClass | 0x7f5000 | 0x80c160 | 0x80c160 / 0x80c178 / 0x80c1e0 | 0x80c178 |
| WalkLocomotionClass | 0x7f69f8 | 0x80d228 | 0x80d228 / 0x80d240 / 0x80d2a8 | 0x80d240 |

它们的 vtable 实际绑定的是**中间**那条 COL（对应第二套 vtable），不是最高条。所以「符号表一律取最高 COL」这句话对 82/88 成立，对 6 个 Locomotion 类不成立 —— 卡面已声明这 6 个是例外，我方判定一致，并补充了它们的姓名。

### A6：260 与 88 成立

`|vtset - registered| = 1214 - 954 = 260`，且 `|registered - vtset| = 0`（符号表里的 vtable 全在 A3 集合内，无幽灵项）。260 条未登记 vt 中，其 COL 是该 TD **最低** COL 的 = **88**，与 A5 的 88 个失配类完全对应：符号表登记了「非最低」那条，最低那条的 vt 就落进未登记池。

### A7：形态 89 条，imm 与 mdisp 全等 89/89

先把「slot0 的字节」定死：vt 槽里存的是指针（如 0x7ee8e8 的槽字节 `60eb5c00`，其 slot0 = 0x5ceb60），因此「slot0 的字节」只能理解为 **slot0 函数体首位字节**（`bytes_at(dword(vt))`）。两种读法都跑了：

- 读法 A（槽内指针字节）：`83/81 6c 24 04` 形态 **0** 条 —— 指针字节不可能是这条指令，此读法无意义。
- 读法 B（slot0 函数体，采用）：260 条未登记 vt 中
  - `83 6c 24 04 imm8`（`sub dword ptr [esp+4], imm8`）= **88** 条
  - `81 6c 24 04 imm32` = **1** 条
  - 合计 **89** 条；其中 `imm == dword(COL+4)`（mdisp）= **89 条，0 失配**。
- 对照：954 条已登记 vt 中该形态 **0** 条；全部 1214 vt 中也是 89 条。
- 样本：`vt=0x7e1f34 col=0x7fb008 mdisp=4 slot0=0x4105e0 -> sub dword ptr [esp+4], 4`。
- 附带观察（仅报数，不展开）：这 89 条的 COL mdisp 只取小值，未登记组 mdisp 直方图为 `{4:79, 12:78, 8:78, 0:12, 24:6, ...}`，说明 adjustor thunk 的 imm 就是 mdisp 本身。

结论：**该形态中 imm == mdisp 成立，89/89，无一例外。**

### R1：塌到 0，成立

同一套谓词、`name_off` 改成 0 后：`b".?A" @ td` = 0 条，`b"?A" @ td` = 0 条。TD 首 4 字节是 `94 95 7f 00`（vftable 指针），第 9 字节起才是名字。区分力充分。

### R2：预期不成立 —— 该条件几乎无区分力

删掉「`dword(vt)` 是 `.text` 指针」后 vt 从 1214 变为 **1218**，只多 4 条（+0.3%），远非「显著变大」。4 条多余项全部是同一个假 COL 造成的：

```
vt=0x877000 col=0x800040 slot0=0x10000c0
vt=0x877010 col=0x800040 slot0=0x10000c0
vt=0x87b17c col=0x800040 slot0=0x10000c0
vt=0x87b18c col=0x800040 slot0=0x10000c0
```

`0x10000c0` 落在 `.text` 之外（低于镜像基址 0x400000，是不可重定位的绝对常量），说明这是一个「看着像 COL」的假阳性 COL 0x800040 被 4 个数据槽引用。因此：该条件**不是**宽松过滤器，而是**显式剔除一个特定假 COL** 的护栏；它保守（只多 4 条），但严格来说**不能声称「删掉后显著变大」**。这是我方给出 FAIL 的唯一一条。

### R3：成立（但同样要按 `.?A` 读）

```
dword(0x7ee8e8-4) = 0x008065d0   is_a_COL = True
COL 0x8065d0 bytes = 0x00000000 0x00000000 0x00000000 0x00830088 0x008065d0
td = 0x00830088 ; cstr(td+8) = b'.?AVMSAnim@@'
dword(TD) = 0x007f9594 (type_info vftable) ; vfunc_count = 1 ; mdisp = 0
slot0 = 0x005ceb60
```

`cstr(td)` 直接读会得到 `b'\x94\x95\x7f'`（因为名字在 `td+8`），必须用 `cstr(td+8)`。名字以 `.?A` 开头（字面 `?A` 不以之为开头）。

## 最小可复算命令

以下命令全部自包含，只读，单条即出全部证据（工作目录 `ra2campaign-forge`）。

**1) A1 / A2 / A4（COL 数、间隔、TD 数）**

```bash
python3 -c "
import sys;sys.path.insert(0,'_r232_r17');from lib import *
S=[s for s in SECS if s[0] in('.rdata','.data')]
cols=sorted(b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4)
 if dword(b+o)==0 and (lambda t:(t is not None and sec_of(t) in('.rdata','.data')
 and bytes_at(t+8,3)==b'.?A'))(dword(b+o+0xc))
 and (lambda h:(h is not None and sec_of(h) in('.rdata','.data') and dword(h+8) is not None
 and 1<=dword(h+8)<=64 and dword(h+0xc) not in(None,0)))(dword(b+o+0x10)))
g=[cols[i+1]-cols[i] for i in range(len(cols)-1)]
print('COL',len(cols),'TD',len({dword(c+0xc) for c in cols}),'mingap',hex(min(g)),'viol',sum(1 for x in g if x<0x18))"
```

期望 `COL 1214 TD 954 mingap 0x18 viol 0`。

**2) A3 / A6（vt 数、双射、未登记 260）**

```bash
python3 -c "
import sys,json;sys.path.insert(0,'_r232_r17');from lib import *
S=[s for s in SECS if s[0] in('.rdata','.data')]
cols={b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4)
 if dword(b+o)==0 and (lambda t:(t is not None and sec_of(t) in('.rdata','.data')
 and bytes_at(t+8,3)==b'.?A'))(dword(b+o+0xc))
 and (lambda h:(h is not None and sec_of(h) in('.rdata','.data') and dword(h+8) is not None
 and 1<=dword(h+8)<=64 and dword(h+0xc) not in(None,0)))(dword(b+o+0x10))}
vt={b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4)
 if dword(b+o-4) in cols and dword(b+o) is not None and TEXT_VA0<=dword(b+o)<TEXT_VA1}
reg={int(c['vtable_va'],16) for c in json.load(open('out/reverse/symbols.json'))['classes'].values()
 if c.get('vtable_va') and c.get('col_va')}
print('vt',len(vt),'bijective',{dword(x-4) for x in vt}==cols,'unreg',len(vt-reg),'phantom',len(reg-vt))"
```

期望 `vt 1214 bijective True unreg 260 phantom 0`。

**3) A5 / A6 的 88 与 82**

```bash
python3 -c "
import sys,json,collections;sys.path.insert(0,'_r232_r17');from lib import *
S=[s for s in SECS if s[0] in('.rdata','.data')]
cols=sorted(b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4)
 if dword(b+o)==0 and (lambda t:(t is not None and sec_of(t) in('.rdata','.data')
 and bytes_at(t+8,3)==b'.?A'))(dword(b+o+0xc))
 and (lambda h:(h is not None and sec_of(h) in('.rdata','.data') and dword(h+8) is not None
 and 1<=dword(h+8)<=64 and dword(h+0xc) not in(None,0)))(dword(b+o+0x10)))
td=collections.defaultdict(list)
[td[dword(c+0xc)].append(c) for c in cols]
[td[k].sort() for k in td]
cl=json.load(open('out/reverse/symbols.json'))['classes']
both={k:v for k,v in cl.items() if v.get('vtable_va') and v.get('col_va')}
mis=[(k,int(v['vtable_va'],16),int(v['col_va'],16)) for k,v in both.items() if dword(int(v['vtable_va'],16)-4)!=int(v['col_va'],16)]
print('both',len(both),'mis',len(mis),
 'low',sum(1 for k,a,c in mis if td[dword(c+0xc)][0]==c),
 'high',sum(1 for k,a,c in mis if dword(a-4)==td[dword(c+0xc)][-1]))"
```

期望 `both 954 mis 88 low 88 high 82`。

**4) A7（形态 89，全等 89）**

```bash
python3 -c "
import sys,json,struct;sys.path.insert(0,'_r232_r17');from lib import *
S=[s for s in SECS if s[0] in('.rdata','.data')]
cols={b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4)
 if dword(b+o)==0 and (lambda t:(t is not None and sec_of(t) in('.rdata','.data')
 and bytes_at(t+8,3)==b'.?A'))(dword(b+o+0xc))
 and (lambda h:(h is not None and sec_of(h) in('.rdata','.data') and dword(h+8) is not None
 and 1<=dword(h+8)<=64 and dword(h+0xc) not in(None,0)))(dword(b+o+0x10))}
vt={b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4)
 if dword(b+o-4) in cols and dword(b+o) is not None and TEXT_VA0<=dword(b+o)<TEXT_VA1}
reg={int(c['vtable_va'],16) for c in json.load(open('out/reverse/symbols.json'))['classes'].values()
 if c.get('vtable_va') and c.get('col_va')}
n=e=0;bad=[]
for v in vt-reg:
    b=bytes_at(dword(v),8); im=None
    if b[:4]==b'\x83\x6c\x24\x04': im=struct.unpack('<b',b[4:5])[0]
    elif b[:4]==b'\x81\x6c\x24\x04': im=struct.unpack('<i',b[4:8])[0]
    if im is None: continue
    n+=1; md=dword(dword(v-4)+4)
    if im==md: e+=1
    else: bad.append((hex(v),im,md))
print('shape',n,'eq',e,'bad',bad[:4])"
```

期望 `shape 89 eq 89 bad []`。

**5) R1（塌到 0）**

```bash
python3 -c "
import sys;sys.path.insert(0,'_r232_r17');from lib import *
S=[s for s in SECS if s[0] in('.rdata','.data')]
f=lambda o:b+o
c8=cb=0
for n,v,vs,r,rs,b in S:
 for o in range(0,rs-3,4):
  p=b+o
  if dword(p)!=0: continue
  t=dword(p+0xc)
  if t is None or sec_of(t) not in('.rdata','.data'): continue
  h=dword(p+0x10)
  if h is None or sec_of(h) not in('.rdata','.data'): continue
  if dword(h+8) is None or not 1<=dword(h+8)<=64 or dword(h+0xc) in(None,0): continue
  if bytes_at(t+8,3)==b'.?A': c8+=1
  if bytes_at(t,3)==b'.?A': cb+=1
print('td+8',c8,'td',cb)" 
```

期望 `td+8 1214 td 0`。

**6) R2（1214 -> 1218，只多 4）**

```bash
python3 -c "
import sys;sys.path.insert(0,'_r232_r17');from lib import *
S=[s for s in SECS if s[0] in('.rdata','.data')]
cols={b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4)
 if dword(b+o)==0 and (lambda t:(t is not None and sec_of(t) in('.rdata','.data')
 and bytes_at(t+8,3)==b'.?A'))(dword(b+o+0xc))
 and (lambda h:(h is not None and sec_of(h) in('.rdata','.data') and dword(h+8) is not None
 and 1<=dword(h+8)<=64 and dword(h+0xc) not in(None,0)))(dword(b+o+0x10))}
allv={b+o for n,v,vs,r,rs,b in S for o in range(0,rs-3,4) if dword(b+o-4) in cols and dword(b+o) is not None}
txt={x for x in allv if TEXT_VA0<=dword(x)<TEXT_VA1}
print('no-text-clause',len(allv),'with-clause',len(txt))
print('extras',[(hex(x),hex(dword(x-4)),hex(dword(x))) for x in sorted(allv-txt)])"
```

期望 `no-text-clause 1218 with-clause 1214`，extras 为 4 条 `0x10000c0`。

**7) R3（0x7ee8e8）**

```bash
python3 -c "
import sys;sys.path.insert(0,'_r232_r17');from lib import *
c=dword(0x7ee8e8-4);t=dword(c+0xc)
print('col',hex(c),'td',hex(t),'name',cstr(t+8,64),'dword(td)',hex(dword(t)),'mdisp',dword(c+4),'n',dword(dword(c+0x10)+8))"
```

期望 `col 0x8065d0 td 0x830088 name b'.?AVMSAnim@@' ...`。

## 需要提请注意的三处措辞纠正

1. **A1 谓词**：`bytes(td+8)` 以 `"?A"` 开头 -> 实测 0 条；正确写法是 `".?A"`（或 `bytes(td+9)` 以 `"?A"` 开头）。数字 1214 不变。
2. **R3 判据**：同理，TD 名以 `".?A"` 开头；且必须读 `td+8` 而不是 `td`。
3. **R2 预期**：删掉 `.text` 条件只从 1214 涨到 1218，不构成「显著变大」。该条件的作用是剔除一个被 4 个数据槽引用的假 COL `0x800040`（其槽值 `0x10000c0` 低于镜像基址）。

## 边界声明

- 所有扫描仅覆盖 `.rdata` 与 `.data` 的**文件域**；`.data` 有约 3 MB 虚拟尾部（文件到 0x87e000，虚拟到 0xb79be4）未纳入，若主张「全镜像」则严格来说该尾部不可验证（不可复现的运行时数据）。本轮按文件域复算，卡面数字全部命中。
- 未追查 harness / re_guardian / re-tool / 历史轮次等元数据；未修改任何托管文件。
