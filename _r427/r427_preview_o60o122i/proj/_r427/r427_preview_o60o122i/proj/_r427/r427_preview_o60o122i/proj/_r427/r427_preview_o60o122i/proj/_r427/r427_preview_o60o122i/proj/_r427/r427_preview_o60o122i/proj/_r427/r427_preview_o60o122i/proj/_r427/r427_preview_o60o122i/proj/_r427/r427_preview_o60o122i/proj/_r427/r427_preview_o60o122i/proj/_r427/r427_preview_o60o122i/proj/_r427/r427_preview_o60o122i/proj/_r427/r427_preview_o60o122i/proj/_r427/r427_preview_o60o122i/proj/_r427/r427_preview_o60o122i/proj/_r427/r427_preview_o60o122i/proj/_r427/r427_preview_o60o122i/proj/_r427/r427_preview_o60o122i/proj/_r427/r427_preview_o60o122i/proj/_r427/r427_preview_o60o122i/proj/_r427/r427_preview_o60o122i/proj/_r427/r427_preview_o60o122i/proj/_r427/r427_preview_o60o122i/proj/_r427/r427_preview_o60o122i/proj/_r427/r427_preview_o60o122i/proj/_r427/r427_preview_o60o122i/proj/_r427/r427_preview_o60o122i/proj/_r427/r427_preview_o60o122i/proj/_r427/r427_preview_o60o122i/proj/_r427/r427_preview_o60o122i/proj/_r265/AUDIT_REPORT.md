# R265 跨家族只读审计报告：AudioEvents 簇六条断言独立复核

- 角色：audit（家族 deepseek，只读）
- 目标：`ra2bench/gamemd.exe`
- 文件大小 4825360 B，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 段表（pefile 实测，ImageBase=0x400000）：

```
.text    VA=0x401000 VirtSize=0x3df38d RawPtr=0x1000 RawSize=0x3e0000
.rdata   VA=0x7e1000 VirtSize=0x30074  RawPtr=0x3e1000 RawSize=0x31000
.data    VA=0x812000 VirtSize=0x367be4 RawPtr=0x412000 RawSize=0x6c000
.rsrc    VA=0xb7a000 VirtSize=0x18128  RawPtr=0x47e000 RawSize=0x19000
.detour  VA=0xb93000 VirtSize=0x2718   RawPtr=0x497000 RawSize=0x3000
```

扫描窗口说明：`.text` 的文件实体是 0x3e0000 字节（0x401000..0x7e1000），比 `VirtSize` 终址 0x7e038d 多 0xc73 字节填充，本报告全部立即数扫描都覆盖这 4063232 字节（含填充），并已用「全镜像各段扫描」交叉确认无第二处引用。

---

## 断言 1：`.data` 实体只到 0x87e000，0x87e180 起为未初始化 BSS

结论：**TRUE**

实测四个数：

| 字段 | 值 |
|---|---|
| VirtualAddress | 0x812000 |
| Misc_VirtualSize | 0x367be4 |
| PointerToRawData | 0x412000 |
| SizeOfRawData | 0x6c000 |

- 文件实体覆盖 VA 0x812000..0x87e000（0x812000+0x6c000）。
- 未初始化尾部 = 0x367be4 - 0x6c000 = **0x2FBBE4 = 3128292 字节**（虚拟区间延续到 0xb79be4，与 .rsrc 0xb7a000 之间还有 0x41c 字节空隙，不重叠）。
- 0x87e180 落在实体末尾之后 0x180 字节处，属零填充尾部；0x87e2b4 亦然。

复算命令：

```bash
python3 -c "
import pefile
p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=p.OPTIONAL_HEADER.ImageBase
for s in p.sections: print(s.Name.rstrip(b'\x00').decode(),hex(s.VirtualAddress+IB),hex(s.Misc_VirtualSize),hex(s.PointerToRawData),hex(s.SizeOfRawData))
d=[s for s in p.sections if s.Name.startswith(b'.data')][0]
print('tail',hex(d.Misc_VirtualSize-d.SizeOfRawData),d.Misc_VirtualSize-d.SizeOfRawData)"
```

---

## 断言 2：14 个槽在 `.text` 内的小端 4 字节立即数出现次数（合计 154）

结论：**TRUE（14 个数逐项一致，合计 154）**

| 槽 | 主会话 | 我的实测 |
|---|---|---|
| 0x87e180 | 38 | **38** |
| 0x87e250 | 7 | **7** |
| 0x87e1b8 | 4 | **4** |
| 0x87e28c | 18 | **18** |
| 0x87e290 | 4 | **4** |
| 0x87e294 | 14 | **14** |
| 0x87e298 | 12 | **12** |
| 0x87e29c | 3 | **3** |
| 0x87e2a0 | 27 | **27** |
| 0x87e2a4 | 3 | **3** |
| 0x87e2a8 | 13 | **13** |
| 0x87e2ac | 4 | **4** |
| 0x87e2b0 | 3 | **3** |
| 0x87e2b4 | 4 | **4** |
| 合计 | 154 | **154** |

方法学注记（重要，影响后续地址解读）：`find` 命中位置是**指令内 disp32 字段的偏移**，不是指令首字节；两者相差 1~3 字节，随寻址形式而变。例如 0x87e2b4 的 4 个命中 0x4041e1 / 0x404206 / 0x4046d8 / 0x4046e8 分别对应指令 0x4041e0（`a1`）、0x404204（`c7 05`）、0x4046d6（`89 3d`）、0x4046e6（`89 3d`）。下文凡主会话给出的是命中偏移、我给出的是指令首址时，均按此换算，语义同一，不算实质分歧。

复算命令：

```bash
python3 -c "
import pefile,struct
p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=p.OPTIONAL_HEADER.ImageBase
raw=open('ra2bench/gamemd.exe','rb').read()
t=[s for s in p.sections if s.Name.startswith(b'.text')][0]
tb=raw[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];tva=t.VirtualAddress+IB
S=[0x87e180,0x87e250,0x87e1b8,0x87e28c,0x87e290,0x87e294,0x87e298,0x87e29c,0x87e2a0,0x87e2a4,0x87e2a8,0x87e2ac,0x87e2b0,0x87e2b4]
tot=0
for a in S:
    pat=struct.pack('<I',a);n=0;i=tb.find(pat)
    while i!=-1: n+=1;i=tb.find(pat,i+1)
    tot+=n;print(hex(a),n)
print('TOTAL',tot)"
```

---

## 断言 3：0x87e294 是「audio 类对象指针」，不是常量标签

结论：**(a) TRUE，(b) TRUE，(c) TRUE，(d) TRUE**；但「10 处 cmp」的计数需修正为 **9 处 cmp + 1 处同形式写**（详见不一致清单第 3 条）。另「工厂对象」这一功能性命名属**推断**，我只验证到「0x4011c0 对字面量 "audio" 构造出的对象指针，并被各对象 +0xc 字段当作类标记比较」。

### (a) 0x403ed0 的 edx 确实落到 0x87e294：TRUE

```
00403ed0  push esi
00403ed1  push edi
00403ed2  mov  edi,ecx
00403ed4  mov  esi,edx            ; esi = edx（入参）
00403ed6  mov  ecx,0x87e180
00403edb  call 0x4072c0
00403ee0  mov  ecx,0x87e250
00403ee5  call 0x4072c0
00403eea  mov  ecx,0x87e1b8
00403eef  mov  DWORD PTR ds:0x87e294,esi   ; 唯一写入点
00403ef5  mov  DWORD PTR ds:0x87e29c,edi
```
`esi=edx`（0x403ed4）→ 0x403eef 原样存入 0x87e294，指令原文与语义均成立。0x87e294 在全镜像内共 14 处 4 字节引用，其中**写只有 0x403eef 这一处**（opcode `89 35`），其余为读（0x403f00、0x403f65、0x4064bd）或 `[reg+0xc]` 形式。

### (b) 0x403ed0 只有 0x406d09 一个 call 站点：TRUE

- rel32 `E8` 反扫全 `.text`：`call 0x403ed0` **仅 1 处 = 0x406d09**。
- 地址立即数扫描（全段）：`0x403ed0` 作为 4 字节立即数出现 **0 次**（不在任何 vtable / 函数指针表里）。
- 限制说明：此结论只排除「直接 rel32 调用 + 地址立即数」，不排除运行期计算出的间接调用；本样本未见该类手法。

### (c) 0x87e724 的写入点只有两处：TRUE（指令首址为 0x406cef 与 0x406d84）

0x87e724 全镜像共 4 处 4 字节引用：

| 指令首址 | 原文 | 性质 |
|---|---|---|
| 0x406cef | `a3 24 e7 87 00` → `mov ds:0x87e724,eax` | **写** |
| 0x406cfd | `8b 15 24 e7 87 00` → `mov edx,ds:0x87e724` | 读 |
| 0x406d75 | `8b 0d 24 e7 87 00` → `mov ecx,ds:0x87e724` | 读 |
| 0x406d84 | `89 35 24 e7 87 00` → `mov ds:0x87e724,esi` | **写** |

即只有 0x406cef 与 0x406d84 两处写（主会话写的 0x406cf0 / 0x406d86 是同一指令的 disp 字段偏移）。

调用链原文（0x406cd9..0x406d09）：

```
00406ce1  xor  edx,edx
00406ce3  mov  ecx,0x81626c        ; "audio"
00406ce8  call 0x4011c0            ; eax = 返回值
00406ced  cmp  eax,edi
00406cef  mov  ds:0x87e724,eax     ; 存返回值
00406cfd  mov  edx,ds:0x87e724     ; edx = 对象指针
00406d03  mov  ecx,ds:0x87e728
00406d09  call 0x403ed0            ; edx -> 0x87e294
```
0x4011c0 只有 1 个 call 站点 = 0x406ce8，符合「0x87e724 是 0x4011c0 的返回值」。
0x4011c0 内部：`sub esp,0x2c0`；`push 0x124; call 0x7c8e17`（分配 0x124=292 字节）；`ecx=0x49`（73 dword=292 字节）`rep stos` 清零；再用 `repnz scas` 量 strlen 后 `rep movs` 把 ecx 指向的字符串拷到栈缓冲，`push 0x2e`（'.') + `call 0x7c8df0`（按 '.' 切分）。故其入参 ecx 是**字符串**，本例即 `0x81626c`。

### (d) 0x81626c 的字面量：TRUE，为 `"audio"`

`.rdata` 原始字节：`0x81624c: "AudioEvents : %05d - Max: %05d"`，`0x81626c: "audio"`（NUL 结尾；注意 0x81626c 与 0x81624c 相距 0x20，落在同一字符串区，不是 0x81624c 的子串）。

### 「10 处 cmp [reg+0xc],0x87e294」的逐条原文（实测 9 条 cmp，1 条同形式写）

| 地址 | 指令原文 |
|---|---|
| 0x40580e | `81 78 0c 94 e2 87 00` cmp DWORD PTR [eax+0xc],0x87e294 |
| 0x405c19 | `81 78 0c 94 e2 87 00` cmp DWORD PTR [eax+0xc],0x87e294 |
| 0x405d59 | `81 78 0c 94 e2 87 00` cmp DWORD PTR [eax+0xc],0x87e294 |
| 0x405e9a | `81 78 0c 94 e2 87 00` cmp DWORD PTR [eax+0xc],0x87e294 |
| 0x405fe0 | `81 7f 0c 94 e2 87 00` cmp DWORD PTR [edi+0xc],0x87e294 |
| 0x406070 | `81 7e 0c 94 e2 87 00` cmp DWORD PTR [esi+0xc],0x87e294 |
| 0x4060f0 | `81 79 0c 94 e2 87 00` cmp DWORD PTR [ecx+0xc],0x87e294 |
| 0x406139 | `81 79 0c 94 e2 87 00` cmp DWORD PTR [ecx+0xc],0x87e294 |
| 0x406179 | `81 79 0c 94 e2 87 00` cmp DWORD PTR [ecx+0xc],0x87e294 |
| 0x405be2 | `c7 41 0c 94 e2 87 00` **mov** DWORD PTR [ecx+0xc],0x87e294 |

第 10 条是**写**不是比：0x405be0..0x405bf1 为某对象初始化器——`xor eax,eax; mov [ecx+0xc],0x87e294; mov [ecx],eax; mov [ecx+4],eax; mov [ecx+8],eax; ret`，把类标记写进新对象 +0xc。故「把对象+0xc 与此指针比较」的确切条数为 **9**，加上这 1 条写入共 10 处该形式引用（14 处总引用的其余 4 处：0x403eef 写、0x403f00 读、0x403f65 读、0x4064bd 读）。

复算命令：

```bash
python3 -c "
import pefile,struct
p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=p.OPTIONAL_HEADER.ImageBase
raw=open('ra2bench/gamemd.exe','rb').read()
t=[s for s in p.sections if s.Name.startswith(b'.text')][0]
tb=raw[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];tva=t.VirtualAddress+IB
pat=struct.pack('<I',0x403ed0)
n=0
for i in range(len(tb)-5):
    if tb[i]==0xE8 and tva+i+5+struct.unpack_from('<i',tb,i+1)[0]==0x403ed0: print('call at',hex(tva+i));n+=1
print('n=',n)
for a in (0x87e724,0x87e294,0x403ed0):
    q=struct.pack('<I',a);h=[];i=raw.find(q)
    while i!=-1: h.append(hex(i));i=raw.find(q,i+1)
    print(hex(a),len(h),h[:6])"
i686-w64-mingw32-objdump -d -M intel --start-address=0x403ed0 --stop-address=0x403f00 ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x406cd9 --stop-address=0x406d10 ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x405be0 --stop-address=0x405bf4 ra2bench/gamemd.exe
for a in 0x40580e 0x405c19 0x405d59 0x405e9a 0x405fe0 0x406070 0x4060f0 0x406139 0x406179; do \
  i686-w64-mingw32-objdump -d -M intel --start-address=$a --stop-address=$(printf '0x%x' $((a+7))) ra2bench/gamemd.exe | sed -n '8p'; done
python3 -c "
import pefile;p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=p.OPTIONAL_HEADER.ImageBase
raw=open('ra2bench/gamemd.exe','rb').read()
for va in (0x81624c,0x81626c):
    r=va-IB;s=[x for x in p.sections if x.VirtualAddress<=r<x.VirtualAddress+x.SizeOfRawData][0]
    print(hex(va),raw[s.PointerToRawData+r-s.VirtualAddress:][:40].split(b'\x00')[0])"
```

---

## 断言 4：0x87e28c = AudioEvents 当前计数，0x87e290 = 历史最大值

结论：**(a) TRUE (b) TRUE（引用指令在 0x406783）(c) TRUE (d) TRUE（序列实际范围 0x405246..0x40525f）**

(a) 0x81624c 原始字节 = `AudioEvents : %05d - Max: %05d`，TRUE。
(b) 0x81624c 作为 4 字节立即数在**全镜像**只出现 **1 次**（0x406784，即 `push 0x81624c` 的 disp 字段；指令首址 **0x406783**）。
(c) 原文：

```
00406765  sub  esp,0xc8
00406772  mov  eax,ds:0x87e290      ; max
00406777  mov  ecx,ds:0x87e28c      ; cur
0040677d  push eax                  ; 先压 max
0040677e  push ecx                  ; 再压 cur
0040677f  lea  edx,[esp+0xc]        ; 栈缓冲
00406783  push 0x81624c             ; 格式串
00406788  push edx
00406789  call 0x7c8ef4             ; sprintf 类，317 个 call 站点
0040678e  add  esp,0x10             ; 4 个实参，确认
```
cdecl 逆序压栈 ⇒ 实参依次为 (buf, fmt, **0x87e28c**, **0x87e290**)，即「AudioEvents :」后填当前计数、「Max:」后填历史最大值 —— 与断言语义一致。注意压栈顺序是 max 先、cur 后，若只数「顺序 push」易误读，实参位次由 `add esp,0x10` 与 `%05d` 顺序唯一确定。
(d) 原文（0x405240 实为上一段判断的 `je 0x4052cb`，计数序列从 0x405246 起）：

```
00405240  je   0x4052cb            ; 不属于本序列
00405246  mov  eax,ds:0x87e28c     ; cur
0040524b  mov  ecx,ds:0x87e290     ; max
00405251  inc  eax                 ; ++cur
00405252  cmp  eax,ecx
00405254  mov  ds:0x87e28c,eax     ; 写回 cur
00405259  jle  0x405260            ; 不更大 => 跳过
0040525b  mov  ds:0x87e290,eax     ; 更大才更新 max
```
语义「inc 当前值、与最大值比较、仅当更大时更新最大值」完全成立。
补充：0x87e28c 的写点共 6 处（0x404059、0x404452、0x404df8、0x404e13、0x405254、0x404fb0）；0x87e290 的写点只有 1 处（0x40525b）。0x405240 不是函数入口（无 call 指向它），属内联代码。

复算命令：

```bash
i686-w64-mingw32-objdump -d -M intel --start-address=0x406765 --stop-address=0x406792 ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x405246 --stop-address=0x405260 ra2bench/gamemd.exe
python3 -c "
import pefile,struct
p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=p.OPTIONAL_HEADER.ImageBase
raw=open('ra2bench/gamemd.exe','rb').read()
for a in (0x81624c,0x87e290,0x87e28c):
    q=struct.pack('<I',a);h=[];i=raw.find(q)
    while i!=-1: h.append(hex(i));i=raw.find(q,i+1)
    print(hex(a),len(h),h)"
```

---

## 断言 5：0x87e2b4 是 0x4041d0 的重入保护

结论：**TRUE（四个地址的指令原文全部对得上；未发现把 0x87e2b4 写成非 0 非 1 值的路径）**

```
004041e0  a1 b4 e2 87 00        mov  eax,ds:0x87e2b4
004041e5  85 c0                 test eax,eax
004041e7  0f 85 03 05 00 00     jne  0x4046f0          ; 非零 -> 提前返回
...
00404204  c7 05 b4 e2 87 00 01 00 00 00  mov DWORD PTR ds:0x87e2b4,0x1   ; 无条件写 1
...
004046d6  89 3d b4 e2 87 00     mov  DWORD PTR ds:0x87e2b4,edi   ; edi=0
004046dc  5f 5e 5d 5b           pop edi,esi,ebp,ebx
004046e0  83 c4 08              add  esp,0x8
004046e3  c3                    ret
004046e4  33 ff                 xor  edi,edi
004046e6  89 3d b4 e2 87 00     mov  DWORD PTR ds:0x87e2b4,edi   ; edi=0
004046ec  5f 5e 5d 5b           pop edi,esi,ebp,ebx
004046f0  83 c4 08              add  esp,0x8
004046f3  c3                    ret
```

细节与核验：

1. 0x4046f0 是共享出口（`add esp,0x8; ret`），0x4046e6 的写 0 之后也走 0x4046f0 这条尾巴（0x4046ec..0x4046ef 四个 pop 后落到 0x4046f0）。0x4041da（0x87e2a0==0）与 0x4041e7（重入）两条早退都跳 0x4046f0，跳不进 0x4046d6/0x4046e6。指向这三个地址的全部跳转实测：`0x4041da→0x4046f0`、`0x4041e7→0x4046f0`、`0x4045a0→0x4046e4`、`0x4045b4→0x4046c6`、`0x4045c2→0x4046c6`、`0x40468d→0x4046c6`。
2. 0x404204 的写 1 在 0x4041ed..0x404204 之间无分支（只有 `mov ecx`、`push`、`mov esi`、`inc ecx`、`cmp`、`push edi`），故只要通过了 0x4041e7 的重入检查就必然写 1。
3. 两处写 0 都是 `mov ds:0x87e2b4,edi`，即写的是 **edi 寄存器的当前值**，不是立即数 0。可执行路径上 edi 恒为 0：
   - 0x404678 `xor edi,edi` 到 0x4046d6 之间只有 `cmp/test/je/jne/`几个 call 与 `mov [esi+..]`、`call 0x404dd0`、`mov esi,[esp+0x10]`、`cmp esi,0x87e180`、`jne`，无任何指令改写 edi；
   - 0x4045a6 `xor edi,edi` 是进入 0x4045a8 主循环的唯一非回边入口（回边 0x4046d0 `jne 0x4045a8` 时 edi 刚落盘为 0）；
   - 中间那段把 edi 当链表游标的代码（0x404610 `mov edi,ds:0x87e180`、0x404643 `mov edi,ebp`）出口一律汇聚到 0x404671，其首两句就是 `call 0x404700` 后的 `xor edi,edi`（0x404678），不存在带非零 edi 直达 0x4046d6/0x4046e6 的边。
   - 其间被调函数均为 MSVC i386 编译产物，edi 为 callee-saved，不会静默破坏该值。
   ⇒ 实际写入值只有 **1**（0x404204）与 **0**（0x4046d6 / 0x4046e6），**无 非 0 非 1 写入路径**。
4. 顺带确认 0x87e2b4 不与相邻槽冲突：0x87e2b0 是独立计数器（0x40439e/0x4043a5 读改写 `inc`，0x4044d1 读），上文提到的 `[esi+0xb0]` 属对象字段，不是该全局。

复算命令：

```bash
i686-w64-mingw32-objdump -d -M intel --start-address=0x4041e0 --stop-address=0x404210 ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x4046c6 --stop-address=0x4046f4 ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x404671 --stop-address=0x40468f ra2bench/gamemd.exe
python3 -c "
import pefile,struct
p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=p.OPTIONAL_HEADER.ImageBase
raw=open('ra2bench/gamemd.exe','rb').read()
t=[s for s in p.sections if s.Name.startswith(b'.text')][0]
tb=raw[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];tva=t.VirtualAddress+IB
T={0x4046c6,0x4046d6,0x4046e6,0x4046f0}
for i in range(len(tb)-6):
    b=tb[i];d=None;L=None
    if b==0xE9: d=struct.unpack_from('<i',tb,i+1)[0];L=5
    elif 0x70<=b<=0x7F: d=struct.unpack_from('<b',tb,i+1)[0];L=2
    elif b==0x0F and 0x80<=tb[i+1]<=0x8F: d=struct.unpack_from('<i',tb,i+2)[0];L=6
    if d is not None and tva+i+L+d in T: print(hex(tva+i),'->',hex(tva+i+L+d))"
```

---

## 断言 6：0x87e298 是定长块池管理器，两次 0x4074d0 的实参

结论：**TRUE**。第二次实测 `ecx=0xc8=200`、`edx=0x64=100`，与主会话预期一致，栈偏移推导无误。

构造现场（0x403f29..0x403f51）：

```
00403f29  68 00 20 00 00     push 0x2000
00403f2e  68 c8 00 00 00     push 0xc8
00403f33  ba 00 00 10 00     mov  edx,0x100000
00403f38  e8 a3 da ff ff     call 0x4019e0
00403f3d  ba 80 02 00 00     mov  edx,0x280
00403f42  b9 2c 01 00 00     mov  ecx,0x12c
00403f47  a3 98 e2 87 00     mov  ds:0x87e298,eax      ; 管理器对象指针
00403f4c  e8 7f 35 00 00     call 0x4074d0
00403f51  a3 a8 e2 87 00     mov  ds:0x87e2a8,eax      ; 另一个池 300 × 0x280
```

0x4019e0 内部逐条核对：

```
004019e0  53 55 56 57           push ebx,ebp,esi,edi
004019e4  8b ea                 mov  ebp,edx          ; ebp = 0x100000
004019e6  8b f1                 mov  esi,ecx          ; esi = 入参 ecx（调用点为 0x87e1b8）
004019e8  68 e8 00 00 00        push 0xe8             ; 分配 0xe8 = 232 字节头
004019ed  e8 25 74 3c 00        call 0x7c8e17         ; malloc 类
004019f2  8b d8                 mov  ebx,eax
004019f4  b9 3a 00 00 00        mov  ecx,0x3a         ; 0x3a dword = 232 字节
004019f9  33 c0                 xor  eax,eax
004019fb  8b fb                 mov  edi,ebx
004019fd  f3 ab                 rep stos DWORD PTR es:[edi],eax    ; 清零
004019ff  8b 44 24 1c           mov  eax,[esp+0x1c]   ; = 第一个 push 的 0x2000
00401a03  89 33                 mov  [ebx],esi        ; [ebx] = 入参 ecx
00401a05  89 43 18              mov  [ebx+0x18],eax   ; [ebx+0x18] = 0x2000
00401a08  83 c4 04              add  esp,0x4
00401a0b  8d 70 1c              lea  esi,[eax+0x1c]   ; esi = 0x2000+0x1c = 0x201c
00401a0e  8b c5                 mov  eax,ebp          ; 0x100000
00401a10  99                    cdq
00401a11  f7 fe                 idiv esi              ; eax = 0x100000/0x201c
00401a13  8b d6                 mov  edx,esi          ; edx = 0x201c
00401a15  8b c8                 mov  ecx,eax          ; ecx = 商 = 127
00401a17  e8 b4 5a 00 00        call 0x4074d0         ; 第 1 次
00401a1c  8b 4c 24 14           mov  ecx,[esp+0x14]   ; = 第二个 push 的 0xc8
00401a20  ba 64 00 00 00        mov  edx,0x64
00401a25  89 43 04              mov  [ebx+4],eax
00401a28  e8 a3 5a 00 00        call 0x4074d0         ; 第 2 次
00401a30  89 43 08              mov  [ebx+8],eax
```

栈偏移复算：调用方 push 0x2000（esp_c-4）、push 0xc8（esp_c-8），callee 入口 push 4 个寄存器（esp_c-0x18）再 push 0xe8（esp_c-0x1c）。
`[esp+0x1c] = esp_c-0x1c+0x1c = esp_c-4 = 0x2000` ✔；`add esp,4` 后 `[esp+0x14] = esp_c-0x18+0x14 = esp_c-8 = 0xc8` ✔。

两次 0x4074d0 的实测实参（0x4074d0 签名：ecx=块数、edx=每块有效载荷字节，实际每块步长 = edx+8，另加 8 字节表头）：

| 次序 | call | ecx（块数） | edx（每块字节） | 语义 |
|---|---|---|---|---|
| 第 1 次 | 0x401a17（=0x100000/<0x2000+0x1c>，商 127，余 4636） | **127** | **0x201c = 8220** | 主池，≈1 MB 池 |
| 第 2 次 | 0x401a28 | **0xc8 = 200** | **0x64 = 100** | 小对象池 200×100 |

负控（主会话指定）：第二次 ecx **确实等于 0xc8（200）**，不是 0x2000；你的栈偏移推导没有错。
另：0x403f4c 的第三次 0x4074d0 用的是 `ecx=0x12c(300) / edx=0x280(640)`，其结果存入 0x87e2a8（不是 0x87e298）。0x4074d0 的 `imul edi,esi; add eax,8` 显示总分配 = (edx+8)*ecx + 8，两块池分别约 1044964 与 21608 字节。

关于「0x87e298 是块池管理器」的措辞：0x87e298 存放的是 0xe8 字节**头对象**指针，真正的两个块池挂在 `[头+4]`（127×0x201c）与 `[头+8]`（200×0x64），头里另有 `[头]=0x87e1b8`（列表哨兵）与 `[头+0x18]=0x2000`。方向正确，仅表述可更精确。

复算命令：

```bash
i686-w64-mingw32-objdump -d -M intel --start-address=0x403f29 --stop-address=0x403f56 ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x4019e0 --stop-address=0x401a35 ra2bench/gamemd.exe
i686-w64-mingw32-objdump -d -M intel --start-address=0x4074d0 --stop-address=0x40750d ra2bench/gamemd.exe
python3 -c "
a=0x2000+0x1c
print('0x201c=',a,'0x100000//a=',0x100000//a,'rem=',0x100000%a)"
```

---

## 负控（必做，全部符合预期）

| 替换槽 | 命中数 | 预期 | 判定 |
|---|---|---|---|
| 0x87e184（原 0x87e180） | **0** | 0 | 通过 |
| 0x87e254（原 0x87e250） | **0** | 0 | 通过 |
| 0x87e1bc（原 0x87e1b8） | **0** | 0 | 通过 |
| 0x87e38c（原 0x87e28c） | **0** | 0 | 通过 |

说明：0（=0x87e180 的 +4）、0x254、0x1bc 均为清零 BSS 区中紧邻下一 dword，0 命中说明 38/7/4 的计数不是「就近归并」造成的假阳性；0x87e38c 与 0x87e28c 相差 0x100，0 命中说明 18 次计数不来自 0x100 对齐别名。

复算命令：

```bash
python3 -c "
import pefile,struct
p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=p.OPTIONAL_HEADER.ImageBase
raw=open('ra2bench/gamemd.exe','rb').read()
t=[s for s in p.sections if s.Name.startswith(b'.text')][0]
tb=raw[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]
for a in (0x87e184,0x87e254,0x87e1bc,0x87e38c):
    q=struct.pack('<I',a);n=0;i=tb.find(q)
    while i!=-1: n+=1;i=tb.find(q,i+1)
    print(hex(a),n)"
```

另加的独立负控（本报告自设）：把 0x403ed0 / 0x4041d0 / 0x4019e0 作为 4 字节立即数在**全部段**内分别扫描，命中均为 0，验证「唯一调用点」结论不是只扫 `.text` 的偏差。

---

## 与主会话不一致的条目

1. **断言 4(b) 的引用地址**：主会话写「只有 1 处引用 0x406784」。引用本身成立（全镜像确为 1 处），但那是 `push 0x81624c` 的 disp32 字段偏移，指令首址是 **0x406783**。
2. **断言 3(c) 的写入点地址**：主会话写「0x406cf0 附近与 0x406d86 附近」。写入点确实只有两处，但指令首址是 **0x406cef**（`a3`）与 **0x406d84**（`89 35`）；0x406cf0 / 0x406d86 是同一指令的 disp 字段偏移。语义无分歧。
3. **断言 3「10 处 cmp DWORD PTR [reg+0xc],0x87e294」**：实测该形式共 10 处，但其中只有 **9 处是 cmp**，第 10 处 **0x405be2 是 `c7 41 0c` 形式的写**（`mov DWORD PTR [ecx+0xc],0x87e294`，对象初始化器把类标记写进 +0xc）。「把 +0xc 与此指针比较」应为 9 处。
4. **断言 4(d) 的地址范围**：主会话写「0x405240..0x40525c」。0x405240 实为上一段判断的 `je 0x4052cb`；计数序列是 **0x405246..0x40525f**（0x40525b 才是 `mov ds:0x87e290,eax` 的起点，0x40525f 为其末字节）。语义完全一致。
5. **断言 5 的地址表述**：0x4046d8 / 0x4046e8 是 disp 字段偏移，写零的指令首址为 **0x4046d6 / 0x4046e6**；另需强调写的是 **edi**（路径上恒为 0，靠 0x4045a6 与 0x404678 的 `xor edi,edi`），不是立即数 0 —— 结论不变，但这是复核该断言时必须单独确认的一环。
6. **断言 6 的表述精度**：0x87e298 存的是 0xe8 字节**头对象**指针，块池在其 `[+4]`（127 块 × 0x201c）与 `[+8]`（200 块 × 0x64）；另外 0x403f4c 还有第三个池 300 × 0x280 存入 **0x87e2a8**（卡面未提，不影响本断言判定）。
7. **断言 3 的功能命名**：「audio 类**工厂**对象指针」中的「工厂」是推断，非本次静态证据直接证明。可证实的是：0x87e294 ← 0x4011c0("audio", 0) 的返回值，并被对象 +0xc 字段当作类标记比较/写入。若台账需要精确措辞，建议写「audio 类标记/类对象指针」，避免「工厂」这一未验证的行为语义。

除以上 7 条（第 1、2、5 条为地址表述精度，第 3、4 条为计数/范围修正，第 6、7 条为表述精度）外，六条断言的**实质结论全部成立**，无一条被推翻。

---

### 复核方法与限制

- 只读：全程仅用 `python3`(pefile/struct) + `i686-w64-mingw32-objdump`，未写入除本文件外的任何路径。
- 立即数扫描用 `bytes.find` 流式循环，未使用 Capstone 反汇编对象，未常驻大对象。
- 调用点扫描只覆盖 rel32 `E8` 与 4 字节地址立即数，不覆盖运行期计算的间接调用；对本样本的初始化器/池构造器而言该风险可忽略。
- 判定「edi 恒为 0」依赖 MSVC i386 的 callee-saved 约定（ebx/esi/edi/ebp 由被调函数保存），这是 PE32 i386 编译产物的事实约定，不构成额外假设。
