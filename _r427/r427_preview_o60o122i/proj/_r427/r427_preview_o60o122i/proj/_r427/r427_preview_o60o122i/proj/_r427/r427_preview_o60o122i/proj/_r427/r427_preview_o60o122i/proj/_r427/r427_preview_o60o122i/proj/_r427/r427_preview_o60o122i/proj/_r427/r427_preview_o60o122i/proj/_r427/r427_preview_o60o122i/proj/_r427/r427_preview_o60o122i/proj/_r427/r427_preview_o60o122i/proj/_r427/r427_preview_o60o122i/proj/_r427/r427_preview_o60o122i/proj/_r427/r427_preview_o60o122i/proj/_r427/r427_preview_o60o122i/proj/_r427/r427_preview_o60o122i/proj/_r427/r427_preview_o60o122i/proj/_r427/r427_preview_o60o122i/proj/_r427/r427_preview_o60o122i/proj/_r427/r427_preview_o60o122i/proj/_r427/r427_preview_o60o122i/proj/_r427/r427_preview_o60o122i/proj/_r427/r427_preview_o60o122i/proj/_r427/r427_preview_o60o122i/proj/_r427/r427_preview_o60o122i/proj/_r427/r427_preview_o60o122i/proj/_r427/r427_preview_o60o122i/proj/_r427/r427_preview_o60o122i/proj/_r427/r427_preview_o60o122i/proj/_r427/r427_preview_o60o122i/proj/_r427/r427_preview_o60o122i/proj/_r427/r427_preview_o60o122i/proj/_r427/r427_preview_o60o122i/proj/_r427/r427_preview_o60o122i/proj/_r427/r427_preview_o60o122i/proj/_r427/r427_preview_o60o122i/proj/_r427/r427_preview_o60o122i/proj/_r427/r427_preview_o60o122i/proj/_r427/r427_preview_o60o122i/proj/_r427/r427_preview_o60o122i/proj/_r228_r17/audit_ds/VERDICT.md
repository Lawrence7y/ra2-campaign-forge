# R228 audit_ds — 主会话 12 条结论只读复算（deepseek，跨家族审计）

- 目标：ra2bench/gamemd.exe，4825360 B，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 段表：.text VA 0x401000 raw 0x1000 rawsz 0x3e0000（VA 0x401000..0x7e1000）; .rdata VA 0x7e1000; .data VA 0x813000
- 方法：_r228_r17/lib_r228.py 的 build_endmap（流式 disasm_lite）判指令起点；cfg/extent 判函数界；import 槽用 pefile 与手工 RVA 口径双路互证
- 复算脚本：_r228_r17/audit_ds/a1.py → 130 条断言，0 FAIL（输出见 a1_out.txt，末行 FINAL: ALL PASS）
- 纪律：只读静态；未运行 gamemd.exe；未改任何既有文件；全段扫描只用 disasm_lite（无 detail=True 批量）

## 结论总表

| 编号 | 判定 | 主旨 |
|---|---|---|
| C1 | TRUE | 0x7d7020 是幻影地址，真入口 0x7d6f86，165 条，唯一 ret 4 |
| C2 | TRUE | 0x7d6f86 是 EnumSystemLocalesA 回调 |
| C3 | TRUE | 极性映射成立（方向已实测，措辞有偏）|
| C4 | TRUE | 四路分派四目标与四条件全部吻合 |
| C5 | TRUE | or word 0x104 + GetUserDefaultLCID 双写 |
| C6 | TRUE | 87 条、ret 0x10、二分 27×0x2c、7 路 LCType 偏移全中 |
| C7 | TRUE | 27 条 LCID 严格递增，记录布局逐字段吻合 |
| C8 | TRUE | GetVersionExA 探针 + 懒初始化语义 |
| C9 | TRUE | 十六进制宽松 atoi，三例全对 |
| C10 | TRUE | 256 位位图指针扫描器，不是分隔器 |
| C11 | **PARTIAL** | 同构成立，但「未命中返回 -1」为假：实际返回 strlen |
| C12 | TRUE | 10 word 线性命中判定，命中 0 未命中 1 |
| C13 | **PARTIAL** | 主体全中，但 0x7c9bc1 是幻影地址，'-' 实为 0x7c9bac |

---

## C1 VERDICT: TRUE

真入口 0x7d6f86，0x7d7020/0x7d7021 不在指令起点集合，9 字节 or 恰好吞到 0x7d7026。

关键实测字节（全部命中）:

    0x7d701d  66810d5c85b7000403   or word ptr [0xb7855c], 0x304   (9 B)
    0x7d7026  89356085b700         mov dword ptr [0xb78560], esi
    0x7d7020  5c                   pop esp        <-- 幻影解码，且非指令起点
    build_endmap(0x7d6f00,0x7d7390) 372 指令 / 372 起点：
      0x7d6f86 start=True   0x7d701d start=True   0x7d7020 start=False
      0x7d7021 start=False  0x7d7025 start=False  0x7d7026 start=True
    cfg(0x7d6f86) n=165  extent=[0x7d6f86,0x7d718a)
    rets = [(0x7d7187, '4', 'c20400')]   <-- 唯一 ret，ret 4
    全局引用 36 处，全部落在 0xb78544..0xb78564 与 0xb78564 间接调用

补充反证（幻影为何"看起来像"）:
- cfg(0x7d7020) 仍能从 pop esp 解出 82 条并收在 0x7d7187，所以只靠"能解码"不能证伪。
- 全 .text 直接控制流引用（E8/E9 rel32、0F 8x rel32、70-7F/EB rel8）扫描：指向 0x7d7020..0x7d7025 的为 NONE。
- 全文件 dword 立即数 0x007d7020 出现 0 次（对照组 0x007d6f86 出现 1 次），无人把它当地址。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;e,_=L.build_endmap(0x7d6f00,0x7d7390);s=set(e.values());print(0x7d7020 in s,0x7d7026 in s);print(L.bytes_at(0x7d701d,9).hex());i=L.cfg(0x7d6f86);print(len(i),[hex(a) for a,_,m,_ in i if m=='ret'])"

---

## C2 VERDICT: TRUE

push 回调 + call [0x7e1310]，该 IAT 槽双路口径均解析为 EnumSystemLocalesA hint 119；0x7d6f86 作为 4 字节立即数全文件仅 1 次。

关键实测字节:

    0x7d6f5e  6a01                 push 1
    0x7d6f60  68866f7d00           push 0x7d6f86
    0x7d6f65  ff1510137e00         call dword ptr [0x7e1310]
    [0x7e1310] 槽内 dword = 0x00410f20 -> ImageBase+0x410f20 -> hint 119 "EnumSystemLocalesA"
    pefile 口径: KERNEL32.dll EnumSystemLocalesA hint 119（手工口径一致）
    立即数 0x007d6f86 全文件出现 1 次: 文件偏移 0x3d6f61（即 0x7d6f61，push 操作数）
    push 顺序 = (proc, dwFlags=1)，与 EnumSystemLocalesA 的 stdcall 参数序一致

辅助（本条非结论必需，但支撑 C8 的懒初始化）:
    0x7e1184 -> GetVersionExA hint 373
    0x7e130c -> GetLocaleInfoA hint 284
    0x7e1314 -> GetUserDefaultLCID hint 369

最小复算命令（槽内 dword 是 RVA，须加 ImageBase 才是指针）:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;print(L.bytes_at(0x7d6f60,11).hex());q=L.dword(0x7e1310);o=L.off_of(0x400000+q);print(hex(q),int.from_bytes(L.bytes_at(0x400000+q,2),'little'),L.DATA[o+2:L.DATA.find(b'\x00',o+2)].decode())"

（a1.py 的 imp_of() 同时给 pefile 与手工 hint/name 两个结果并要求二者一致，另设负控 N2/N8/N12 防止槽错位。）

---

## C3 VERDICT: TRUE（映射机制成立；方向需按下表纠正措辞）

两条映射的机制、字节、目标 LCType 全部实测吻合。唯一需注意：卡面措辞「把 0/0xffffffff 极性映射成 LCType 7」在 0 这一支不成立，0 支得到的是 LCType 0x1002（第二处为 0x1001），0xffffffff 支才得到 7（第二处 3）。

关键实测字节:

    0x7d6fa0  a14885b700   mov eax, dword ptr [0xb78548]
    0x7d6fa5  f7d8         neg eax            ; CF = (eax != 0)
    0x7d6fa7  1bc0         sbb eax, eax       ; eax = 0 / 0xffffffff
    0x7d6fa9  662505f0     and ax, 0xf005     ; 只与 ax，高 16 位 0xffff 保留
    0x7d6fad  0502100000   add eax, 0x1002
    -- 第二处 --
    0x7d71f8  a15085b700   mov eax, dword ptr [0xb78550]
    0x7d71fd  f7d8         neg eax
    0x7d71ff  1bc0         sbb eax, eax
    0x7d7201  662502f0     and ax, 0xf002
    0x7d7205  0501100000   add eax, 0x1001

独立验算（32 位回绕）:

| 分支 | 输入 eax | and ax 后 | add 后 | LCType |
|---|---|---|---|---|
| 0x7d6fa9 | 0xffffffff | 0xfffff005 | 0x10007 & 0xffffffff = **0x7** | **7** |
| 0x7d6fa9 | 0x00000000 | 0x00000000 | 0x1002 | 0x1002 |
| 0x7d7201 | 0xffffffff | 0xfffff002 | 0x10003 & 0xffffffff = **0x3** | **3** |
| 0x7d7201 | 0x00000000 | 0x00000000 | 0x1001 | 0x1001 |

两个 add 的结果各自唯一（0x1002/0x1001 落在 C6 的 0x1001->+0xc、0x1002->[+0x14] 分派位上，闭环自洽）。

最小复算命令:

    python3 -c "[print(hex((( (0xffffffff if x else 0)&0xffff0000|((0xffffffff if x else 0)&0xf005))+0x1002)&0xffffffff), hex(((((0xffffffff if x else 0)&0xffff0000)|((0xffffffff if x else 0)&0xf002))+0x1001)&0xffffffff)) for x in (0,1)]"

---

## C4 VERDICT: TRUE

四路分派的位置、条件、目标全部吻合，无一处偏差。

关键实测（0x7d6d2a 内 call 全表）:

    call 0x7d6d37 -> 0x7d745b     (懒初始化探针)
    call 0x7d6d78 -> 0x7d6ea7     (language 串整理，push 0x40)
    call 0x7d6d9c -> 0x7d6ea7     (territory 串整理，push 0x16)
    call 0x7d6dc5 -> 0x7d6eff     language 非空 且 territory 非空
    call 0x7d6dcc -> 0x7d718a     仅 language 非空
    call 0x7d6ddb -> 0x7d729d     仅 territory 非空
    call 0x7d6de2 -> 0x7d735a     两者都空

支撑字节:

    0x7d6d62  89355485b700   mov [0xb78554], esi        ; language
    0x7d6d68  381e           cmp byte [esi], bl         ; 以 NUL 判空，不只判 NULL
    0x7d6d80  8d4640         lea eax, [esi+0x40]        ; territory = language+0x40
    0x7d6d85  a35885b700     mov [0xb78558], eax
    0x7d6da9  8b0d5485b700   mov ecx, [0xb78554]
    0x7d6daf  891d5c85b700   mov [0xb7855c], ebx        ; 先清零状态字复用
    0x7d6db5..0x7d6dc3       两级空判定后 call 0x7d6eff
    0x7d6dbd/0x7d6dbb        否则若 territory 空 -> 0x7d6dcc
    0x7d6dd3/0x7d6dd5        若 language 空 -> 再看 territory

补充：territory 不是独立参数，而是 language 缓冲 +0x40 处的内联第二串；判空用 cmp byte,NUL。这一点卡面未写，但不构成反证。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;print([(hex(a),o) for a,m,o in L.calls(L.cfg(0x7d6d2a)) if 0x7d6dc0<=a<=0x7d6de8])"

---

## C5 VERDICT: TRUE

5 条指令，or word 0x104，call GetUserDefaultLCID(hint 369)，返回值双写两处全局。

关键实测字节:

    0x7d735a  66810d5c85b7000401   or word ptr [0xb7855c], 0x104
    0x7d7363  ff1514137e00         call dword ptr [0x7e1314]
    0x7d7369  a36085b700           mov dword ptr [0xb78560], eax
    0x7d736e  a34485b700           mov dword ptr [0xb78544], eax
    0x7d7373  c3                   ret
    cfg(0x7d735a) n=5  extent=[0x7d735a,0x7d7374)  唯一 ret 0x7d7373
    [0x7e1314] -> KERNEL32.dll GetUserDefaultLCID hint 369

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;i=L.cfg(0x7d735a);print(len(i),[hex(a) for a,_,m,_ in i if m=='ret']);print(L.bytes_at(0x7d735a,9).hex(),L.bytes_at(0x7d7369,5).hex())"

---

## C6 VERDICT: TRUE

87 条、唯一 ret 0x10、二分初值、stride、表基、记录数、7 路 LCType 偏移全部逐字节吻合。卡面未提到的两点补充见下（不构成反证）。

关键实测字节:

    0x7d7497  6a1a           push 0x1a       ; hi = edi
    0x7d7499  33f6           xor esi, esi    ; lo = esi = 0
    0x7d749b  5f             pop edi         ; edi = 0x1a
    0x7d749c  8d0437         lea eax, [edi+esi]
    0x7d74a3  2bc2 / d1f8    sub eax,edx ; sar eax,1     ; mid = (lo+hi)/2
    0x7d74a9  6bc92c         imul ecx, ecx, 0x2c          ; stride 0x2c
    0x7d74ac  8b8940cc8700   mov ecx, [ecx+0x87cc40]      ; 表基 0x87cc40
    0x7d74b2  394d08         cmp [ebp+8], ecx             ; 比较 LCID
    0x7d74bc  8d78ff         lea edi, [eax-1]
    0x7d74c1  8d7001         lea esi, [eax+1]
    0x7d74d2  ff150c137e00   call dword ptr [0x7e130c]    ; GetLocaleInfoA hint 284
    0x7d74dc  c21000         ret 0x10
    cfg(0x7d7491) n=87  extent=[0x7d7491,0x7d7577)  唯一 ret 0x7d74dc = ret 0x10
    0x87cc40 + 27*0x2c = 0x87d0e4  （记录数 27）

LCType 分派实测（0x7d74df 起逐条解码，lc = [ebp+0xc] 累减；不是只取偏移集合）:

    0x7d74df  8b4d0c            mov ecx, [ebp+0xc]      ; ecx = LCType
    0x7d74e2  49                dec ecx                 ; lc-1
    0x7d74e3  745b              je 0x7d7540             ; lc == 1      -> +4
    0x7d74e5  49                dec ecx
    0x7d74e6  49                dec ecx                 ; lc-3
    0x7d74e7  744d              je 0x7d7536             ; lc == 3      -> +0x10
    0x7d74e9  83e904            sub ecx, 4              ; lc-7
    0x7d74ec  743e              je 0x7d752c             ; lc == 7      -> +0x18
    0x7d74ee  83e904            sub ecx, 4              ; lc-0xb
    0x7d74f1  742f              je 0x7d7522             ; lc == 0xb    -> +0x1c
    0x7d74f3  81e9f60f0000      sub ecx, 0xff6          ; lc-0x1001
    0x7d74f9  741c              je 0x7d7517             ; lc == 0x1001 -> +0xc (deref)
    0x7d74fb  49                dec ecx                 ; lc-0x1002
    0x7d74fc  740e              je 0x7d750c             ; lc == 0x1002 -> +0x14 (deref)
    0x7d74fe  49                dec ecx
    0x7d74ff  49                dec ecx                 ; lc-0x1004
    0x7d7500  75c6              jne 0x7d74c8            ; lc != 0x1004 -> 转调 GetLocaleInfoA
    （落空到 0x7d7502）                                  ; lc == 0x1004 -> +0x24

累减增量依次为 1 / 2 / 4 / 4 / 0xff6 / 1 / 2，累加得 1, 3, 7, 0xb, 0x1001, 0x1002, 0x1004，与卡面七个 LCType 完全一一对应。

每个块的**第二条**指令（第一条恒为 imul eax,eax,0x2c）给出记录内偏移，逐分支绑定校验全 OK:

| LCType | 块地址 | 第二条指令 | 偏移 | 形态 |
|---|---|---|---|---|
| 1 | 0x7d7540 | 0x7d7543 add eax,0x87cc44 | +4 | 返回字段地址 |
| 3 | 0x7d7536 | 0x7d7539 add eax,0x87cc50 | +0x10 | 返回字段地址 |
| 7 | 0x7d752c | 0x7d752f add eax,0x87cc58 | +0x18 | 返回字段地址 |
| 0xb | 0x7d7522 | 0x7d7525 add eax,0x87cc5c | +0x1c | 返回字段地址 |
| 0x1001 | 0x7d7517 | 0x7d751a mov eax,[eax+0x87cc4c] | +0xc | 解引用读字段指针 |
| 0x1002 | 0x7d750c | 0x7d750f mov eax,[eax+0x87cc54] | +0x14 | 解引用读字段指针 |
| 0x1004 | 0x7d7502 | 0x7d7505 add eax,0x87cc64 | +0x24 | 返回字段地址 |

注意 1：0x1001 与 0x1002 两路是 **读字段指针**（mov eax,[eax+off]），其余五路是 **返回字段地址**（add eax,imm）。卡面写成 "+0xc" 与 "[+0x14]" 已隐含此区别，实测确认，且经 C6.7e 断言逐分支验证。
注意 2：转调 GetLocaleInfoA 除"其余 LCType"外还有两个入口——记录字段为 NULL（0x7d754a 0f8478ffffff）与 dwSize<1（0x7d7553 0f8c6fffffff）。这是卡的省略，不是错。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;i=L.cfg(0x7d7491);print(len(i),hex(L.extent(0x7d7491)[1]));print([(hex(a),o) for a,_,m,o in i if m.startswith('call')]);print([hex(x) for x in sorted({int(t,16) for _,_,_,o in i for t in __import__('re').findall(r'0x87cc[0-9a-f]{2}',o)})])"

---

## C7 VERDICT: TRUE

27 条 LCID 与卡面所列逐项一致且严格递增；记录内 8 个字段全部逐字节吻合。

实测 LCID（+0 dword）:

    40a 40b 40c 40f 41d 42d 80a 80c c07 c09 c0a c0c 100a 100c 140a 140c
    180a 1c09 1c0a 200a 240a 280a 2c0a 300a 340a 380a 3c0a
    严格递增：True（27 项 26 次比较全 True）

记录 #00（0x87cc40，LCID 0x040a）逐字段:

    +0    0000040a             LCID
    +4    b'040a'             内联 4 字节小写十六进制串
    +8    00000000            恒 0（27 条全 0）
    +c    007f9db8 -> "Spanish - Traditional Sort"   语言全名串指针
    +10   b'ESP\x00'          内联语言 3 字母码（第 0x10 处）
    +14   007f9db0 -> "Spain"  国家全名串指针
    +18   b'ESP\x00'          内联国家 3 字母码
    +1c   b'850\x00'          内联 OEM 代码页串
    +20   00000000
    +24   b'1252'             内联 ANSI 代码页串
    +28   00000000

27 条全量校验结果:
- +4 等于 ('%04x' % LCID) 编码：27/27 命中
- +8 == 0：27/27
- +0xc 均指向可解 .rdata 语言全名串：27/27
- +0x14 均指向可解 .rdata 国家全名串：27/27
- +0x10 均为 3 字母 + NUL：27/27
- +0x1c 均为 850/437/125 形态内联串：27/27（其中 0x1c09 South Africa 为 437，其余 850）
- +0x24 均为 "1252"：27/27

去重例（说明 +0x10 是语言码、+0x18 是国家码，两者可不同）:
- 0x042d Basque：+0x10 EUQ，+0x14 Spain，+0x18 ESP
- 0x080a Spanish-Mexico：+0x10 ESM，+0x18 MEX
- 0x1c09 English-South Africa：+0x1c 437（唯一非 850 的记录）

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;l=[L.dword(0x87cc40+k*0x2c) for k in range(27)];print(' '.join('%x'%x for x in l));print(all(l[k]<l[k+1] for k in range(26)));print([L.bytes_at(0x87cc40+k*0x2c+4,4) for k in range(3)])"

---

## C8 VERDICT: TRUE

18 条、双 ret、dwOSVersionInfoSize=0x94、call GetVersionExA(hint 373)、cmp [ebp-0x84],2、push 1/pop eax，全部吻合；懒初始化双向语义逐字节成立。

关键实测字节（0x7d745b 全 18 条）:

    0x7d745b  55                   push ebp
    0x7d745c  8bec                 mov ebp, esp
    0x7d745e  81ec94000000         sub esp, 0x94
    0x7d7464  8d856cffffff         lea eax, [ebp-0x94]
    0x7d746a  c7856cffffff94000000 mov dword [ebp-0x94], 0x94   ; dwOSVersionInfoSize
    0x7d7474  50                   push eax
    0x7d7475  ff1584117e00         call dword ptr [0x7e1184]    ; GetVersionExA hint 373
    0x7d747b  85c0                 test eax, eax
    0x7d747d  740e                 je 0x7d748d                  ; 失败 -> 0
    0x7d747f  83bd7cffffff02       cmp dword [ebp-0x84], 2      ; dwPlatformId
    0x7d7486  7505                 jne 0x7d748d
    0x7d7488  6a01                 push 1
    0x7d748a  58                   pop eax                      ; -> 1
    0x7d748b  c9                   leave
    0x7d748c  c3                   ret
    0x7d748d  33c0                 xor eax, eax                 ; -> 0
    0x7d748f  c9                   leave
    0x7d7490  c3                   ret

偏移自洽：[ebp-0x94] 为结构基址，OSVERSIONINFOA 的 dwPlatformId 在 +0x10，故 ebp-0x94+0x10 = ebp-0x84，卡面口径正确。

懒初始化两向（0x7d6d2a 内）:

    0x7d6d2d  391d6485b700          cmp dword [0xb78564], ebx    ; 已初始化则跳过
    0x7d6d37  e81f070000            call 0x7d745b
    0x7d6d3c  85c0                  test eax, eax
    0x7d6d3e  740c                  je 0x7d6d4c                  ; 非 NT
    0x7d6d40  a10c137e00            mov eax, [0x7e130c]          ; GetLocaleInfoA
    0x7d6d45  a36485b700            mov [0xb78564], eax
    0x7d6d4c  c7056485b70091747d00  mov dword [0xb78564], 0x7d7491  ; 静态表实现

注意：0x7d745b 与 0x7d7491 自身 global_refs 均为 0，缓存只发生在 0x7d6d2a，卡面"懒初始化"归属正确。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;i=L.cfg(0x7d745b);print(len(i),[(hex(a),L.bytes_at(a,sz).hex()) for a,sz,m,_ in i if m.startswith('ret')]);print(L.bytes_at(0x7d6d3e,20).hex())"

---

## C9 VERDICT: TRUE

23 条、唯一 ret 0x7d75af、四处关键字节全中；脚本模拟三例 040a/1252/3c0a 全部得到正确数值。

关键实测字节:

    0x7d7577  8b542404    mov edx, [esp+4]
    0x7d757b  33c0        xor eax, eax
    0x7d757d  8a0a        mov cl, [edx]
    0x7d757f  42          inc edx
    0x7d7580  84c9        test cl, cl
    0x7d7582  742b        je 0x7d75af          ; 结束
    0x7d7584  80f961      cmp cl, 0x61         ; 'a'
    0x7d7589  80f966      cmp cl, 0x66         ; 'f'
    0x7d758e  80c1d9      add cl, 0xd9         ; 小写 -> 数值
    0x7d7593  80f941      cmp cl, 0x41         ; 'A'
    0x7d7598  80f946      cmp cl, 0x46         ; 'F'
    0x7d759d  80c1f9      add cl, 0xf9         ; 大写 -> 数值
    0x7d75a0  05fdffff0f  add eax, 0x0ffffffd  ; 等价 -3
    0x7d75a5  0fbec9      movsx ecx, cl
    0x7d75a8  c1e004      shl eax, 4
    0x7d75ab  03c1        add eax, ecx
    0x7d75ad  ebce        jmp 0x7d757d
    0x7d75af  c3          ret
    cfg n=23  extent=[0x7d7577,0x7d75b0)  唯一 ret 0x7d75af

-3 的来历：数字字符 c 已经在 cl 里，add -3 把 '0'..'7' 之外的偏差补齐，再 shl 4；对 0x30..0x39 等价 c-0x30，对 a-f/A-F 因 +0xd9/+0xf9 已归一到 0x3a..0x3f，-3 后即 0x0a..0x0f。

脚本模拟结果（含 movsx 的符号扩展）:

    040a -> 0x040a
    1252 -> 0x1252
    3c0a -> 0x3c0a
    0c0a -> 0x0c0a
    3C0A -> 0x3c0a   （大写路径 +0xf9 一致）

非验证性质（负控 N9）：040g -> 0x437，zz -> 0x4ea，即它不校验字符集，任何字节都被折算进结果。

最小复算命令（内嵌无回路的数值模拟，等价于逐条复刻那 8 条指令）:

    python3 -c "
def h(s):
    e=0
    for c in map(ord,s):
        c=(c+0xd9)&0xff if 0x61<=c<=0x66 else ((c+0xf9)&0xff if 0x41<=c<=0x46 else c)
        c=c-0x100 if c>=0x80 else c
        e=((e-3)&0xffffffff)
        e=((e<<4)&0xffffffff)
        e=(e+c)&0xffffffff
    return e
print(hex(h('040a')),hex(h('1252')),hex(h('3c0a')),hex(h('3C0A')))"

权威版本在 a1.py 的 hexatoi()（连同 N9 非校验性负控）。

---

## C10 VERDICT: TRUE

32 条、8 次 push eax 建 32 字节位图、bts 置位字符集、bt 测待扫串、lea eax,[esi-1] 返回指针、未命中返 0；体内无任何绝对全局引用，确实不是 list 分隔器。

关键实测字节:

    0x7d6cf3  56          push esi
    0x7d6cf4  33c0        xor eax, eax
    0x7d6cf6..0x7d6cfd    push eax x8        <-- 32 字节 = 256 位位图清零
    0x7d6cfe  8b550c      mov edx, [ebp+0xc]  ; charset
    0x7d6d04  8a02        mov al, [edx]
    0x7d6d06  0ac0        or al, al
    0x7d6d08  7407        je 0x7d6d11        ; charset 结束
    0x7d6d0b  0fab0424    bts dword [esp], eax   ; 置位
    0x7d6d11  8b7508      mov esi, [ebp+8]   ; 待扫串
    0x7d6d14  8a06        mov al, [esi]
    0x7d6d16  0ac0        or al, al
    0x7d6d18  740a        je 0x7d6d24        ; NUL -> 退出（eax 此时为 0）
    0x7d6d1a  46          inc esi
    0x7d6d1b  0fa30424    bt dword [esp], eax
    0x7d6d1f  73f3        jae 0x7d6d14       ; 未命中 -> 继续
    0x7d6d21  8d46ff      lea eax, [esi-1]   ; 命中 -> 返回该字符指针
    0x7d6d24  83c420      add esp, 0x20
    0x7d6d27  5e          pop esi
    0x7d6d28  c9          leave
    0x7d6d29  c3          ret
    cfg n=32  extent=[0x7d6cf0,0x7d6d2a)  唯一 ret 0x7d6d29
    push eax 计数（0x7d6cf6..0x7d6cfd）= 8
    global_refs(cfg) = []   <-- 空

R227 判错的直接依据：函数体内没有 movs/stos/rep 之类构造序列的指令，global_refs 为空（写不进任何列表头），返回寄存器只承载"首个命中字符的地址"或 0，不携带长度/计数。它退化为 strpbrk(str, charset) 的语义。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;i=L.cfg(0x7d6cf0);print(len(i),L.global_refs(i));print(sum(1 for a,_,m,o in i if m=='push' and o=='eax'));print([L.fmt(x) for x in L.dis(0x7d6d0b,12)])"

---

## C11 VERDICT: PARTIAL

同构成立（35 条、唯一 ret 0x7cd7cd、or ecx,-1 起计数、bt 位图扫描、mov eax,ecx、global_refs 为空），但「未命中返回 -1」为假：未命中时返回的是已扫描长度 strlen。

反证字节:

    0x7cd7b4  83c9ff      or ecx, 0xffffffff   ; 只是预置种子
    0x7cd7b7  90          nop
    0x7cd7b8  41          inc ecx              <-- 循环头，无条件先 ++
    0x7cd7b9  8a06        mov al, [esi]
    0x7cd7bb  0ac0        or al, al
    0x7cd7bd  7407        je 0x7cd7c6          <-- NUL 支也汇到 0x7cd7c6
    0x7cd7bf  46          inc esi
    0x7cd7c0  0fa30424    bt dword [esp], eax
    0x7cd7c4  73f2        jae 0x7cd7b8         <-- 未命中回循环头
    0x7cd7c6  8bc1        mov eax, ecx         <-- 唯一返回出口
    0x7cd7cd  c3          ret

两个出口都汇合在 0x7cd7c6，而 ecx 在进入任何出口前必先经过 0x7cd7b8 的 inc ecx。因此返回值下界为 0，-1 不可达。

模拟验证:

    idx_scan("abcd", ",") = 4    <-- 未命中返回 strlen，不是 -1
    idx_scan("ab,cd", ",") = 2   <-- 命中返回 0 基下标

影响：任何调用方若以 (ret < 0) 或 (ret == -1) 判"未找到"，都会拿到 strlen 而误判为"在末尾找到"，或直接用 strlen 当下标去读越界字符。这与 C10 的指针版（未命中返 0 = NULL 语义）也不同，两函数未命中极性并不一致。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;print(L.bytes_at(0x7cd7b4,3).hex(),L.bytes_at(0x7cd7bd,2).hex(),L.bytes_at(0x7cd7c6,2).hex());print(len(L.cfg(0x7cd790)),L.global_refs(L.cfg(0x7cd790)))"

---

## C12 VERDICT: TRUE

13 条、双 ret、word 比较、双 inc、上界 0x87d0f8、jl 回跳；10 个 word 与卡面逐一吻合且确实非升序；命中返 0、未命中返 1。

关键实测字节:

    0x7d73da  b8e4d08700    mov eax, 0x87d0e4
    0x7d73df  668b4c2404    mov cx, word [esp+4]
    0x7d73e4  663b08        cmp cx, word [eax]
    0x7d73e7  740d          je 0x7d73f6          ; 命中
    0x7d73e9  40            inc eax
    0x7d73ea  40            inc eax              ; word stride
    0x7d73eb  3df8d08700    cmp eax, 0x87d0f8
    0x7d73f0  7ced          jl 0x7d73df
    0x7d73f2  6a01          push 1
    0x7d73f4  58            pop eax              ; 未命中 -> 1
    0x7d73f5  c3            ret
    0x7d73f6  33c0          xor eax, eax         ; 命中 -> 0
    0x7d73f8  c3            ret
    cfg n=13  extent=[0x7d73da,0x7d73f9)  双 ret 0x7d73f5 / 0x7d73f8

10 个 word（0x87d0e4..0x87d0f8，20 字节）:

    c0c c1a 1007 436 80c 42d 403 100c 810 81d   （非升序，混有 0x436/0x403/0x810 等非 LCID 形态值）

极性：命中 0、未命中 1。调用方若把它当布尔"是否找到"，语义是反的。

尾随结构确认（负控 N5）：0x87d0e4 处 dword = 0x0c1a0c0c（即两个 word c0c|c1a），紧随其后的 dword 0x7f9ea8 是 .rdata 字符串指针而非第 28 条记录，所以 27 条记录表的读数不受这张 word 表影响。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;print([hex(L.u16(0x87d0e4+2*k)) for k in range(10)]);print(hex(L.dword(0x87d0e4)));print(hex(L.dword(0x87d0e4+0x2c)))"

---

## C13 VERDICT: PARTIAL

主体（44 条、唯一 ret 0x7d73d9、ACP/OCP 双探、strcmp 0x7cda90、LCType 0x1004/0xb 双分支、否则转 0x7c9b72、59 条、唯一 ret 0x7c9bfc、两处 ctype 门、空白位/数字位、累加与取负）全部吻合。唯一缺陷：0x7c9bc1 是幻影地址，'-'/'+' 的实际比较在 0x7c9bac / 0x7c9bb3。

反证字节:

    0x7c9bbe  833d9cc7870001   cmp dword [0x87c79c], 1     (7 字节，覆盖 0x7c9bbe..0x7c9bc4)
    0x7c9bc5  7e0c             jle 0x7c9bd3
    所有落在 0x7c9bbe..0x7c9bc4 的内部地址都不是指令起点，含 0x7c9bc1

    build_endmap(0x7c9b60,0x7c9c10) 结果：0x7c9bc1 start=False
    真实 '-' 比较：0x7c9bac  83fe2d   cmp esi, 0x2d
    真实 '+' 比较：0x7c9bb3  83fe2b   cmp esi, 0x2b

    0x7d7374 侧签名:
    0x7d7386  68d8a27f00   push 0x7fa2d8      ; "ACP"
    0x7d738c  e8ff66ffff   call 0x7cda90       ; strcmp
    0x7d7395  741b         je 0x7d73b2         ; == "ACP"
    0x7d7397  68d4a27f00   push 0x7fa2d4      ; "OCP"
    0x7d73a6  7528         jne 0x7d73d0        ; 都不等 -> 数值解析
    0x7d73ae  6a0b         push 0xb           ; OCP -> LCType 0xb
    0x7d73b8  6804100000   push 0x1004        ; ACP -> LCType 0x1004
    0x7d73d1  e89c27ffff   call 0x7c9b72
    0x7fa2d8 = "ACP"，0x7fa2d4 = "OCP"（实测）
    cfg(0x7d7374) n=44 唯一 ret 0x7d73d9；cfg(0x7c9b72) n=59 唯一 ret 0x7c9bfc

0x7c9b72 其余锚点全部命中:

    0x7c9b7a / 0x7c9bbe  833d9cc7870001  cmp dword [0x87c79c],1（两处门）
    0x7c9b89 / 0x7c9bca  e8 -> 0x7d1311（>1 时走 locale 感知版）
    0x7c9b9e  83e008    and eax, 8      ; 空白位
    0x7c9bdb  83e004    and eax, 4      ; 数字位
    0x7c9be5  8d5c46d0  lea ebx, [esi+eax*2-0x30]
    0x7c9bf6  f7d8      neg eax

另一处卡面省略（非错）：str 为 NULL 或空串时也走 0x7d73b2 的 LCType 0x1004 分支（0x7d737d / 0x7d7381 的 je 0x7d73b2）。

最小复算命令:

    python3 -c "import sys;sys.path.insert(0,'_r228_r17');import lib_r228 as L;e,_=L.build_endmap(0x7c9b60,0x7c9c10);s=set(e.values());print(0x7c9bc1 in s, 0x7c9bbe in s);print(L.bytes_at(0x7c9bac,3).hex(),L.bytes_at(0x7c9bb3,3).hex());print(len(L.cfg(0x7d7374)),len(L.cfg(0x7c9b72)))"

---

## 负控（17 条，全 PASS）

| 编号 | 断言 | 实测 |
|---|---|---|
| N1 | 0x7d7020 不在指令起点集合 | False（即不在），起点集合 372 项已排除它 |
| N2 | 0x7e1184 不是 GetLocaleInfoA | 它是 GetVersionExA hint 373 |
| N3 | 0x87c590 的静态值不是堆地址 | dword = 0x87c59a，sec_of = .data，非堆 |
| N4 | 0x7d6cf0 与 0x7cd790 体内引用全局为 0 | 两者 global_refs 均为 [] |
| N5 | 0x87d0e4 不是第 28 条记录 | dword = 0x0c1a0c0c（两 word），其后 0x7f9ea8 为串指针 |
| N6 | 0x7c9bc1 不是指令起点 | start=False，落在 0x7c9bbe 的 7 字节 imm32 内 |
| N7 | 0x7d718a 无 dword 立即数形态 | 全文件 0 次（只作 E8 rel32 出现）；对照 0x7d6f86 为 1 次 |
| N8 | 0x7e1314 不是 GetLocaleInfoA | 它是 GetUserDefaultLCID hint 369 |
| N9 | 十六进制 atoi 不校验字符集 | "040g" -> 0x437，"zz" -> 0x4ea |
| N10 | 0x7d7491 的 ret 不是 ret 4 | c21000 = ret 0x10 |
| N11 | ACP 字面量不在 0x7fa2d0 | 0x7fa2d8 = "ACP"，0x7fa2d0 处不是 |
| N12 | 两个 IAT 槽内容不同 | [0x7e1314] != [0x7e130c] |
| N13 | 0x7d745b 自身不碰全局 | global_refs = []，缓存只在 0x7d6d2a |
| N14 | 0x7d7491 自身不碰全局 | global_refs = [] |
| N15 | 吞字节恰为 9 | 0x7d7026 是起点，0x7d7025 不是 |
| N16 | C12 极性是 0=命中 | 0x7d73f2 6a01 在未命中路径 |
| N17 | 两扫描器不碰 ctype 表 | 指令文本中无 0x87c590 / 0x87c79c 引用 |

## 对主会话的净修正

1. C11 的"未命中返回 -1"必须改为"未命中返回 strlen"，且与 C10 的未命中极性（返 0）不一致——若下游有以负数判缺失的调用方，这是实际缺陷点，建议单列复核项。
2. C13 的 '-'/'+' 锚点 0x7c9bc1 是幻影，应改为 0x7c9bac / 0x7c9bb3。
3. C3 措辞应写明方向：0xffffffff -> 7（第二处 -> 3），0 -> 0x1002（第二处 -> 0x1001）。
4. C6 应补两个附加转调条件：记录字段为 NULL、dwSize<1。
