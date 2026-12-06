import os,hashlib
SRC='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V653/FACT_INDEX.tsv'
DST='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V654/FACT_INDEX.tsv'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
d=open(SRC,'rb').read()
assert d.count(b'\r')==0
print("src %d B sha=%s"%(len(d),sha(SRC)))
ADD=(" 【R294·对象基址订正】0xa8b238 不是「一个标量全局」，而是**一个单例对象的基址（this 指针常量）**：全语料 mov ecx,0xa8b238 共 219 处，其中 217 处后紧跟 call（组成 this 调用约定），共 27 个不同被调方法（0x6970a0/0x6977c0/0x697ad0/0x697b70/0x697e70/0x6980c0/0x6990a0/0x699450/0x69a1f0/0x69a300/0x69a310/0x69ae70/0x69ae90/0x69b170/0x69b600/0x69b700/0x69b720/0x69b760/0x69b7e0/0x69b8c0/0x69bab0/0x69bb40/0x69bbe0/0x69bbf0/0x69bc20/0x69bc60/0x69bd60）；另 2 处 ecx 载入后无 call（属同一约定下的就地读）。"
 "GameType 是**该对象的 +0x00 字段**：27 个方法内在 ecx 未被重定义前对 [ecx] 的访问恰 2 站（0x69B170 内 0x69B173 mov eax,[ecx] / cmp eax,4；0x69BAB0 内 0x69BAE2 cmp dword ptr [ecx],0），两站都以 ecx=0xa8b238 进入。"
 "字段偏移并集 11 项（含 +0）：{0x00,0x15C,0x160,0x174,0x178,0x688,0x2840,0x284C,0x292C,0x3074,0x30D8}，最大 +0x30D8 ⇒ 对象下界 0x30DC 字节；无负偏移访问（[ecx-0x…] 计数 0）⇒ 0xa8b238 是对象**起点**而非内部字段地址。"
 "独立佐证（direct-global ≡ this+off 重合）：+0x15C→0xA8B394（直引 55）、+0x160→0xA8B398（1）、+0x174→0xA8B3AC（23）、+0x2840→0xA8DA78（362）、+0x284C→0xA8DA84（356）、+0x3074→0xA8E2AC（9）共 6 项重合；反控换成同尺寸非对象窗口 0x812000..0x81A000 重合 0 项。"
 "地址从不逃逸：push 0xa8b238 计数 0、lea 含 0xa8b238 计数 0 ⇒ 该单例只以「立即数基址 + ecx」形式使用，从不作为指针参数传递，也不作为对象指针存储于某处。"
 "**0xa8b230 是另一个独立槽（指针槽）**：全语料 1293 处引用**全为 mov**（从无 cmp/push/add 等标量用法），其中 1284 处是 mov reg, dword ptr [0xa8b230] 形式；27 个 this 方法内部也有 10 处从 0xa8b230 取对象指针（ecx 4 处 / eax 6 处）⇒ 0xa8b230 指向的对象与本单例存在成员引用关系（非同一对象）。"
 "**LoadOptionsClass 虚表实为 9 槽**（R293 记为 8 槽，本轮补第 9）：0x7ED2E4 = [0x55A0D0, 0x559D60, 0x559E40, 0x559EB0, 0x559ED0, 0x55A050, 0x55A070, 0x55A090, 0x55A0B0]；紧随其后 0x7ED308 = 0x805370 是**下一张表的 COL**（CompleteObjectLocator），Class Hierarchy Descriptor 名为 .?AV?$DynamicVectorClass@PAVFileEntryClass@@@@，故 0x7ED2E4 的槽数恰为 9 而非 8（槽 9 由 0x7ED308 为 COL 而非 .text 地址判据确立）。"
 "后四槽（+0x14/+0x18/+0x1C/+0x20 = 0x55A050/0x55A070/0x55A090/0x55A0B0）是**同构的 4 个 6 条指令 stub**：push 行号 → push 0x829F5C（\"D:\\\\ra2mdpost\\\\LoadDlg.CPP\"）→ xor edx,edx → mov ecx,<消息 VA> → call 0x734E60 → ret；行号依次 0x4C0 / 0x4C6 / 0x4CC / 0x4D2，消息依次 0x829FA0=\"GUI:LoadMissionMenu\"、0x829FB4=\"GUI:SaveMissionMenu\"、0x829FC8=\"GUI:DeleteMissionMenu\"、0x829FE0=\"TXT_GAME_WAS_SAVED\"。"
 "**R293 的 0x55A0B0 若被算作「下一张虚表」会漏掉 slot9**：0x7ED304 = 0x55A0B0 确属本表第 9 槽（该函数体内 push 0x829FE0 = TXT_GAME_WAS_SAVED 且带 LoadDlg.CPP 行号，与本类同源）。"
 "【比较口径补充（R293 未计）】除 R293 已记的 cmp dword ptr [0xa8b238],IMM 130 条（分布 {1:5,2:1,3:3,4:117,5:4}）与 cmp dword ptr [0xa8b238],reg 50 条之外，另有一类 **mov reg,[0xa8b238] 后 1..4 条内 cmp reg,IMM** 的读-比站点 213 条（分布 {1:10,2:8,3:60,4:92,5:43}）。两类合计 343 条立即数比较站点，值域并集仍为 {1,2,3,4,5}——**不存在与立即数 0 的比较**，而 GameType 的 30 个写站点中有 1 处写立即数 0（0x5EFDC3）⇒ 值 0 = 「未设置/空」，从不由比较消费，与 R293 的「mode0 = 空/未选」一致并补上写侧证据。"
 "GameType 写站点 30 处 / 29 个宿主：Init.CPP 相位机 0x52D9A0..0x52E816 内 16 处（立即数写 0x52DD61←4、0x52DD7F←3、0x52E10F←5、0x52E3C6←3）、NullDlg.CPP 簇 0x5EF6AC..0x5EFDE3 内 8 处（唯一立即数写 0x5EFDC3←0）、载入路径 0x67E4BE（经 getter 0x6812D0 读 [obj+0x3F0] 后写入）、以及 0x48CF45/0x77B532/0x77B562/0x77B585/0x77B5C9 五处寄存器写。"
 "【工具陷阱（可复算）】fbody_tbl 走查会把 `jmp 0x407150` 尾调用当作本函数体而并入 0x407150 的 6 条指令，导致 0x69BAB0 的 [ecx] 访问被误算成 3 站（0x407150/0x407152/0x407157）；加「地址必须落在 [entry-0x100, entry+0x2000]」过滤后恢复为 2 站。0x407150 本身是 mov eax,[ecx]/or al,1/shl edx,0x10/mov [ecx],eax/mov [ecx+8],edx/ret 的 6 条小函数，全镜像 32 处以 jmp 进入、0 处以 call 进入。"
 "objdump 复核 0x55DDA4..0x55DDC8 真字节：83 f8 03 / 74 05 / 83 f8 04 / 75 54 与 insn.tsv 解码一致（cmp eax,3 / je / cmp eax,4 / jne），确认 0x55DDAF·0x55DDB4 的 3/4 分支非解码产物；该分支的真宿主为 0x55D878（0x55D877 ret 之后，函数体 470 条，止于 0x55DEDB），入口无 call 调用者、无 4 字节常量引用、不在任何虚表中，0x55D5B6/0x55D7CE/0x55D82E 三处 in-function 跳到 0x55D878 ⇒ 属**函数内部块**而非独立入口。")
out=[];hit=0
for l in d.decode('utf-8').split('\n'):
    if l.startswith('F60\t'):
        c=l.split('\t'); assert len(c)==5
        c[1]=c[1]+' '+ADD
        c[3]=c[3]+";_r294/m31_recalc.py;_r294/m32_recalc_fix.py;_r294/m35_final_recalc.py;_r294/m34_concl.py;_r294/m26_vtbound.py;_r294/EVIDENCE_R294.md"
        c[4]=c[4]+(" R294 新增边界：① 27 个 this 方法中仅 2 个方法触碰 +0x00，其余字段语义未定（+0x15C/+0x160/+0x174/+0x178/+0x688/+0x2840/+0x284C/+0x292C/+0x3074/+0x30D8 全部只证偏移存在，未证语义）；"
              "② 对象上界只到下界 0x30DC，真实 sizeof 未定（direct-global 最大命中 +0x3074，+0x30D8 从无直接寻址）；"
              "③ 0xa8b230 指向对象与本单例的成员关系方向（谁持有谁）未定；"
              "④ GameType 值 0..5 的逐值业务名仍以字面量为准，0 值只有写侧证据（0x5EFDC3）无比较侧证据。")
        l='\t'.join(c); hit+=1
    out.append(l)
assert hit==1
nd='\n'.join(out).encode('utf-8')
os.makedirs(os.path.dirname(DST),exist_ok=True)
assert not os.path.exists(DST)
open(DST,'wb').write(nd)
back=open(DST,'rb').read()
assert back.count(b'\r')==0 and len(back)>len(d)
print("dst %d B sha=%s"%(len(back),sha(DST)))
