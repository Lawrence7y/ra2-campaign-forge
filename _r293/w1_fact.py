import os,hashlib
SRC='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V651'
DST='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V652'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
src=os.path.join(SRC,'FACT_INDEX.tsv'); d=open(src,'rb').read()
assert d.count(b'\r')==0
print("src bytes=%d sha=%s lines=%d"%(len(d),sha(src),d.count(b'\n')))
ADD=(" 【R293 组·定名突破】F60 项补：全局模式 dword 0xa8b238 的正源已定名 —— 它是 MS 结构化存储属性集里的 GameType 属性，"
 "与存档对象字段 +0x3F0 双向等价，不再是「未定名阶段状态量」。三条链闭合："
 "① 属性名表：0x83D658 起 13 个 (id, wchar* name) 对，id 0x66 名字指 0x83D6C0 的 UTF-16 串 GameType（同表另有 0x64 Scenario Number→0x83D6E8、0x65 Campaign→0x83D6D4、0x9 Version、0x10 Internal Version、0xc Start Time、0xd Last Save Time、0xa Play Time、0x12 Executable Name、0x4 Player Name、0x8 Player Name2、0x2 Scenario Description、0x3 Player House）；表尾 0x83D6C0 即字符串区起点，0x683000 为线性查找器（每项 +8，止于 0x83D6C0，用 cmp [eax],ecx / add eax,8 / inc edx 三指令循环）。"
 "② 载入器 0x681840 把 id 写入对象字段：0x681B70 lea edx,[ebx+0x3F0] + 0x681B77 push 0x66 + 0x681B7C call 0x682570（读 4 字节路径），0x682103 lea edx,[ebx+0x3F0] + 0x68210C push 0x66 + 0x68210F call 0x6824B0；同函数相邻 id 遵循同一约定 —— id 0x64→[ebx+0x18C]（0x681AF8/0x681AFF/0x681B04）、id 0x65→[ebx+0x188]（0x681B34/0x681B3B/0x681B40）。"
 "③ 写入经 edi 间接完成（此前漏判关键）：0x682570 内 0x68258A mov dword ptr [edi],0 预置、0x682621 mov dword ptr [edi],edx 写回 IPropertyStorage::Read 结果，edi=[esp+0x2C] 即第 3 参数目标指针；该函数用虚表 +0x10（元数据）与 +0xC（Read）两处调用。"
 "模式值往返三证：LOADING GAME 0x67E440 内执行顺序为 0x67E461 call 0x680FF0（构造，0x681009 mov [eax+0x3F0],ecx 且 ecx=0 清零）→ 0x67E4CA call 0x681840（载入，把存档 GameType 写进 +0x3F0）→ 0x67E4E3 call 0x6812D0（getter mov eax,[ecx+0x3F0]）→ 0x67E4E8 mov [0xa8b238],eax ⇒ 载入结束即恢复 GameType；"
 "SAVING GAME 0x67CEF0 内 0x67CFF8 mov edx,[0xa8b238] → 0x67D005 push edx → 0x67D006 call 0x6812C0（setter mov [ecx+0x3F0],eax）为唯一调用点；序列化器 0x6812E0 在 0x68158D/0x681598 与 0x6817FB/0x681804 两处把 [esi+0x3F0] 以 id 0x66 写回存储 ⇒ 模式值完整往返。"
 "据此推翻执行卡 A 的 L2 结论：L2 声称 0x67E4E8 只是构造函数零填的读回，漏掉 0x682570 的 edi 间接写与 0x67E4CA 载入调用先于 0x67E4E3 getter 的顺序，L1（存储读入值覆盖）成立。"
 "口径订正：F60 的「模式值 = Init.CPP 阶段状态量」保留为「初始化缺省/分支选择」语义，真源是存档 GameType；mode0=未选/无存档值、与 +0x3F0==0 的判空语义一致（0x43E174 mov eax,[ebp+0x3F0] / test eax,eax / je / fld [ebp+0x3EC]）。"
 "类归属：全语料对 +0x3F0 的写共 5 处，本类唯一 0x6812C4；另 4 处 0x6F2F7F / 0x6F4393 / 0x6FF0F8 / 0x711DF8 落在字段族 {+0x3D8,+0x3DC,+0x3E0,+0x3E4,+0x3EC,+0x3F0,+0x3F4,+0x3F5,+0x3F8,+0x3FC} 的更大对象上，且即使用最宽字段族判据（含 +0x108/+0x188/+0x18C/+0x294）也无法与 0x681840 宿主区分 ⇒ 类归属不作断言，仅记为「同族布局的更大对象」。"
 "0x680FF0 构造函数真语义（objdump 校正 insn.tsv 失步）：0x680FF9 起字节 c7 80 88 01 00 00 ff ff ff ff 被 insn.tsv 解为 .byte 序列，objdump 给出 mov DWORD PTR [eax+0x188],0xFFFFFFFF；其后 8 个 mov 依次清零 +0x18C/+0x3F0 与 word +0x8/+0x108、byte +0x190/+0x294/+0x2D4、dword +0x3D8/+0x3DC/+0x3E0/+0x3E4/+0x3E8/+0x3EC，函数 0x680FF0..0x681050 ret。全语料此类失步共 15 段（长度 2/3/4），累计 37 行；本轮 30 个 mode 写站点与全部 0x3F0 引用无一落在失步区（反控）。")
out=[];hit=0
for l in d.decode('utf-8').split('\n'):
    if l.startswith('F60\t'):
        c=l.split('\t'); assert len(c)==5
        c[1]=c[1]+' '+ADD
        c[3]=c[3]+";_r293/lib293.py;_r293/m10_recalc.py;_r293/m11_adjudicate.py;_r293/m05_va.py;_r293/EVIDENCE_R293.md;_r293/A_REPORT.md;_r293/B_REPORT.md"
        c[4]=c[4]+(" R293 新增边界：GameType 具体枚举值 0..5 与 0xa8b238 的逐值业务名仍需动态验证（静态只能证明二者等价、不能证明哪个数字对应哪种对局形态）；"
              "第二条载入路径 0x67FD60（内部 0x67FD84 call 0x681840）不写 mode，其调用者未定；"
              "0x6812E0 序列化器的两条写出分支（0x68158x 走 0x682B80、0x6817Fx 走 0x682A90）选择条件未定。")
        l='\t'.join(c); hit+=1
    out.append(l)
assert hit==1
nd='\n'.join(out).encode('utf-8')
dst=os.path.join(DST,'FACT_INDEX.tsv'); os.makedirs(DST,exist_ok=True)
open(dst,'wb').write(nd)
assert nd.count(b'\r')==0 and len(nd)>len(d)
print("dst bytes=%d sha=%s"%(len(nd),sha(dst)))
open('/tmp/r293_v652.txt','w').write("%s %d"%(sha(dst),len(nd)))
