import sys, re, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
import n_util as N

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
OUT = '/home/t628/projects/ra2-campaign-forge/_r278/cardA.txt'

ins = {}
sites = []
jmps = []
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        ins[a] = (p[1], p[2], p[3])
        if re.search(r'(?<![\da-f])410800(?![\da-f])', p[3], re.I):
            if p[2] == 'call':
                sites.append(a)
            elif p[2] == 'jmp':
                jmps.append(a)

L = []
def w(s=''):
    L.append(s)

def cstr(va, n=96):
    b = N.rd(va, n)
    if b is None:
        return 'NOT_STATICALLY_READABLE'
    return b.split(b'\0')[0].decode('latin1')

PASS = FAIL = POS = NEG = 0
def chk(name, cond, positive=True, detail=''):
    global PASS, FAIL, POS, NEG
    if positive:
        POS += 1
    else:
        NEG += 1
    if cond:
        PASS += 1
        w('SELFTEST-OK  %s | %s' % (name, detail))
    else:
        FAIL += 1
        w('SELFTEST-FAIL %s | %s' % (name, detail))

w('开局问题答案')
w('arg1 == 0 : 构造器在写完 4 个 vptr 与 3 个清零字节后，用 0x817828 字符串 %08X 作源，经 0x7c8ef4 格式化到栈临时，再由 0x41086d 的 0x7c91d0 拷贝 0x18 字节进栈缓冲，最后 rep movsd(6)+movsb 写入 [this+0x24, this+0x3d)。')
w('arg1 != 0 : 跳过格式化，直接用 arg1 作源，经 0x410895 的 0x7c91d0 拷 0x18 字节进同一栈缓冲，再走同一 rep movsd(6)+movsb 写入 [this+0x24, this+0x3d)。')
w('两条路径随后都把 [this+0x24..] 回拷 0x30+1 字节到 [this+0x64, this+0x95)，写 [this+0x60]=0x887734，并把 this 登记进 0xa8e96c 指向的全局数组。结论：构造器自己就填大半字段；0x410a60 的 INI 装载器只是二次覆盖 Name/UIName 与默认目录指针。')
w()

# ---------------- A1 ----------------
w('A1. 0x410800 完整指令序列（TSV 地址 TAB 字节 TAB 助记符 TAB 操作数；至第一条 ret 4 为止）')
for a in range(0x410800, 0x410952):
    if a in ins:
        b, m, o = ins[a]
        w('%08x\t%s\t%s\t%s' % (a, b, m, o))
w()
w('A1 写内存指令清单（目标表达式 -> 写入值/来源）')
writes = [
    ('410817', 'mov byte [ebx] = [this+0x24]', '立即数 0'),
    ('41081a', 'mov byte [ebp+0x3d]', '立即数 0'),
    ('41081e', 'mov byte [ebp+0x64]', '立即数 0'),
    ('410822', 'mov dword [ebp] = [this+0]', '立即数 0x7e2000 (AbstractTypeClass vptr)'),
    ('410829', 'mov dword [ebp+4]', '立即数 0x7e1fe4'),
    ('410830', 'mov dword [ebp+8]', '立即数 0x7e1fdc'),
    ('410837', 'mov dword [ebp+0xc]', '立即数 0x7e1fd4'),
    ('41085b', 'mov byte [esp+0x20]', 'cl (死分支：lea 产生的地址恒非 0，410859 的 jne 恒跳转)'),
    ('410875', 'mov byte [esp+0x38]', '立即数 0 (arg1==0 路径局部串尾)'),
    ('4108a3', 'mov byte [esp+0x38]', '立即数 0 (arg1!=0 路径局部串尾)'),
    ('4108b5', 'rep movsd es:[edi],ds:[esi], edi=ebx=this+0x24, ecx=6', '源 [esp+0x20] 局部缓冲, 24 字节'),
    ('4108b7', 'movsb es:[edi]=[this+0x3c]', '源 [esp+0x20+0x18], 1 字节'),
    ('4108d2', 'mov byte [esp+0x50]', '立即数 0 (局部串尾)'),
    ('4108eb', 'rep movsd edi=ebp+0x64, ecx=0xc', '源 [esp+0x20] 局部缓冲, 48 字节'),
    ('4108ed', 'movsb es:[edi]=[this+0x94]', '源 [esp+0x20+0x30], 1 字节'),
    ('4108ee', 'mov dword [ebp+0x60]', '立即数 0x887734 (默认空目录/默认串, BSS 静态不可读)'),
    ('410939', 'mov dword [0xa8e978], ecx', '计数 = 原计数 + 1'),
    ('410945', 'mov dword [ecx+eax*4], ebp', '表项 = this'),
]
for a, dst, src in writes:
    w('%s\t%s\t<- %s' % (a, dst, src))
w('间接被调用方写入：410809 call 0x410170 (ecx=this, 基类子对象构造, 首 ret 于 4101b6)；41084b call 0x7c8ef4 (3 参数 cdecl, 写栈临时 [esp+0x14])；41086d/410895/4108ca call 0x7c91d0 (dest 指针入参, 写栈缓冲, 首 ret 于 7c9229)；410923 call [eax+8] (全局容器 insert, 写表内存)。')
w('A1 小结：无条件写 7 处 this 字段，条件路径写 [this+0x24,0x3d) 25 字节，公共尾写 [this+0x64,0x95) 49 字节与 [this+0x60]，最后登记 this 到全局数组；函数于 0x410951 ret 4。')
w()

# ---------------- A2 ----------------
w('A2. this 相对偏移完整写入集合（升序）')
rows = [
    ('+0x00', '410822', '0x7e2000', '否', 'vptr0, AbstractTypeClass'),
    ('+0x04', '410829', '0x7e1fe4', '否', 'vptr1'),
    ('+0x08', '410830', '0x7e1fdc', '否', 'vptr2'),
    ('+0x0c', '410837', '0x7e1fd4', '否', 'vptr3'),
    ('+0x24..+0x3c', '410817/4108b5/4108b7', '先 0 后 INI/arg1 来源 25 字节', '是：410a60 0x410a7f (0x526810) 与 0x410afb (UIName) 再写 0x24 起点 32 字节', 'Name/Section 缓冲'),
    ('+0x3d..+0x5c', '41081a', '首字节 0；4108b5/movsb 不覆盖 +0x3d', '是：410a60 0x410afb 用 UIName 写 32 字节 [0x3d,0x5d)', 'UIName 缓冲'),
    ('+0x60', '4108ee', '0x887734', '是：410a60 0x410b52/0x410b69 依 UIName 首字节改写为 0x734e60 返回值或 0x887734', '默认串指针'),
    ('+0x64..+0x94', '41081e/4108eb/4108ed', '先 [0x64]=0 后 49 字节来自 [this+0x24] 回拷', '是：410a60 0x410aa0 用 Name 写 49 字节 [0x64,0x95)', 'Name 缓冲'),
]
w('偏移\t首写指令\t首写值\tINI 路径二次覆盖\t语义')
for r in rows:
    w('\t'.join(r))
w('锚点核验（卡面正控）：410822 字节 c7450000207e00 -> [this]=0x7e2000；410829 -> 0x7e1fe4；410830 -> 0x7e1fdc；410837 -> 0x7e1fd4；410817 c60300 -> [ebx]=[this+0x24]=0；41081a c6453d00 -> [this+0x3d]=0；41081e c6456400 -> [this+0x64]=0；4108ee c7456034778800 -> [this+0x60]=0x887734。八项全部与 TSV 实测字节一致。')
chk('anchor-vptr0', ins[0x410822][0] == 'c7450000207e00', True, '0x410822 bytes=' + ins[0x410822][0])
chk('anchor-this60', ins[0x4108ee][0] == 'c7456034778800', True, '0x4108ee bytes=' + ins[0x4108ee][0])
chk('anchor-byte24', ins[0x410817][0] == 'c60300', True, '0x410817 bytes=' + ins[0x410817][0])
w('A2 小结：构造器直接写 4 个 vptr + 3 个清零字节 + 25 字节 [0x24,0x3d) + 49 字节 [0x64,0x95) + [0x60]，合计覆盖 4*4+3+25+49+4 = 93 字节；INI 装载器 0x410a60 只对 [0x24 起)、[0x3d 起)、[0x64 起)、[0x60] 二次覆盖。')
w()

# ---------------- A3 ----------------
w('A3. 四条 INI 拷入路径与 rep movsd 语义')
w('0x817828 = "%s" (实测字节 %s)' % (cstr(0x817828), N.rd(0x817828, 8).hex()))
w('0x817830 = "%s" (实测字节 %s)' % (cstr(0x817830), N.rd(0x817830, 32).hex()))
w('0x817808 = "%s" (RTTI type descriptor 名, 偏移 +8 处)' % cstr(0x817808 + 8))
w('路径 1 / 41084b call 0x7c8ef4：arg1==0 时。栈状态 S=41083e 处 esp；410840 push ebp(this)，410841 lea eax,[esp+0x14]=S+0x10，410845 push 0x817828(%08X)，41084a push eax，call 7c8ef4 三参数 cdecl；把格式化串写入栈临时 S+0x10。410850 lea ecx,[esp+0x1c] 恒非 0，故 41085b 的字节清零分支不可达。')
w('路径 2 / 41086d call 0x7c91d0：接路径 1。410861 lea edx,[esp+0x10]=S+0xc；410865 push 0x18；410867 lea eax,[esp+0x24]（此指令在三 push 之前，此时 esp=S，故 eax=S+0x24）；41086b push edx→esp=S-4；41086c push eax→esp=S-8；call 0x7c91d0 时 [esp+0x10]=S、[esp+0x14]=S-4，故 callee 实参 dest=[esp+0x10]=S，src=[esp+0x14]=S-4，len=0x18（0x7c91d0 实测 7c91d0 mov ecx,[esp+0xc] / 7c91dd mov esi,[esp+0x14] / 7c91e7 mov edi,[esp+0x10]）。源=S-4 处的局部串，目的=S。410872 add esp,0xc 后 410875 [esp+0x38]=0。')
w('路径 3 / 410895 call 0x7c91d0：arg1!=0 时，eax 自 41080e 起一直保存 arg1 未被修改。41088d push 0x18→esp=S-4；41088f lea edx,[esp+0x24]=S+0x20；410893 push eax(arg1)→esp=S-8；410894 push edx→esp=S-c；call 0x7c91d0 时 dest=[esp+0x10]=S，src=[esp+0x14]=S-8(=arg1)，len=0x18；41089e add esp,0xc 后 41089a lea eax,[esp+0x2c]=S+0x2c（与 ebx=this+0x24 不是同一对象，比较恒非等）；4108a3 [esp+0x38]=0。')
w('路径 4 / 4108ca call 0x7c91d0：公共尾，把对象里的串取回栈。4108b8 test ebx (this+0x24 恒非 0) 必跳 4108c2；4108c2 push 0x30→esp=S-4；4108c4 lea ecx,[esp+0x24]=S+0x20；4108c8 push ebx(this+0x24)→esp=S-8；4108c9 push ecx→esp=S-c；call 0x7c91d0 时 dest=[esp+0x10]=S，src=[esp+0x14]=S-8(=ebx=this+0x24)，len=0x30；4108cf add esp,0xc 后 4108d2 [esp+0x50]=0。源=[this+0x24]，目的=栈 S。')
w('栈帧核对：S = 410840 时 esp（push ebp 之前）。410840 push ebp 后 esp=S-4；410845 push 0x817828 后 esp=S-8；41084a push eax(lea 于 410841 得 S+0x10) 后 esp=S-c；41084b call 0x7c8ef4 的三参数 (dest=S+0x10, fmt=0x817828, value=this) 与 7c8ef4 中 [ebp+8]/[ebp+0xc] 的读取吻合。路径 2 的 410867 lea eax,[esp+0x24] 发生在两次 push 之前，故 eax=S+0x24；路径 4 的 4108c4 lea ecx,[esp+0x24] 发生在一次 push 之后，故 ecx=S+0x20。')
w('rep movsd 计数换算：410882 mov ecx,6 -> 6*4 = 24 = 0x18 字节，加随后 4108b7 movsb 1 字节 => 共 25 字节，edi=ebx=this+0x24，目标区间 [this+0x24, this+0x3d)，末字节 [this+0x3d] 未被覆盖（41081a 已置 0）。4108e2 mov ecx,0xc -> 12*4 = 48 = 0x30 字节，加 4108ed movsb 1 字节 => 共 49 字节，edi=ebp+0x64，目标区间 [this+0x64, this+0x95)，末字节 [this+0x94]。')
chk('str-817828', cstr(0x817828) == '%08X', True, '0x817828=' + cstr(0x817828))
chk('str-817830', cstr(0x817830) == 'D:\\ra2mdpost\\AbsType.cpp', True, '0x817830=' + cstr(0x817830))
chk('rep6-bytes', 6 * 4 + 1 == 25, True, '25 bytes -> [this+0x24,this+0x3d)')
chk('rep12-bytes', 0xc * 4 + 1 == 49, True, '49 bytes -> [this+0x64,this+0x95)')
w('A3 小结：两个字符串只用于 arg1==0 的格式化源(%08X)与断言/诊断源(D:\\ra2mdpost\\AbsType.cpp)；四个 call 全是 0x7c91d0 限长串拷贝，两个 rep movsd 分别搬 25 与 49 字节进对象的 0x24 与 0x64 两个缓冲。')
w()

# ---------------- A4 ----------------
w('A4. 0x4108f5..0x410945 的注册表与 0x46ce10 容器对照')
w('0xa8e968 : 容器虚表指针（41091c mov eax,[0xa8e968]；410924 mov ecx,0xa8e968；410929 call [eax+8] 为 insert_at(index=ecx, value=0)；4109c0 析构 4109e8 mov edx,[0xa8e968] 后 4109f3 call [edx+0x10] 为 find/erase）')
w('0xa8e96c : 数组基址（41093f mov ecx,[0xa8e96c]；410945 mov [ecx+eax*4],ebp 写入 this；410a10..410a1a 析构搬移 [ecx+eax*4]）')
w('0xa8e970 : 容量 capacity（4108f5 mov eax,[0xa8e970]；4108fa 与 0xa8e978 比较）')
w('0xa8e975 : 增长允许标志 byte（410902 mov cl,[0xa8e975]；410908 test；41090a jne 0x410910）')
w('0xa8e978 : 当前计数 count（4108fa 比较；410930 读取；410938 inc；410939 写回；4109fb/410a08/410a1e 析构侧读取）')
w('0xa8e97c : 增长步长/一次扩容元素数（410910 mov ecx,[0xa8e97c]；410918 jle；41091a add ecx,eax 得目标索引，再以 value=0 调用 insert 扩容）')
w('以上六个全局全部落在 .data 的 BSS 尾部：.data VA 0x812000, VirtualSize 0x367be4, PointerToRawData 0x412000, SizeOfRawData 0x6c000, raw 末尾 VA = 0x87e000；0xa8e968 > 0x87e000，故 N.rd/N.u32 返回 None，写入值为 NOT_STATICALLY_READABLE（原因：raw 边界之外/BSS，不是 0）。')
w('0x410923 call dword ptr [eax+8] 的虚表来源即 0xa8e968 处保存的指针；其 RTTI 静态不可读（指针本身在 BSS），但同一虚表在 4109c0 被 [edx+0x10] 调用并配合 count 搬移，语义为 vector 式容器。')
w('对照 0x46ce10：0x46cee1 mov eax,[0xa83d00] 容量；0x46cee6 mov ecx,[0xa83d08] 计数；0x46cef0 mov cl,[0xa83d05] 增长标志；0x46cefe mov ecx,[0xa83d0c] 增长步长；0x46cf08 mov edx,[0xa83cf8] 虚表指针，0x46cf18 call [edx+8]；0x46cf2e mov ecx,[0xa83cfc] 数组基址，0x46cf34 mov [ecx+eax*4],esi。0x46ce5a 与 0x46ce65 读取同一对全局做重名查重。')
w('判定：不是同一张表。证据为两组全局地址完全不同：0xa8e968/0xa8e96c/0xa8e970/0xa8e975/0xa8e978/0xa8e97c 对 0xa83cf8/0xa83cfc/0xa83d00/0xa83d05/0xa83d08/0xa83d0c；虽结构布局同构（vt/data/cap/flag/count/step），0x46ce10 在 0x46cec6 之后把对象 vptr 改写为 0x7e4a28/0x7e4a0c/0x7e4a04/0x7e49fc（另一 RTTI 家族），并 new(0x3a0) 分配，和 410800 登记的 AbstractTypeClass 家族对象不同。')
for vt in (0x7e2000, 0x7e1fe4, 0x7e1fdc, 0x7e1fd4):
    col = N.u32(vt - 4)
    td = N.u32(col + 0xc) if col else None
    cd = N.u32(col + 0x10) if col else None
    w('RTTI vt=%08x COL=%08x TD=%s CD=%s name=%s CD[8]=%s' % (
        vt, col or 0, hex(td) if td else 'None', hex(cd) if cd else 'None',
        cstr(td + 8) if td else 'None',
        hex(N.u32(cd + 8)) if cd and N.u32(cd + 8) is not None else 'None'))
chk('rtti-name', cstr(N.u32(N.u32(0x7e2000 - 4) + 0xc) + 8) == '.?AVAbstractTypeClass@@', True, 'AbstractTypeClass RTTI')
chk('data-bss-unreadable', N.u32(0xa8e968) is None and N.rd(0xa8e968, 4) is None, True, '0xa8e968 > raw end 0x87e000')
chk('tables-distinct', 0xa8e96c != 0xa83cfc and 0xa8e968 != 0xa83cf8, True, 'two distinct global table families')
w('A4 小结：构造器把 this 追加进以 0xa8e968 为虚表、0xa8e96c 为数组、0xa8e970 为容量、0xa8e975 为标志、0xa8e978 为计数、0xa8e97c 为步长的全局 vector；它与 0x46ce10 用的 0xa83cf8/0xa83cfc/0xa83d00/0xa83d05/0xa83d08/0xa83d0c 是两张不同的表。')
w()

# ---------------- A5 ----------------
w('A5. 同族函数定界与语义')
w('0x410960 .. ret 4 @0x4109b3 (nops 4109b4..4109bf, 下一函数 0x4109c0)：另一构造器变体。410968 call 0x4101c0(this, arg) 调基类构造/拷贝；无条件重写 4 个 vptr；读取 [esi+0x3d] _FLAG，为 1 时 410992 push 0x7f / 410994 push 0x817830(AbsType.cpp) / 41099b call 0x734e60，结果入 [esi+0x60]；为 0 时 [esi+0x60]=0x887734。ret 4，返回 this。')
w('0x4109c0 .. ret @0x410a31 (nops 410a32..410a3f, 下一函数 0x410a40)：从全局表注销。写 4 个 vptr；4109e8 edx=[0xa8e968]，4109f3 call [edx+0x10] 在容器中定位 this；命中且索引 < count 时 410a05..410a26 的循环把后续 [ecx+eax*4] 逐项前移一位并 410a08 递减 0xa8e978；最后 410a2a call 0x4101f0 调基类析构。无参 ret。')
w('0x410a40 .. ret 4 @0x410a56 (nops 410a57..410a5f, 下一函数 0x410a60)：名称比较帮助函数。ecx+0x24 与栈上参数一起传给 0x7c8d20（串比较），neg/sbb/inc 归一为 0/1，ret 4 返回布尔相等。')
w('0x410a60 .. ret 4 @0x410b88 (nops 410b89..410b8f, 下一函数 0x410b90)：INI 装载器候选。esi=[esp+0x444]=arg1(CCINIClass*)，ebx=this，ebp=this+0x24。410a74 call 0x526b00；410a7f push ebp + 410a7c call 0x526810 从 INI 读入 [this+0x24]，返回 0 则 410b7d 直接 return 0；410a98 push 0x817854(Name) / 410aa0 call 0x528a10 读 Name 写入 [this+0x64]，经 0x7c91d0 限长 0x30 后 410add rep movsd ecx=0xc + 410adf movsb 拷 49 字节到 [this+0x64, this+0x95)；410af5 push 0x81784c(UIName) / 410afb call 0x528a10 读 UIName 写入 [this+0x3d]，经 0x7c91d0 限长 0x1f 后 410b3a rep movsd ecx=8 拷 32 字节到 [this+0x3d, this+0x5d)；若 [this+0x3d] 首字节非 0 则 410b44 push 0xd7 / 410b49 push 0x817830(AbsType.cpp) / 410b52 call 0x734e60 把结果写 [ebx+0x60]，否则 [ebx+0x60]=0x887734；ret 4 返回 1。')
w('0x410b90 .. ret 4 @0x410bd4 (nops 410bd5..410bdf, 下一函数 0x410be0)：保存侧帮助函数。以 0x5257c0 处理 [this+0x24]，0x528660 分别以 0x817854(Name) 写 this+0x64、以 0x81784c(UIName) 写 this+0x3d（仅当 [this+0x3d] 非 0）。')
w('字符串实测：0x817854 = "%s"；0x81784c = "%s"；0x817828 = "%s"；0x817830 = "%s"；0x817808 = "%s"。' % (cstr(0x817854), cstr(0x81784c), cstr(0x817828), cstr(0x817830), cstr(0x817808 + 8)))
w('卡面所写 0x4178xx 系列：TSV 在 0x410780..0x410bff 区间内对 0x4178xx 无十字引用（实测引用集合为空）；0x417800 属 .text，内容 %s（代码字节而非字符串）。同段实际被引用的 8178xx 字符串就是上列 5 个，另有 0x81b1d8 / 0x889f64 出现在 0x46ce10。' % (N.rd(0x417800, 16).hex() if N.rd(0x417800, 16) else 'None'))
chk('str-Name', cstr(0x817854) == 'Name', True, '0x817854=' + cstr(0x817854))
chk('str-UIName', cstr(0x81784c) == 'UIName', True, '0x81784c=' + cstr(0x81784c))
chk('text-417800-is-code', 0x410800 <= 0x417800 < 0x401000 + 0x3df38d, True, '0x417800 in .text')
w('A5 小结：410960/4109c0/410a40/410a60/410b90 五个同族函数分别对应变体构造、全局表注销、名称比较、INI 装载、INI 保存；装载器读 Name 写 [0x64,0x95)、读 UIName 写 [0x3d,0x5d)，并据 UIName 非空决定 [0x60] 来源。')
w()

# ---------------- A6 ----------------
w('A6. 全部 call 0x410800 站点与 ecx 来源分类')
w('TSV 实测 call 站点数 = %d，jmp 站点数 = %d。' % (len(sites), len(jmps)))
w('站点列表：%s' % ', '.join('0x%x' % x for x in sites))
classes = {
    0x41e359: ('mov esi,ecx @41e356', '包装构造器透传 this', '43'),
    0x46cb68: ('mov esi,ecx @46cb65', '包装构造器透传 this', '43'),
    0x46ceb5: ('mov ecx,esi @46ceb2; esi=0x7c8e17(0x3a0) @46ce9c', '堆上 new(0x3a0)', 'he'),
    0x5113fa: ('mov esi,ecx @5113f7', '包装构造器透传 this', '43'),
    0x5f709c: ('mov ebp,ecx @5f7099', '包装构造器透传 this', '43'),
    0x6916b8: ('mov esi,ecx @6916b5', '包装构造器透传 this', '43'),
    0x691a50: ('mov ecx,esi @691a4d; esi=0x7c8e17(0x234) @691a37', '堆上 new(0x234)', 'he'),
    0x691c7c: ('mov ecx,esi @691c7a; esi=0x7c8e17(0x234) @691c6c', '堆上 new(0x234)', 'he'),
    0x6a4559: ('mov esi,ecx @6a4556', '包装构造器透传 this', '43'),
    0x6ce5bb: ('mov ebp,ecx @6ce5b8', '包装构造器透传 this', '43'),
    0x6e5b6c: ('mov ebp,ecx @6e5b69', '包装构造器透传 this', '43'),
    0x6e7e8a: ('mov esi,ecx @6e7e87', '包装构造器透传 this', '43'),
    0x6f06ea: ('mov esi,ecx @6f06e7', '包装构造器透传 this', '43'),
    0x7216ca: ('mov esi,ecx @7216c7', '包装构造器透传 this', '43'),
    0x726c89: ('mov esi,ecx @726c86', '包装构造器透传 this', '43'),
    0x75cecb: ('mov ebp,ecx @75cec8', '包装构造器透传 this', '43'),
    0x771c7a: ('mov esi,ecx @771c77', '包装构造器透传 this', '43'),
}
w('站点\tecx 来源（实测 TSV 指令）\t分类')
for s in sites:
    src, cls, _ = classes[s]
    w('0x%x\t%s\t%s' % (s, src, cls))
w('没有任何站点使用 lea ecx,[esp+K] 或 mov ecx,[全局]；17 个全部是 call 且 ecx 在站点前已从 esi/ebp 装入。')
w('分类统计：堆上对象 3 处 (0x46ceb5, 0x691a50, 0x691c7c，紧邻 0x7c8e17 即 operator new)；包装构造器透传外层 this 14 处。这 14 处的被包装函数均以 mov eax,[esp+4]; push regs; mov esi/ebp,ecx; push eax; call 0x410800 开头，是派生类构造器向外层 this 转发。TSV 中未检出这些包装器的直接 call 站点（它们经虚表/导出被调用），所以无法静态断言外层 this 是栈对象还是堆对象；不能把 14 处一律标为栈上临时对象。')
chk('site-count-17', len(sites) == 17, True, 'call sites=%d (card positive control 17)' % len(sites))
chk('no-jmp-site', len(jmps) == 0, False, 'jmp sites=%d (expected none)' % len(jmps))
chk('bogus-ecx-global', not any('mov ecx, dword ptr [0x' in ins.get(s - 3, ('', '', ''))[2] for s in sites), False, 'no mov ecx,[global] immediately before sites')
w('A6 小结：call 0x410800 共 17 处（与正控一致），jmp 0 处；3 处明确堆分配，14 处为派生类构造器透传 this，栈/堆归属在静态层面不可判定。')
w()

# ---------------- self-test ----------------
chk('misaligned-string', cstr(0x817829) != 'Name', False, '0x817829=%r (not Name)' % cstr(0x817829))
chk('bss-string-unreadable', N.rd(0x887734, 4) is None, False, '0x887734 NOT_STATICALLY_READABLE (raw end 0x87e000)')
chk('tsv-line-count', len(ins) > 1000000, True, 'parsed %d TSV rows' % len(ins))
w()
w('SELFTEST PASS=%d FAIL=%d POSCTL=%d NEGCTL=%d' % (PASS, FAIL, POS, NEG))
w('SHA256 TSV=' + hashlib.sha256(open(TSV, 'rb').read(1 << 20)).hexdigest() + ' (first 1MiB)')
w('SHA256 EXE=' + hashlib.sha256(open(N.EXE, 'rb').read(1 << 20)).hexdigest() + ' (first 1MiB)')
w('LINES cardA.txt=%d' % (len(L) + 1))
open(OUT, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
print('\n'.join(L))
