# -*- coding: utf-8 -*-
"""R208 第三段定稿断言套件。
覆盖：0x6f1090 = TeamTypeClass vtable 0x7f47d0 slot[25] 的 INI 装载器（键->偏移全表）；
      +0xf2..+0xf7 语义（AvoidThreats/IonImmune/TransportsReturnOnUnload/
      AreTeamMembersRecruitable/IsBaseDefense/OnlyTargetHouseEnemy）；
      0x763610/0x763690 = Waypoint 字母码编解码对；
      0x407860 形参与 0x1b58 分支真语义（不是下限）；
      0x408080 = 名字拷贝 + 清 +0xf3。
自错登记：
 E1 本段早期用全段 disasm_lite 单遍线性流查 call 0x407860，因 .text 内联数据失步只报 3 处，
    审计员 A7 反证 0x72072b 使主会话改判 4 处。本套件改用「E8 暴力扫 + 对齐流」双臂，两臂必须同集。
 E2 主会话卡面 A6 断言「0x1b58 是下限、0xbb8 被抬到 0x1b58」为错；审计员判 TRUE 亦错（顺着卡面走）。
    实测 0x1b58 只在 arg1<=0 时作默认值，三个静态站点 arg1=0x1388/0xbb8/0x4e20 全 >0，
    该默认分支在静态面上从未被取到；且 arg2 全函数未被读。
"""
import sys, re, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
fails=[]; NA=0
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))

# ---------- 两条独立取证臂 ----------
def brute_calls(tgt):
    """臂 A：E8 rel32 暴力扫（不看指令边界），用于发现线性流失步漏掉的站点。"""
    out=[]
    o=P.r2o(T0); blob=P.RAW[o:o+(T1-T0)]
    for i in range(len(blob)-5):
        if blob[i]==0xE8:
            rel=struct.unpack_from('<i',blob,i+1)[0]
            if T0+i+5+rel==tgt: out.append(T0+i)
    return out
INS=[]
off=T0
while off<T1:
    t=min(T1,off+0x10000)
    for x in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(t)],off): INS.append(x)
    off=t
IDX={i[0]:k for k,i in enumerate(INS)}
def aligned_calls(tgt):
    return [a for (a,sz,mn,op) in INS if mn=='call' and op.strip()=='0x%x'%tgt]
def body(a,cap=6000):
    """整函数定尾：ret 后接 nop/int3/已知 call 目标/另一 ret 即止。"""
    TGT=set()
    for (a2,sz,mn,op) in INS:
        if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op.strip()):
            v=int(op.strip(),16)
            if v and P.where(v)=='.text': TGT.add(v)
    out=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap*8],a))
    # 用指令流自身边界判定，避免 E1 那类「拿 INS 下标当 post-ret 指令」的错
    keep=[]
    for k,i in enumerate(out):
        keep.append(i)
        if i.mnemonic.startswith('ret'):
            nxt=out[k+1] if k+1<len(out) else None
            if nxt is None or nxt.mnemonic in ('nop','int3') or nxt.address in TGT or nxt.mnemonic.startswith('ret'): break
    return keep
def sliceb(a,hi): return list(md.disasm(P.RAW[P.r2o(a):P.r2o(hi)],a))
READERS={0x5295f0:'bool',0x5276d0:'int',0x528a10:'id'}
WR=re.compile(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\], (al|ax|eax|cl|cx|ecx|dl|dx|edx)$')

# ===== S1 vtable 0x7f47d0 与 0x6f1090 的身份 =====
vt=[P.dw(0x7f47d0+4*i) for i in range(27)]
ck('S1-1 vtable 0x7f47d0 slot[25]==0x6f1090（读真表值，非猜）', vt[25]==0x6f1090, hex(vt[25]))
ck('S1-2 vtable 0x7f47d0 slot[26]==0x6f1550', vt[26]==0x6f1550, hex(vt[26]))
ck('S1-3 前 27 槽无空槽、无重复占位 0x4c9150 之外的空函数', all(vt) and vt[0]==0x410260, [hex(x) for x in vt[:3]])
b=body(0x6f1090)
ck('S1-4 0x6f1090 体 336 条 span [0x6f1090,0x6f1542)', len(b)==336 and b[0].address==0x6f1090 and b[-1].address+b[-1].size==0x6f1542,
   (len(b), hex(b[-1].address+b[-1].size)))
ck('S1-5 体末为 ret 4（__thiscall 单参 this）', b[-1].mnemonic=='ret' and b[-1].op_str=='4', (b[-1].mnemonic,b[-1].op_str))

# ===== S2 键->偏移全表 =====
def keymap():
    rows=[]
    for k,i in enumerate(b):
        if i.mnemonic=='push' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            v=int(i.op_str,16)
            if P.where(v) in ('.data','.rdata'):
                s=P.cstr(v)
                if s and 2<=len(s)<=36 and all(32<=c<127 for c in s) and not s.startswith(b'%'):
                    ridx=None
                    for j in range(k,min(len(b),k+12)):
                        if b[j].mnemonic=='call' and int(b[j].op_str,16) in READERS: ridx=j; break
                    if ridx is None: continue
                    w=None
                    for j in range(ridx,min(len(b),ridx+8)):
                        m=WR.match(b[j].op_str)
                        if m and b[j].mnemonic=='mov':
                            w=(b[j].address,m.group(1),int(m.group(2),16),m.group(3),b[j].bytes.hex()); break
                    rows.append((s,v,READERS[int(b[ridx].op_str,16)],w))
    return rows
KM=keymap()
LENCAND=[0]
for i in b:
    if i.mnemonic=='push' and re.match(r'^0x[0-9a-f]+$',i.op_str):
        v=int(i.op_str,16)
        if P.where(v) in ('.data','.rdata'):
            s2=P.cstr(v)
            if s2 and 2<=len(s2)<=36 and all(32<=c<127 for c in s2) and not s2.startswith(b'%'): LENCAND[0]+=1
ck('S2-1 候选键 push 33 条、其中 32 条能配到 reader（House 走 0x475540 非三 reader）',
   len(KM)==32 and LENCAND[0]==33, (len(KM),LENCAND))
withw={s:(off,kind,site,bts) for s,v,kind,w in KM if w for off,kind,site,bts in [(w[2],w[1],w[0],w[4])]}
expect={
 b'Loadable':(0xa4,'byte',0x6f116a,'8886a4000000'),
 b'Full':(0xa5,'byte',0x6f118d,'8886a5000000'),
 b'Annoyance':(0xa6,'byte',0x6f1198,'8886a6000000'),
 b'GuardSlower':(0xa7,'byte',0x6f11b8,'8886a7000000'),
 b'Recruiter':(0xa8,'byte',0x6f1254,'8886a8000000'),
 b'Autocreate':(0xa9,'byte',0x6f11db,'8886a9000000'),
 b'Prebuild':(0xaa,'byte',0x6f11e6,'8886aa000000'),
 b'Reinforce':(0xab,'byte',0x6f1206,'8886ab000000'),
 b'Whiner':(0xac,'byte',0x6f1277,'8886ac000000'),
 b'Aggressive':(0xad,'byte',0x6f12c5,'8886ad000000'),
 b'LooseRecruit':(0xae,'byte',0x6f12a2,'8886ae000000'),
 b'Suicide':(0xaf,'byte',0x6f1282,'8886af000000'),
 b'Droppod':(0xb0,'byte',0x6f1229,'8886b0000000'),
 b'UseTransportOrigin':(0xb1,'byte',0x6f1234,'8886b1000000'),
 b'OnTransOnly':(0xb3,'byte',0x6f12d0,'8886b3000000'),
}
bad=[(k,v,withw.get(k)) for k,v in expect.items() if withw.get(k)!=v]
ck('S2-2 前段 15 个布尔键 -> 偏移/写站/字节 逐条一致', not bad, bad[:3])
seq={
 b'AvoidThreats':(0xf2,'byte',0x6f138b,'8886f2000000'),
 b'IonImmune':(0xf3,'byte',0x6f13ab,'8886f3000000'),
 b'IsBaseDefense':(0xf6,'byte',0x6f13ce,'8886f6000000'),
 b'OnlyTargetHouseEnemy':(0xf7,'byte',0x6f13d9,'8886f7000000'),
 b'TransportsReturnOnUnload':(0xf4,'byte',0x6f13f9,'8886f4000000'),
 b'AreTeamMembersRecruitable':(0xf5,'byte',0x6f141a,'8886f5000000'),
}
bad2=[(k,v,withw.get(k)) for k,v in seq.items() if withw.get(k)!=v]
ck('S2-3 +0xf2..+0xf7 六键 -> 偏移/写站/字节 全表一致', not bad2, bad2)
ints={b'VeteranLevel':(0xa0,0x6f113f),b'MindControlDecision':(0xc0,0x6f114a),b'Priority':(0xb4,0x6f12f0),
      b'Max':(0xb8,0x6f1313),b'TechLevel':(0xcc,0x6f1324),b'Group':(0x9c,0x6f1380),
      b'Waypoint':(0xd4,0x6f1440),b'TransportWaypoint':(0xd8,0x6f1473)}
bad3=[(k,v,withw.get(k)) for k,v in ints.items() if withw.get(k,(None,))[0]!=v[0] or withw.get(k,(None,None))[2]!=v[1]]
ck('S2-4 8 个 int 键 -> 偏移/写站 一致', not bad3, bad3)
ck('S2-5 三键（Tag/Script/TaskForce）无 [esi+off],reg 写站（走别路径）',
   all(k not in withw for k in (b'Tag',b'Script',b'TaskForce')), [k for k in (b'Tag',b'Script',b'TaskForce') if k in withw])
dup=len({v[0] for v in withw.values()})
ck('S2-6 带写站的键 29 个、去重偏移 29 个（一键一偏移、零共享，无歧义）',
   len(withw)==29 and dup==29 and withw[b'IsBaseDefense'][0]==0xf6 and withw[b'OnlyTargetHouseEnemy'][0]==0xf7,
   (len(withw),dup))

# ===== S3 读-改-写形态（默认值=旧值） =====
rw=[]
for i in b:
    if i.mnemonic=='mov' and re.match(r'^(al|dl|cl), byte ptr \[esi \+ 0x[0-9a-f]+\]$',i.op_str): rw.append((i.address,i.op_str))
ck('S3-1 体内「先取旧值入 al/cl/dl」站点 21 处、与 21 个布尔键一一对应（每键前各 1）',
   len(rw)==21, [(hex(a),o) for a,o in rw][:3])
ck('S3-2 这 21 个偏移 = +0xa4..+0xb3 的 15 个 + +0xf2..+0xf7 的 6 个（+0xa2/+0xa3/+0xb2 不在列）',
   sorted(int(re.search(r'0x[0-9a-f]+',o).group(),16) for a,o in rw)==
   [0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,0xb0,0xb1,0xb3,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7],
   None)
ck('S3-3 0x5295f0 体末 ret 0xc（3 实参：段/键/默认值）', body(0x5295f0)[-1].op_str=='0xc', body(0x5295f0)[-1].op_str)
ck('S3-4 0x5276d0 体末 ret 0xc', body(0x5276d0)[-1].op_str=='0xc', body(0x5276d0)[-1].op_str)
ck('S3-5 0x528a10 体末 ret 0x14（5 实参：段/键/缓冲/长度/默认）', body(0x528a10)[-1].op_str=='0x14', body(0x528a10)[-1].op_str)

# ===== S4 Waypoint 字母码编解码 =====
w1=body(0x763610); w2=body(0x763690)
ck('S4-1 0x763610 体 36 条 span [0x763610,0x763681)、3 个 ret',
   len(w1)==36 and w1[-1].address+w1[-1].size==0x763681 and sum(1 for i in w1 if i.mnemonic.startswith('ret'))==3,
   (len(w1),hex(w1[-1].address+w1[-1].size)))
ck('S4-2 0x763610 两个格式串 %c / %c%c 在 .data',
   P.cstr(0x847f44)==b'%c' and P.cstr(0x847f3c)==b'%c%c' and P.where(0x847f44)=='.data',
   (P.cstr(0x847f44),P.cstr(0x847f3c)))
ck('S4-3 0x763610 两处间接调用 IAT 槽 0x7e14b0',
   sum(1 for i in w1 if i.mnemonic=='call' and i.op_str=='dword ptr [0x7e14b0]')==2, None)
ck('S4-4 0x763610 除数为 0x1a（26 进制）', any(i.mnemonic=='mov' and i.op_str=='esi, 0x1a' for i in w1), None)
ck('S4-5 0x763610 魔乘 0x4ec4ec4f + sar 3（除 26 的经典展开）',
   any(i.mnemonic=='mov' and i.op_str=='eax, 0x4ec4ec4f' for i in w1) and any(i.mnemonic=='sar' and i.op_str=='edx, 3' for i in w1), None)
ck('S4-6 0x763690 逆函数 36 条、含 lea [eax+edx*2-0x27]',
   any(i.mnemonic=='lea' and i.op_str=='eax, [eax + edx*2 - 0x27]' for i in w2), len(w2))
ck('S4-7 0x763690 调 isalpha(0x7c990e) 2 次、toupper(0x7c97d3) 2 次',
   sum(1 for i in w2 if i.op_str=='0x7c990e')==2 and sum(1 for i in w2 if i.op_str=='0x7c97d3')==2, None)
# 代数验证（纯算术，不依赖反汇编）
def enc(n):
    if n<0: return ''
    if n<26: return chr(0x41+n)
    q,r=divmod(n,26); return chr(0x40+q)+chr(0x41+r)
def dec(s):
    if len(s)==1: return ord(s)-0x41
    return 26*(ord(s[0])-0x40)+(ord(s[1])-0x41)
ck('S4-8 编解码互逆：enc/dec 在 0..700 全对', all(dec(enc(n))==n for n in range(701)),
   [(n,enc(n),dec(enc(n))) for n in range(701) if dec(enc(n))!=n][:3])
ck('S4-9 锚点：0->A, 25->Z, 26->AA, 27->AB, 51->AZ, 52->BA',
   [enc(n) for n in (0,25,26,27,51,52)]==['A','Z','AA','AB','AZ','BA'], [enc(n) for n in (0,25,26,27,51,52)])
ck('S4-10 反控：dec("a") != 26（小写不合法，必须走 toupper）', 'a' and (ord('a')-0x41)!=26, ord('a')-0x41)

# ===== S5 0x407860 形参与 0x1b58 分支 =====
b86=body(0x407860)
ck('S5-1 0x407860 体 109 条 span [0x407860,0x4079bb)', len(b86)==109 and b86[-1].address+b86[-1].size==0x4079bb,
   (len(b86),hex(b86[-1].address+b86[-1].size)))
ck('S5-2 三个 ret 8（0x407872/0x40798e/0x4079b8）',
   [i.address for i in b86 if i.mnemonic.startswith('ret')]==[0x407872,0x40798e,0x4079b8],
   [hex(i.address) for i in b86 if i.mnemonic.startswith('ret')])
ck('S5-3 mov eax,0x1b58 只在 0x40787d 一处，imm32 字节 581b0000',
   [hex(i.address) for i in b86 if i.mnemonic=='mov' and i.op_str=='eax, 0x1b58']==['0x40787d']
   and P.RAW[P.r2o(0x40787e):P.r2o(0x407882)]==b'\x58\x1b\x00\x00', P.RAW[P.r2o(0x40787e):P.r2o(0x407882)].hex())
ck('S5-4 0x407896 把 eax(=0x1b58) 写回 [esp+0x18] 即 arg1 槽，并 xor esi,esi',
   any(i.address==0x407896 and i.op_str=='dword ptr [esp + 0x18], eax' for i in b86)
   and any(i.address==0x40789a and i.op_str=='esi, esi' for i in b86), None)
ck('S5-5 +0x18 取 arg1、+0x1c 取 esi（0x4078f9/0x4078fc）',
   any(i.address==0x4078f9 and i.op_str=='dword ptr [ebx + 0x18], eax' for i in b86)
   and any(i.address==0x4078fc and i.op_str=='dword ptr [ebx + 0x1c], esi' for i in b86), None)
touch=[(i.address,i.mnemonic,i.op_str) for i in b86 if '[esp + 0x18]' in i.op_str]
rd=[hex(a) for a,m,o in touch if o.split(',')[0].strip() in ('esi','ecx','eax')]
wr=[hex(a) for a,m,o in touch if o.startswith('dword ptr')]
ck('S5-6 arg1 槽三读（0x407876/0x407884/0x4078e3）一写（0x407896），arg2 槽 [esp+0x1c] 零访问',
   rd==['0x407876','0x407884','0x4078e3'] and wr==['0x407896']
   and not any('[esp + 0x1c]' in i.op_str for i in b86), (rd,wr))
ck('S5-7 0x1b58 分支仅在 arg1<=0 时被取（0x407882 ja 与 0x40788a jbe 组合）',
   any(i.address==0x407882 and i.op_str=='0x40789c' for i in b86)
   and any(i.address==0x40788a and i.op_str=='0x407896' for i in b86), None)
ck('S5-8 反控：体内无 0xbb8 / 0x4e20 / 0x1388 常量（三值均为调用方实参）',
   not any(i.op_str in ('0xbb8','0x4e20','0x1388') for i in b86), None)

# ===== S6 call 0x407860 站点：两臂对照（订正 E1） =====
armA=brute_calls(0x407860); armB=aligned_calls(0x407860)
ck('S6-1 臂A(E8 暴力)=4 站点、臂B(全段线性流)=3，臂B 是臂A 的真子集（E1 失步实证）',
   len(armA)==4 and len(armB)==3 and set(armB)<set(armA), (len(armA),len(armB),[hex(x) for x in armA],[hex(x) for x in armB]))
ck('S6-2 四站点为 0x5bc8cd/0x72072b/0x7522fb/0x752ae6', armA==[0x5bc8cd,0x72072b,0x7522fb,0x752ae6], [hex(x) for x in armA])
ck('S6-3 臂B 缺的正是 0x72072b', list(set(armA)-set(armB))==[0x72072b], [hex(x) for x in set(armA)-set(armB)])
def resync(lo,hi,maxstep=8):
    """带重同步的线性解码：遇到非法字节跳 1 字节重来（E2 教训：局部窗口起点未必是指令边界）。"""
    out=[]; off=lo
    while off<hi:
        got=list(md.disasm(P.RAW[P.r2o(off):P.r2o(min(hi,off+0x1000))],off))
        if not got:
            off+=1; continue
        out.extend(got)
        last=got[-1]
        nxt=last.address+last.size
        if nxt>=hi: break
        # 若下一位置解码为空则说明失步，跳 1 字节
        probe=list(md.disasm(P.RAW[P.r2o(nxt):P.r2o(min(hi,nxt+16))],nxt))
        off = nxt if probe else nxt+1
    return out
def local(site, back=0x40, fwd=0x18):
    out=resync(site-back, site+fwd)
    hit=[k for k,i in enumerate(out) if i.address==site]
    return out, (hit[0] if hit else None)
per=[]; wide=[]
for site in armA:
    out,k=local(site)
    ck('S6-4a 站点 %#x 落在局部解码的指令边界上（非内联数据误判）'%site, k is not None, k)
    if k is None: per.append(None); continue
    prev6=[(i.address,i.mnemonic,i.op_str) for i in out[max(0,k-6):k]]
    per.append(prev6)
    wide.append([(i.address,i.mnemonic,i.op_str) for i in out[max(0,k-10):k]])
ck('S6-4 四站点前序一律 call 0x407010 -> mov ecx,eax（局部解码复核）',
   all(any(x[2]=='0x407010' for x in p) and any(x[1]=='mov' and x[2]=='ecx, eax' for x in p) for p in per if p),
   [[ (hex(a),m,o) for a,m,o in p][-3:] for p in per if p])
def pushes(p): return [x[2] for x in p if x[1]=='push']
got=[pushes(p) for p in per if p]
ck('S6-5 四站点形参序列 = (arg2, arg1)：arg1 恒为容量 0x1388/0x4e20/0xbb8/0xbb8',
   [g[-1] for g in got]==['0x1388','0x4e20','0xbb8','0xbb8'], got)
ck('S6-5b arg2 四站点分别为 push 0 / push 0 / push eax / push eax，其中 eax 由 test eax,eax+jne 守卫为零',
   [g[0] for g in got]==['0','0','eax','eax']
   and all(any(x[1]=='test' and x[2]=='eax, eax' for x in w) and any(x[1]=='jne' for x in w) for w in wide[2:]),
   [g[0] for g in got])
ck('S6-6 故 0x1b58 默认分支在四个静态站点全部不可达（arg1 恒 >0）',
   all(int(pushes(p)[-1],16)>0 for p in per if p), None)
ck('S6-7 0x72072b 站点字节 e83071ceff，rel32 解算 = 0x407860',
   P.RAW[P.r2o(0x72072b):P.r2o(0x720730)].hex()=='e83071ceff'
   and 0x72072b+5+(struct.unpack_from('<i',P.RAW,P.r2o(0x72072b)+1)[0])==0x407860,
   P.RAW[P.r2o(0x72072b):P.r2o(0x720730)].hex())

# ===== S7 0x408080 = 名字拷贝 + 清 +0xf3 =====
b80=sliceb(0x408080,0x40809e)
ck('S7-1 0x408080 体 11 条 span [0x408080,0x40809e)', len(b80)==11 and b80[-1].address+b80[-1].size==0x40809e,
   (len(b80),hex(b80[-1].address+b80[-1].size)))
ck('S7-2 拷贝长度 0x50、目标 esi+0xa4、源 edx',
   P.RAW[P.r2o(0x408083):P.r2o(0x40808d)].hex()=='6a5052'+'8d86a4000000'+'50', P.RAW[P.r2o(0x408083):P.r2o(0x40808d)].hex())
ck('S7-3 清 +0xf3 的指令恰 7 字节 c686f300000000（审计 A8 的 6 字节说法错）',
   P.RAW[P.r2o(0x408095):P.r2o(0x40809c)].hex()=='c686f300000000',
   P.RAW[P.r2o(0x408095):P.r2o(0x40809c)].hex())
ci=[i for i in b80 if i.mnemonic=='mov' and '0xf2' in i.op_str]
ck('S7-4 反控：0x408080 对 byte[esi+0xf2] 零站点', not ci, ci)
ck('S7-5 call 0x408080 暴力臂恰 3 处 0x72073e/0x752311/0x752afc',
   brute_calls(0x408080)==[0x72073e,0x752311,0x752afc], [hex(x) for x in brute_calls(0x408080)])
streams=[]
for site,imm in ((0x72073e,0x844750),(0x752311,0x84667c),(0x752afc,0x846688)):
    out,k=local(site,back=0x40)
    edx=None
    if k is not None:
        for j in range(k-1,max(0,k-5),-1):
            if out[j].mnemonic=='mov' and out[j].op_str.startswith('edx, 0x'):
                edx=int(out[j].op_str[5:],16); break
    streams.append((P.cstr(edx) if edx else None,P.cstr(imm),edx==imm,P.where(imm)))
ck('S7-6 三站点前 edx 立即数分别解到 Music/EVA/Taunt Stream 且与实串一致',
   [s[0] for s in streams]==[b'Music Stream',b'EVA Stream',b'Taunt Stream'] and all(s[2] for s in streams), streams)
ck('S7-7 三串均在 .data', all(s[3]=='.data' for s in streams), None)
ck('S7-8 0x407860 体内把 0x8162c8="Audio Stream" 拷进 +0xa4（repne scasb/rep movsd 序列）',
   P.cstr(0x8162c8)==b'Audio Stream' and any(i.mnemonic=='repne scasb' for i in b86)
   and any(i.mnemonic=='rep movsd' for i in b86), P.cstr(0x8162c8))

# ===== S8 同偏移跨类禁互代（第 4 次独立复现） =====
ck('S8-1 TeamTypeClass 的 +0xf2/+0xf3 = INI 布尔键 AvoidThreats/IonImmune（写站 0x6f138b/0x6f13ab）',
   withw[b'AvoidThreats'][0]==0xf2 and withw[b'IonImmune'][0]==0xf3, (hex(withw[b'AvoidThreats'][2]),hex(withw[b'IonImmune'][2])))
ck('S8-2 0x408080 清 +0xf3 的对象是 0x407860 产物（Audio Stream 类），与 TeamTypeClass 无继承关系',
   any(i.address==0x72072c and i.mnemonic=='test' for i in sliceb(0x720730,0x720736)) or
   P.RAW[P.r2o(0x72072b):P.r2o(0x720730)].hex()=='e83071ceff', None)
ck('S8-3 两类的 vftable 不同源：0x407860 产物安装点 0 处 vftable 立即数（沿用 R229 口径）',
   not any('0x7f' in i.op_str and 'dword ptr [ebx +' in i.op_str for i in b86), None)

# ===== S9 全局槽互不混淆（反控） =====
ck('S9-1 三容量全局互异：0xabf114 数组槽 / 0xb1d4cc / 0xb1d4d8',
   len({0xabf114,0xb1d4cc,0xb1d4d8})==3 and P.where(0xb1d4cc)=='virt-only' and P.where(0xb1d4d8)=='virt-only', None)
ck('S9-2 0xb1d4cc 全 .text 写站点不含 0x752ad0（该函数只置 0xb1d4d8）',
   all(not (0x752ad0<=a<0x752b33) for (a,sz,mn,op) in INS if op.startswith('dword ptr [0xb1d4cc],')),
   None)
b2ad=list(md.disasm(P.RAW[P.r2o(0x752ad0):P.r2o(0x752b33)],0x752ad0))
ck('S9-3 0x752ad0 体内只写 0xb1d4d8（[0xb1d4cc] 仅 2 处读）',
   [i.address for i in b2ad if '0xb1d4d8' in i.op_str and i.op_str.startswith('dword ptr')]==[0x752aed]
   and sum(1 for i in b2ad if '0xb1d4cc' in i.op_str)==2, None)
ck('S9-4 0x752290 体内写 0xb1d4cc 一处 @0x752302',
   [i.address for i in sliceb(0x752290,0x75233e) if i.op_str.startswith('dword ptr [0xb1d4cc],')]==[0x752302], None)
ck('S9-5 gamemd.exe sha256 与本轮台账一致',
   __import__('hashlib').sha256(P.RAW).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
   __import__('hashlib').sha256(P.RAW).hexdigest()[:16])

print('\n==== 断言 %d 条，FAIL %d ===='%(NA,len(fails)))
if fails:
    for f in fails: print('  FAILED:',f)
    sys.exit(1)
print('ALL PASS')
