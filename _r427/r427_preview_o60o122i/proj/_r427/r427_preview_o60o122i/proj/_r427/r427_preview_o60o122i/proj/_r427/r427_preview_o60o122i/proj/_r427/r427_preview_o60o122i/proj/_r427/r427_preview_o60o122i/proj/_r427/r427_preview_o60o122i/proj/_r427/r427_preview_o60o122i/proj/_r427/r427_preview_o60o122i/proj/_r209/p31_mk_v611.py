# -*- coding: utf-8 -*-
"""R209 第三段：生成 FACT_INDEX V611（只写版本目录，不改指针）。"""
import io,os,hashlib,csv
R='/home/t628/projects/ra2-campaign-forge'; T=R+'/lead/next_re_20261117_r14'
OLD=T+'/R17_R131_FACTINDEX_V610/FACT_INDEX.tsv'
NEWD=T+'/R17_R131_FACTINDEX_V611'; NEW=NEWD+'/FACT_INDEX.tsv'
OLDSHA='5b44a9f6a80dbb3f3191449b6a6b8bced1595703e65204e5581c9b10153d02e0'; OLDB=346891
raw=open(OLD,'rb').read(); fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
ck('A1 V610 sha == 钉住值',hashlib.sha256(raw).hexdigest()==OLDSHA,hashlib.sha256(raw).hexdigest()[:16])
ck('A2 V610 字节 == 钉住值',len(raw)==OLDB,len(raw))
ck('A3 V610 CR=0',raw.count(b'\r')==0)
rows=list(csv.reader(io.StringIO(raw.decode('utf-8'),newline=''),delimiter='\t'))
ck('A4 57 行 / 每行 5 列',len(rows)==57 and all(len(r)==5 for r in rows),(len(rows),set(len(r) for r in rows)))
ADD29=(
' ㉗**R209 House slot[25] = 0x511850 INI 装载器 38 键全表（新取得，本条为 R208 F29 ㉒ 的 House 侧对称物）**：'
'0x7eab58 连续 .text 槽恰 27 个，slot[25]=0x511850、slot[26]=0x410b90（Name/UIName 读取器）。'
'0x511850 体 **684 条** `[0x511850,0x512165)`、**2 个 ret 4**（0x512157 早退 al=0 / 0x512162 主体 al=1）；'
'线性解码首 ret 在 0x512157（第 677 条），递归可达多出 7 条 = 早退后不可线性到达的尾部；'
'全 .text 直接 call 0x511850 **0 处**（唯一入口是虚表 slot[25]）。'
'38 个 INI 键按体内出现序实测：Suffix / ParentCountry / Color / Prefix / Firepower / Groundspeed / Airspeed / Armor / ROF / Cost / BuildTime / '
'Multiplay / MultiplayPassive / WallOwner / SmartAI / ArmorInfantryMult / ArmorUnitsMult / ArmorAircraftMult / ArmorBuildingsMult / ArmorDefensesMult / '
'CostInfantryMult / CostUnitsMult / CostAircraftMult / CostBuildingsMult / CostDefensesMult / SpeedInfantryMult / SpeedUnitsMult / SpeedAircraftMult / '
'BuildTimeInfantryMult / BuildTimeUnitsMult / BuildTimeAircraftMult / BuildTimeBuildingsMult / BuildTimeDefensesMult / IncomeMult / '
'VeteranInfantry / VeteranUnits / VeteranAircraft / Side。'
'数值键 26 个 = **7 个 double**（`fstp qword ptr [ebx+off]`，off = +0xc8/+0xd0/+0xd8/+0xe0/+0xe8/+0xf0/+0xf8 步长 8，对应 Firepower/Groundspeed/Airspeed/Armor/ROF/Cost/BuildTime）'
' + **19 个 float**（`fstp dword ptr [ebx+off]`，off = +0x100..+0x148 步长 4，依次 Armor*/Cost*/Speed*/BuildTime* 四族各 5/5/3/5 与 IncomeMult）；'
'读入前各以 `mov edx,[ebx+off+4]` + `mov eax,[ebx+off]` 取旧 8 字节作默认值，读入器为 `0x5283d0`（26 次调用）。'
'布尔键 4 个（Multiplay→+0x1a5、MultiplayPassive→+0x1a6、WallOwner→+0x1a7、SmartAI→+0x1a8）走 `0x5295f0`，且每个键先 `mov reg, byte ptr [ebx+off]` 取旧值再 `mov byte ptr [ebx+off], al` 回写 ⇒ 读-改-写、默认值 = 旧值。'
'字符串键 4 个：Suffix→`lea edx,[ebx+0x1a0]`、ParentCountry→`lea edi,[ebx+0x98]` + `0x7c91d0`、Color→`0x474a90` 后 `mov [ebx+0xc0],eax`、Prefix→`mov byte [ebx+0x1a4],cl`。'
'VeteranInfantry/VeteranUnits/VeteranAircraft 三键各走独立 helper（`0x512dc0`/`0x513190`/`0x513560`）+ `0x7c9cc2`，不写 [ebx+off] 标量槽。'
'**Side 键是跨类旁路**：`0x512096 push 0x817334("Side")` → `0x51209e call 0x4756f0`，后者是独立 3 参函数（体 50 条 `[0x4756f0,0x475792)`、3 个 ret 0xc）：`0x528a10` 读串 → `0x6a46d0` 名转 id → 未命中 `push 0xb4` + `0x7c8e17` + `0x6a4550` 新建加进全局数组 `[0x8b4124]`/`[0x8b4130]`（写点 2+4=6，与 House 数组 2+4 同构），返回下标；House 侧只把结果落 `[ebx+0xbc]`。'
'反控：0x511850 体内对 +0x1180 零引用、对 `[ebx+0x1a9..]` 零写（对象界 0x1b0 自洽）。'
' ㉘**R209 全局对象 0xa8b230 身份定案（House 索引表的宿主，不是 House 数组）**：'
'唯一构造入口 0x52ba60（全 .text call 该函数仅 1 处 = 0x48cccf）：`mov eax,0x2f30` + call 0x7ca650（栈探测）→ `push 0x826180`（实测 C 串 `Init Game`）+ call 0x4068e0 打日志 → `push 0x3740` + call 0x7c8e17 申请 0x3740 字节 → `0x52ba8d call 0x6832c0` 构造 → `0x52ba94 mov [0xa8b230],eax`；失败分支 `push 0x82615c`（实测 `Failed to instantiate Scenario!`）。'
'0x6832c0 体 **180 条** `[0x6832c0,0x683552)`、1 个 c3（0x683551）；体内对 +0x1180 **零**引用（该表由运行期写者填，不在构造器里初始化）。'
'全 .text 写 [0xa8b230] 恰 3 处（0x52ba94 / 0x52bab6 / 0x6beb7d）。'
'因此 0x68c030 的 `mov eax,[ecx+eax*4+0x1180]` 读的是「Init Game 单例内的 16 槽 dword 索引表」，16*4=0x40 字节落在 0x1180..0x11bf << 对象大小 0x3740 内；与 House 对象（0x1b0）无关。'
'该表全 .text 精确口径：`dword ptr [base + idx*4 + 0x1180]` **写点 12**（0x5c2dc7 / 0x5c2e83 / 0x5c2ecc / 0x5d6977 / 0x5d69ca / 0x5d6a0e / 0x5d6b4c / 0x5d6c2f / 0x5ee761 / 0x5ee8a0 / 0x5ee8ca / 0x5ee9a7，基址均取自 `[0xa8b230]`），读点 1（0x68c030）；另有 4 处 `byte ptr [reg+0x1180]` 属别的类（0x4a8759 / 0x4a9485 / 0x4aba5e / 0x4aba9d，基址 esi/ebp）与 1 处 `lea ecx,[edx+0x1180]`（0x5d68ae）—— 一律不得与单例表混算。'
' ㉙**R209 全局 House 容器字段口径订正（推翻 R209 第二段 ㉓ 的「无独立容量常量」）**：0xa83c98 是 `DynamicVectorClass<PAVHouseTypeClass>` 对象（RTTI 两基类实测 `.?AV?$DynamicVectorClass@PAVHouseTypeClass@@@@` / `.?AV?$VectorClass@PAVHouseTypeClass@@@@`；析构期 vtable 0x7ea084 只 1 基类 `VectorClass`），'
'字段：+0 vfptr（构造期 0x7ea064@0x4e6ffd、析构期 0x7ea084@0x4e7028）、+4 元素指针 [0xa83c9c]、+8 容量 [0xa83ca0]、+0xc IsAllocated 字节 [0xa83ca4]（=1）、+0xd 另一字节 [0xa83ca5]（=0）、+0x10 Count [0xa83ca8]、+0x14 增长步长 [0xa83cac]（=0xa）。'
'⇒ **容量字段确实存在**（0xa83ca0），全 .text 仅 3 处引用（0x4e6fec 写 0 / 0x4e7053 写 0 / 0x51159d 读，用于 0x5115a3 `cmp eax,ecx` + 0x5115a5 `jl` 决定是否扩容）；"无独立容量常量"只对「常量」二字成立，对「字段」不成立。'
' ㉚**R209 同偏移跨类禁互代第 5 次复现（+0xc4）**：TeamTypeClass 的 +0xc4 是「House 指针缓存」，三角闭合 = 装载器 0x6f1090 写（0x6f10f4 写 0、0x6f110c 写 `0x502d30(house_id)` 返回指针）+ 写回器 0x6f1550 读（0x6f1566 `mov eax,[esi+0xc4]`，非空走 `[eax+0x34]→[+0xb8]`）+ 清理器 0x6f1030 写（0x6f104f `mov [ecx+0xc4],edx` 条件清零）。全 .text `mov dword ptr [reg+0xc4], reg/imm` **写点 14 处**（0x411c48/0x41e38c/0x421edb/0x4222bd/0x422756/0x4246d6/0x43586f/0x4359f7/0x43ee9d/0x4466cb/0x4496df/0x44b131…等分散在 0x41..0x74 各段），其中仅 0x6f104f 一处属 TeamTypeClass ⇒ 该偏移在不同类里语义各异，取用前必须先定类。'
)
ADD56=(' 【R209 第三段订正 · 聚合数必须声明扫描口径】**R209 第二段给出的「全 .text 1,394,134 条 / 重同步 97 处」是 64KB 分块的产物，换块长就变**：'
       '同一实现 4 种口径实测 —— 单遍整段（坏字节 +1 重同步）= **1,394,120 条 / 66 处**；16KB 分块 = 1,394,218 / 235；64KB 分块 = 1,394,134 / 97；1MB 分块 = 1,394,120 / 66。'
       '⇒「指令总数」与「重同步次数」都是**口径相关量**，报数时必须同时声明块长与重同步规则，否则不可复算。'
       '**站点数则是口径不变量**：同一 4 口径下 10 个 call 目标（0x5113f0=3 / 0x5117d0=33 / 0x510ed0=22 = 21 call + 1 jmp 0x6f2093 / 0x510f60=26 / 0x68c030=1 / 0x5138f0=8 / 0x513940=5 / 0x513990=3 / 0x6f2070=7 / 0x511850=0）'
       '与 10 个 imm32 目标（0xa83c98=8 / 0xa83c9c=56 / 0xa83ca0=3 / 0xa83ca4=1 / 0xa83ca5=4 / 0xa83ca8=54 / 0xa83cac=2 / 0xa8b230=1293 / 0x8b4124=19 / 0x8b4130=20）四项全等、零差异。'
       '⇒ 凡引用本站点计数的地方，可继续沿用；凡引用聚合数的（1,150,117 / 1,394,134 / 97），一律改述为「口径相关，站位数不变」。')
hit=0; OLD29=None; OLD56=None
for r in rows:
    if r[0]=='F29':
        OLD29=len(r[1]); OLD29E=len(r[3]); r[1]=r[1]+ADD29; hit+=1
        ck('A5 F29 追加成功且不缩短',len(r[1])>OLD29,(OLD29,len(r[1])))
    if r[0]=='F56':
        OLD56=len(r[1]); r[1]=r[1]+ADD56; hit+=1
        ck('A6 F56 追加成功且不缩短',len(r[1])>OLD56,(OLD56,len(r[1])))
ck('A7 恰好命中 F29+F56 两行',hit==2,hit)
out=io.StringIO(); w=csv.writer(out,delimiter='\t',lineterminator='\n',quoting=csv.QUOTE_MINIMAL)
for r in rows: w.writerow(r)
data=out.getvalue().encode('utf-8')
ck('A8 新文件 CR=0',data.count(b'\r')==0)
ck('A9 新文件 57 行 5 列',len(data.decode().split('\n'))-1==57 and all(len(r)==5 for r in csv.reader(io.StringIO(data.decode(),newline=''),delimiter='\t')))
ck('A10 字节增长',len(data)>OLDB,(OLDB,len(data)))
if fails: print('[ABORT]',fails); raise SystemExit(1)
os.makedirs(NEWD,exist_ok=True)
fd=os.open(NEW,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(data)
chk=open(NEW,'rb').read()
ck('A11 回读 sha 一致',hashlib.sha256(chk).hexdigest()==hashlib.sha256(data).hexdigest())
ck('A12 回读字节一致',len(chk)==len(data))
print('NEW V611 sha=%s bytes=%d F29=%d->%d F56=%d->%d'%(hashlib.sha256(chk).hexdigest(),len(chk),OLD29,len(rows[1][1]) if False else 0,OLD56,0))
