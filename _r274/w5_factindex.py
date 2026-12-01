import csv, io, hashlib, os, time, shutil
src = 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V635/FACT_INDEX.tsv'
raw = open(src, 'rb').read()
assert hashlib.sha256(raw).hexdigest() == 'ab4f8ab8440d6c762bc6b1f085db85fb0b0c2aa58fd7986edc8f2fe72a02cc82'
assert raw.count(b'\r') == 0
rows = list(csv.reader(io.StringIO(raw.decode('utf-8')), delimiter='\t', quoting=csv.QUOTE_MINIMAL))
assert len(rows) == 63 and len(rows[0]) == 5
ADD = (
"⑲ **.detour 读侧在 xyr.dll / xwis.dll 内（R274，全字节实测）**：宿主侧 0 引用（⑱ 与上条）之所以成立，是因为"
"读它的代码不在宿主里。XYR.dll 的 DllMain reason==1 路径 0x1002ad2d `8b 5d 10` / 0x1002ad30 `53` / 0x1002ad31 `56` / "
"0x1002ad32 `ff 75 08` / 0x1002ad35 `e8 56 0e fe ff` → call 0x1000bb90（全 .text 该目标 e8 仅 2 处，另一处 0x1002ad4d 为"
"reason==1 且首调返回 0 的回滚路径）；0x1000bb90 = `83 7d 0c 01` / `75 0a` / call 0x10025fc0 / `e8 dd fe ff ff`→0x1000ba80 / "
"`b0 01` / `c2 0c 00`；0x10025fc0 push 16 字节 key 0x1003f3c8 后 call 0x10025f70，返回非 0 且 [ebp-4] 非 0 才 call "
"0x10026000(rec,size)；0x10025f70 循环 call 0x10025b30（VirtualQuery 枚举模块，校验 MZ 0x5a4d / e_lfanew>=0x40 / PE 0x4550）"
"与 0x10025c80；0x10025910 用 IAT 0x1003f0c0(GetModuleHandleW) 取宿主基址，节表 = pe + [pe+0x14] + 0x18，0x28 步长用 "
"0x1002b680(strcmp) 比 0x1003f3e8；0x1003f3e8 = `2e 64 65 74 6f 75 72 00`（.detour），命中后要求节项 +0xc 与 +0x10 均非 0；"
"0x10025c80 = `83 38 40`（[rec]>=0x40）+ `81 79 04 44 74 72 00`（[rec+4]==0x727444）；遍历 cursor=base+[rec+8]、"
"end=base+[rec+0xc]、stride=[cursor]，16 字节 key 比 cursor+8..+0x17，命中则 *out=[cursor]-0x18；0x10026000 要求 "
"[rec]==0x678 且 [rec]<=size，VirtualProtect([rec+0x10],[rec+4],0x40=PAGE_EXECUTE_READWRITE)，三块 memcpy = "
"([rec+0x10],rec+0x1c,[rec+4]) / ([rec+0x14],rec+0x5c,[rec+8]) / ([rec+0xc],rec+0x664,需 [rec+0x18]≠0)。"
"⑳ **两宿主记录列表均为空 ⇒ 读侧零副作用**：gamemd .detour RVA 0x793000 / raw 0x497000 / vsz 0x2718 / rsz 0x3000，"
"[0]=0x40 过、[1]=0x727444 过、[8]=[0xc]=0x25c0 ⇒ 区间 [0x25c0,0x25c0) 跨度 0 字节，cursor==end，循环 0 次，"
"走 0x10025f03 `push 6` + SetLastError(6) 返回 0；game.exe 同构（0x743000 / 0x447000 / 0x26c8 / [8]=[0xc]=0x2570）。"
"**订正 R273 结论 H**：「导入 xyr 只为被加载」→「被加载后在 reason==1 执行一次 .detour 读侧，因记录为空而无副作用」。"
"㉑ **xyr 与 xwis 读侧字节级同源**：以 `81 79 04 44 74 72 00` 为中心双向逐字节比，XYR 0x10025a37..0x10025aa3 与 "
"xwis 0x10033be7..0x10033c53 **108 字节全等**（前 73 + 后 35）；0x727444 四处（XYR 0x10025a80/0x10025cfa、"
"xwis 0x10033c30/0x10033eac）**opcode 全为 0x81（cmp）**，两镜像无 mov/push 写点 ⇒ 读侧同源可证、生成侧不可证。"
"㉒ **16 字节 key 不专属（负控）**：key `ff a3 d7 2e 39 33 8d 4a 80 5c d4 98 15 3f c2 8f` 在 ra2bench **268 个文件"
"全扫命中 4 个**（XYR / xwis / xwis0 / ddraw 各 1），gamemd / game / Blowfish / Wolapi 均 0；ddraw 的在 .rdata "
"(fileoff 0x428a8)、代码零引用、只有 .detourc/.detourd 两个诱饵节名、无 Dtr 串 ⇒ key 为同族库共享常量，不作工具指纹。"
"㉓ **订正上条 ⑯ 的命中口径**：[0xb93000,0xb95718) 在 .text 逐字节命中 **59 处、59/59 +2=0xb9 且 +3=0x00**——全部是 "
"`mov ecx,imm32`(b9) 指令前 2 字节窗口，dword 形如 0x00b9_LLLL，高 16 位恒 0x00b9 只因下一条是 b9 且其 imm<0x10000。"
"13 个对齐命中逐条归因：10 个是 `b9 00 1b ac 00`(mov ecx,0xac1b00，全 .text 49 处) 的窗口，3 个是 0x711b96 "
"`b9 00 eb a8 00`、0x7823ce `b9 00 79 b7 00`、0x7ab792 `b9 00 02 00 00` 的窗口，13/13 一条 b9 规则即可解释；"
".rsrc 2 处同形亦然 ⇒ 全镜像无任何指向该区间的立即数或指针，R273 的 13 处是 59 个巧合里 4 字节对齐的子集。"
"㉔ **XYR 静态不可证改写宿主 .text（两条独立判据）**：12 个落 [0x400000,0xb95718) 的操作数（0x1000168c / "
"0x10001698 / 0x10001f01 / 0x1000ba40 / 0x1000ba49 / 0x1000baf4 / 0x1000bb15 / 0x1000bb30 / 0x1000bb4b / "
"0x1000edf2 / 0x10025a80 / 0x10025cfa）①**全不在 .reloc 表内**（6233 条重定位逐个比对无命中）⇒ 非可重定位宿主指针；"
"②调用图 BFS（根 = EP 0x1002aca5 / 派发器 0x1002acc8 / TLS 回调 0x10029060，可达 551 址）**仅 0x1000ba40 可达**，"
"其体 `cmp ds:0xa8b238,4 / jne / mov eax,ds:0xa8ed84 / mov ecx,0x1518 / cdq / idiv ecx / cmp edx,0x708 / jne / "
"push 0 / call 0x10001660 / jmp [0x1004d44c]` 为 helper 进程分派器 + 尾跳本地跳板，与读侧无关。"
)
out = []
for r in rows:
    if r[0] == 'F61':
        r = r[:]
        r[1] = r[1] + ADD
        r[4] = (r[4] + " R274 追加：⑲..㉔ 的读侧链全部由主会话脚本实测（_r274/ 下 final_chain.py / reach5.py / ruleD.py / "
                "opcode_artifact.py / sigcensus.py / hostimm_reach.py / sect_field.py），#917 deepseek 审计 30 轮 11.8 分 "
                "OVERTIME，9 条订正按规则 D 逐条复算后全部采纳；生成侧（谁写 .detour）仍无证据，⑳ 的「记录为空」只对本两个 "
                "宿主构建成立，不能外推其他发行版。")
    out.append(r)
buf = io.StringIO()
w = csv.writer(buf, delimiter='\t', quoting=csv.QUOTE_MINIMAL, lineterminator='\n')
for r in out: w.writerow(r)
newtxt = buf.getvalue()
newb = newtxt.encode('utf-8')
d = 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V636'
os.makedirs(d, exist_ok=True)
tgt = d + '/FACT_INDEX.tsv'
assert not os.path.exists(tgt), 'target exists'
with open(tgt, 'xb') as f: f.write(newb)
print('WROTE', tgt, len(newb), 'bytes; CR', newb.count(b'\r'), '; lines', newb.count(b'\n'))
print('sha', hashlib.sha256(newb).hexdigest())
chk = list(csv.reader(io.StringIO(open(tgt,'rb').read().decode('utf-8')), delimiter='\t'))
print('rows', len(chk), 'cols', set(len(x) for x in chk))
print('F61 len', len([r for r in chk if r[0]=='F61'][0][1]))
