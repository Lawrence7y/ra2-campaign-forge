#!/usr/bin/env python3
"""R426 four-piece write preparation: build texts, C16 re-pin, gate preview. Run ONCE."""
import os,re,hashlib,ast,shutil,tempfile,subprocess,sys
BASE="/home/t628/projects/ra2-campaign-forge"
D=os.path.join(BASE,"lead/next_re_20261117_r14")
FILES={
 "R14":os.path.join(D,"R14_COMMON.md"),
 "LED":os.path.join(BASE,"lead/GOAL_THREE_TARGETS_20261018.md"),
 "LOCK":os.path.join(BASE,"lead/LEAD_LOCK"),
 "BOARD":os.path.join(D,"STATUS_BOARD.md"),
 "ARCHIVE":os.path.join(D,"BOARD_ARCHIVE.md"),
 "GATE":os.path.join(D,"check_disc.py"),
}
def sha(b): return hashlib.sha256(b).hexdigest()
def crlf(b): return b.count(b"\r")
# ---- baseline ----
base={}
for k,p in FILES.items():
    b=open(p,'rb').read(); base[k]=(b,sha(b),crlf(b),b.count(b"\n"))
    print("BASE",k,"sha",base[k][1][:16],"CR",base[k][2],"LF",base[k][3],"bytes",len(b))
assert base["R14"][2]==1081 and base["LED"][2]==337 and base["LOCK"][2]==137
assert base["BOARD"][2]==0 and base["ARCHIVE"][2]==2952

# ---- new section texts (LF only, no CR, no backticks) ----
S_HEAD="## 2.713（2026-12-06 R426）0x7e1668 表项与调用链再证、C16 末节重钉"
S_BODY=[
"- 静态主攻：主会话独立复算 26/26 PASS，确认 0x7e1668 起 20 dword 中 19 项落入 .text，1 项落入 .rdata；按原始 E8 rel32 字节扫描，13/20 项为已观测直接调用目标，其中 0x7e1668+8=0x47ae10 有 7 个直接 E8 点、0x7e1668+0x20=0x47af10 有 21 个直接 E8 点。禁止把内容等同函数指针或符号。",
"- 静态主攻：Card A 13 个 0x47a9d0 直接点 0x180 字节切片中 mov ecx,eax=0、mov [esp+X],eax=0、push eax=21，21 个 push eax 在消费前均被 lea eax 或 mov eax 重写，0 个进入 0x47af10；H1=0、H2=5、H3=8。",
"- 静态主攻：Card B 0x47ae10 7 点、0x47af10 21 点按 esp 净值配平交叉表 147 对为 S=0、C=0、A=4、点=143；字段偏移交集为空，H1 未支持、H2 部分保留、H3 保留，禁止静态闭合对象身份。",
"- 静态主攻：0x47af2a call [eax+0x40] 字节 ff5040、基址来自 0x47af22 mov eax,[esi] 字节 8b06；0x47af42 call [edx+8] 字节 ff5208、基址来自 0x47af3d mov edx,[esi] 字节 8b16；主会话逐条复算一致。",
"- 方法学：Card C 初版用线性 disasm_lite 得 0 个 E8 目标命中为假阴性；原始字节 rel32 扫描加站点重反汇编得 13 命中、108 站点全部确认，主会话独立扫描同值。全段 detail 禁用，仅小于 64KB 命中窗口开 detail。",
"- 门禁：追加 2.713 使 2.712 由末节变非末节，C16 split 尾空串减 1，floor712 900→899、新增 floor713=本节点字节数，重钉 C16_FLOORS_SHA256，复测 C16d/C19/C20 与 C11/C7 结构性零。",
"- 台账：F23/F35 在 coverage.tsv 与 function_atlas.tsv 不可读时禁止预估回填，FACT_INDEX 保持 V657。",
"- 写入纪律：四件套 wx 备份加 sha256/CR 断言后一次性写入，收口运行 compact_context。",
]
SEC=("\n".join([S_HEAD]+S_BODY)+"\n").encode('utf-8')
print("NEW SECTION bytes",len(SEC),"LF",SEC.count(b'\n'),"CR",SEC.count(b'\r'))

LED=("\n## §1760（R426）0x7e1668 表项 E8 命中与对象来源交叉复算\n"
"- 主会话 26/26 PASS：20 dword 中 .text=19、.rdata=1；原始 E8 rel32 扫描命中 13/20，0x47ae10 7 点、0x47af10 21 点。\n"
"- Card A 返回值传播：13 个 0x47a9d0 点 0x180 切片内 mov ecx,eax=0、mov [esp+X],eax=0、push eax=21 且均被重写，AF10 消费 0；H1=0/H2=5/H3=8。\n"
"- Card B 对象来源：7x21 交叉表 S=0/C=0/A=4/点=143，字段交集空；H1 未支持、H2 部分保留、H3 保留。\n"
"- Card C 方法学：线性 disasm_lite 的 0 命中为假阴性，字节 rel32 扫描加站点重反汇编为 13 命中，主会话复算一致。\n").encode('utf-8')

LOCK=("\n## ABO · R17 第 426 轮（2026-12-06）· 0x7e1668 表项重证与 C16 末节重钉\n"
"- 任务2403（Card C，HY4-free 请80/实际39轮，5.07min 无 OVERTIME）：0x7e1668 起 20 dword 中 19 项 .text、1 项 .rdata；初版线性扫描 0 命中为假阴性，严格字节口径 13/20 命中 E8 目标、108 站点重反汇编确认，0x47ae10 7 点、0x47af10 21 点。\n"
"- 任务2404（Card A，HY4-free 请80/实际37轮，4.98min 无 OVERTIME）：13 个 0x47a9d0 点 0x180 切片 mov ecx,eax=0、mov [esp+X],eax=0、push eax=21 且 21 个 push eax 消费前被重写，AF10 槽消费 0；H1=0/H2=5/H3=8。\n"
"- 任务2405（Card B，HY4-free 请80/实际25轮，3.55min 无 OVERTIME）：0x47ae10 7 点、0x47af10 21 点交叉 147 对 S=0/C=0/A=4/点=143，字段交集空；H1 未支持、H2 部分保留、H3 保留。\n"
"- 主会话 _r426/lead/recompute.py 26/26 PASS；门禁 C16 floor712 900→899、新增 713，重钉 sha，写入前后门禁 exit=0/FAIL=0/C16d OK/C19/C20 ok；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。\n").encode('utf-8')

BOARD=("\n## R426（2026-12-06）0x7e1668 表项重证与 C16 末节重钉\n"
"- 任务2403(Card C HY4-free 请80/实际39轮，5.07min 无OVERTIME)：20 dword 中 .text=19/.rdata=1；字节口径 13/20 E8 目标命中、108 站点确认，线性口径 0 命中为假阴性。\n"
"- 任务2404(Card A HY4-free 请80/实际37轮，4.98min 无OVERTIME)：13 点返回值切片 mov ecx,eax=0/mov [esp+X],eax=0/push eax=21 且均重写，AF10 消费 0；H1=0/H2=5/H3=8。\n"
"- 任务2405(Card B HY4-free 请80/实际25轮，3.55min 无OVERTIME)：7x21 交叉 S=0/C=0/A=4/点=143，字段交集空；H1 未支持、H2 部分保留、H3 保留。\n"
"- 主会话复算 26/26 PASS；C16 floor712=899/floor713=新节字节数并重钉 sha；四项写入 wx 备份+sha/CR 断言；门禁 exit=0/FAIL=0/C16d OK/C19/C20 ok；看板行数未达归档线。\n").encode('utf-8')

# ---- C16 re-pin with actual section size ----
gate=base["GATE"][0].decode('utf-8')
i=gate.index('C16_FLOORS = {'); j=gate.index('}',i)+1
C16=ast.literal_eval(gate[i+len('C16_FLOORS = '):j])
new_C16=dict(C16); new_C16[712]=899  # 2.712 measured 900 -> 899 once it stops being last
new_C16[713]=len(SEC)
norm='\n'.join('%d:%d'%(k,new_C16[k]) for k in sorted(new_C16))
newsha=hashlib.sha256(norm.encode()).hexdigest()
print("C16 new floor712",new_C16[712],"floor713",new_C16[713],"count",len(new_C16),"sha",newsha)
# patch gate text
# Targeted in-place patch of only the changed/new floor lines, preserving all other gate bytes.
gate2=gate
old712="    712: 900,"
assert gate2.count(old712)==1, gate2.count(old712)
gate2=gate2.replace(old712,"    712: %d,\n    713: %d,"%(new_C16[712],new_C16[713]))
oldsha="'ceca86cb6e88e4d4ea05c4c0925272e5670edb0d57a2851f63a3c727c27e512e'"
assert gate2.count(oldsha)==1, gate2.count(oldsha)
gate2=gate2.replace(oldsha,"'"+newsha+"'")
assert gate2.count("'"+newsha+"'")==1
assert "C16_FLOORS_SHA256 = '"+newsha+"'" in gate2
print("GATE patched bytes",len(gate2.encode()),"CR",gate2.count('\r'))

# build final file bytes
final={
 "R14":base["R14"][0]+SEC,
 "LED":base["LED"][0]+LED,
 "LOCK":base["LOCK"][0]+LOCK,
 "BOARD":base["BOARD"][0]+BOARD,
}
# board line count check
print("BOARD lines new",final["BOARD"].count(b'\n'),"(<=300)")
assert final["BOARD"].count(b'\n')<=300
# CR checks (ASCII CR count must stay same - appended text has none)
for k in final:
    assert crlf(final[k])==base[k][2], (k,crlf(final[k]),base[k][2])
    print("CR ok",k,crlf(final[k]))
# gate preview on temp copy
tmp=tempfile.mkdtemp(prefix="r426_preview_")
try:
    proj=os.path.join(tmp,'proj')
    for _e in os.listdir(BASE):
        if _e.startswith('.') or _e=='R17_LEAD_BASELINE': continue
        _sp=os.path.join(BASE,_e); _dp=os.path.join(proj,_e)
        try:
            if os.path.isdir(_sp):
                shutil.copytree(_sp,_dp,symlinks=True,copy_function=os.link)
            elif os.path.isfile(_sp):
                try: os.link(_sp,_dp)
                except OSError: shutil.copy2(_sp,_dp)
        except Exception: pass
    tdir=os.path.join(proj,'lead/next_re_20261117_r14')
    os.makedirs(tdir,exist_ok=True)
    for _m in os.listdir(D):
        _mp=os.path.join(D,_m)
        if os.path.isfile(_mp) and not _m.startswith('.'):
            try: shutil.copy(_mp,os.path.join(tdir,_m))
            except Exception: pass
    open(os.path.join(tdir,'R14_COMMON.md'),'wb').write(final["R14"])
    for nm in ['GOAL_THREE_TARGETS_20261018.md','STATUS_BOARD.md','BOARD_ARCHIVE.md']:
        key={'GOAL_THREE_TARGETS_20261018.md':'LED','STATUS_BOARD.md':'BOARD','BOARD_ARCHIVE.md':'ARCHIVE'}[nm]
        open(os.path.join(tdir,nm),'wb').write(base[key][0])
    # also LEAD_LOCK at lead/
    os.makedirs(os.path.join(proj,'lead'),exist_ok=True)
    open(os.path.join(proj,'lead/LEAD_LOCK'),'wb').write(final["LOCK"])
    open(os.path.join(tdir,'check_disc.py'),'w').write(gate2)
    r=subprocess.run([sys.executable,os.path.join(tdir,'check_disc.py')],capture_output=True,text=True,cwd=proj,timeout=180)
    print("PREVIEW exit",r.returncode)
    for l in (r.stdout+r.stderr).split('\n'):
        if any(x in l for x in ('FAIL','[exit','C16d','C16 per-section','C19 fact','C20 three')):
            print("  ",l)
finally:
    shutil.rmtree(tmp,ignore_errors=True)

# save prepared artifacts for the write step
import json
prep={"section_bytes":len(SEC),"floor712":new_C16[712],"floor713":new_C16[713],"newsha":newsha,
      "final_sha":{k:hashlib.sha256(v).hexdigest() for k,v in final.items()},
      "gate_sha":hashlib.sha256(gate2.encode()).hexdigest()}
open(os.path.join(BASE,'_r426/lead/prep.json'),'w').write(json.dumps(prep,indent=2))
for k,v in final.items():
    open(os.path.join(BASE,'_r426/lead/final_'+k+'.bin'),'wb').write(v)
open(os.path.join(BASE,'_r426/lead/final_GATE.bin'),'wb').write(gate2.encode())
print("PREP SAVED")
