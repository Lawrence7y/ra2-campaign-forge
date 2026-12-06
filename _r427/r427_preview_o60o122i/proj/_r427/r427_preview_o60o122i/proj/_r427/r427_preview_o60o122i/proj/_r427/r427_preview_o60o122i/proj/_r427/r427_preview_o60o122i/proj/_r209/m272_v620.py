# -*- coding: utf-8 -*-
"""R209S18 m272：F59 按审计订正后升 V619 -> V620，并重钉全部常量"""
import os,re,hashlib,shutil
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
def bak(p,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(p),tag))
    with open(b,'xb') as f: f.write(open(p,'rb').read())
SRC=os.path.join(TIER,'R17_R131_FACTINDEX_V619','FACT_INDEX.tsv')
NEWD=os.path.join(TIER,'R17_R131_FACTINDEX_V620')
raw=open(SRC,'rb').read()
txt=raw.decode('utf-8'); lines=txt.rstrip('\n').split('\n')
assert len(lines)==60 and lines[-1].split('\t')[0]=='F59'
st,lim=lines[-1].split('\t')[1],lines[-1].split('\t')[4]
# --- 订正 F59 statement ---
subs=[
 ("全镜像 GUID 文本 ascii/utf16 均 0，CLSID 字面量 ascii 8 个；",
  "全镜像**带花括号** GUID 文本 ascii/utf16 均 0，但**裸 GUID 文本 ascii 4 个**（.data 0x81f3e0 {48BC11BD-C4D7-466b-8A31-C6ABBAD47B3E}、0x81f498 {D6E7FC97-64F9-4d28-B52C-754EDF721C6F}、0x840eb0 {01AF9993-3492-11d3-8F6F-0060089C05B1}、0x840f14 {29e3bb2a-2f36-11d3-a72c-0090272fa661}）⇒ 首版报的「GUID 文本 0」是**漏了无花括号口径**；CLSID 字面量 ascii 8 个；"),
 ("0x7f7c70→0x7e9ae0，另有 3 个同语义宿主",
  "0x7f7c70→0x7e9ae0（前 3 分支写回 mov [eax],ebx，**第 4 分支写回 lea ecx,[ebx+4] 后 mov [eax],ecx** —— 首版「统一 mov [eax],ebx」只 3/4 成立），另有 3 个同语义宿主"),
 ("（1）0x6bb9a0 的唯一调用者是 WinMain。",
  "（0）🔴 **根因口径订正**：假阴性根因是 **skipdata=False**，**不是**「用了 disasm_lite」——同块同 skipdata=False 下 disasm_lite 与 disasm 都给 7002 条、同停 0x7c5d91；开 skipdata=True 后 disasm 同块解 23361 条（末条 0x7d0ffa）。另 64 KB 块「提前停住」数按「末条未覆盖块尾 16 B」口径实测 **25/62**。"
  "（1）0x6bb9a0 的唯一调用者是 WinMain。"),
]
for a,b in subs:
    if a in st: st=st.replace(a,b,1)
# 逐条核验
checks=[('裸 GUID 文本 ascii 4 个' in st,'裸 GUID 4'),('skipdata=False' in st and '不是' in st,'根因订正'),
        ('[ebx+4]' in st,'第4分支')]
for ok,tag in checks: print('  订正 %s : %s'%(tag,'OK' if ok else '未命中'))
# --- 订正 limitations ---
l2=lim.replace("② 体界一律用 CFG 口径","② **根因表述**：假阴性来自 `skipdata=False`（非 `disasm_lite` 本身）；**接口写回形态**：0x410260 前 3 分支 `mov [eax],ebx`、第 4 分支 `lea ecx,[ebx+4]`/`mov [eax],ecx`；**GUID 文本**：花括号口径 0、裸口径 4。③ 体界一律用 CFG 口径",1)
l2=l2.replace("③ IPersist 的定名","④ IPersist 的定名").replace("④ 0x4f6830","⑤ 0x4f6830").replace("⑤ 0xa8e8c8 的类型","⑥ 0xa8e8c8 的类型").replace("⑥ 0x7b86b0","⑦ 0x7b86b0")
assert l2!=lim
row='\t'.join(lines[-1].split('\t')[:4]+[l2]) if False else None
parts=lines[-1].split('\t')
newrow='\t'.join([parts[0],st,parts[2],parts[3],l2])
out='\n'.join(lines[:-1]+[newrow])+'\n'
assert '\r' not in out
b=out.encode()
os.makedirs(NEWD) if not os.path.isdir(NEWD) else None
dst=os.path.join(NEWD,'FACT_INDEX.tsv')
with open(dst,'x',encoding='utf-8',newline='') as f: f.write(out)
chk=open(dst,'rb').read(); assert chk==b
SHA=hashlib.sha256(chk).hexdigest(); BYTES=len(chk); ROWS=chk.decode().rstrip('\n').count('\n')
print('V620: sha=%s bytes=%d rows=%d F59 stmt=%d lim=%d'%(SHA,BYTES,ROWS,len(st.encode()),len(l2.encode())))
open('_r209/s18_v620.txt','w').write('%s\n%d\n%d\n%d\n%d\n'%(SHA,BYTES,ROWS,len(st.encode()),len(l2.encode())))
