import re,hashlib,os,datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead/next_re_20261117_r14')
P=os.path.join(TIER,'FACT_INDEX_CURRENT.md')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
NEW='R17_R131_FACTINDEX_V629'
NEWF=os.path.join(TIER,NEW,'FACT_INDEX.tsv')
raw=open(NEWF,'rb').read(); sha=hashlib.sha256(raw).hexdigest()
old=open(P,'rb').read(); oldsha=hashlib.sha256(old).hexdigest()
print('old cur sha',oldsha[:12],'bytes',len(old),'CR',old.count(b'\r'))
txt=old.decode('utf-8')
txt=txt.replace('| 版本目录 | R17_R131_FACTINDEX_V628 |','| 版本目录 | %s |'%NEW)
txt=txt.replace('| 相对路径 | lead/next_re_20261117_r14/R17_R131_FACTINDEX_V628/FACT_INDEX.tsv |',
                '| 相对路径 | lead/next_re_20261117_r14/%s/FACT_INDEX.tsv |'%NEW)
txt=re.sub(r'\| sha256 \| [0-9a-f]{64} \|','| sha256 | %s |'%sha, txt)
txt=re.sub(r'\| 字节数 \| \d+ \|','| 字节数 | %d |'%len(raw), txt)
txt=txt.replace('| 行数 | 64（1 表头 + 62 数据行 + 1 空行） |','| 行数 | 63（1 表头 + 62 数据行） |')
txt=re.sub(r'\| 声明轮次 \| R257（V628',
           '| 声明轮次 | R263（V629（F58 追加 R263 组：0xabefc0..0xabf018 静态簇逐槽语义——窗口非单一对象（4 洞 / 0 处 this ABI / 82.6% vs 2.258% 基线 / P=4.3e-28）、GenericList 边界 0xabefd8..0xabeff4 与 _onexit 清理者 0x5b3b10、FPU 组 = tan/atan 查表（表律 4094/4096 与 4095/4095）、0xabf00c = 整数键 BST 根、0xabf010 = 90° 弧度）；历史：R257（V628', txt, count=1)
dst=os.path.join(BASE,'FACT_INDEX_CURRENT.md.before_r263_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
assert hashlib.sha256(open(dst,'rb').read()).hexdigest()==oldsha
open(P,'wb').write(txt.encode('utf-8'))
rb=open(P,'rb').read()
print('new cur sha',hashlib.sha256(rb).hexdigest()[:12],'bytes',len(rb),'CR',rb.count(b'\r'))
for l in rb.decode().split('\n'):
    if l.startswith('| 版本目录') or l.startswith('| 相对路径') or l.startswith('| sha256') or l.startswith('| 字节数') or l.startswith('| 行数'):
        print('  ',l)
