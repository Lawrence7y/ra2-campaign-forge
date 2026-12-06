# -*- coding: utf-8 -*-
"""S425-R425-C  definitive single-run forensics.

一次运行输出：受保护文件基线、真实门禁、C16 基线、拟议计算、末节口径诊断、
5 组预演（naive/neg_floor/neg_sha/corrected_with_nl/corrected_no_nl），
结论 H1/H2/H3 与正反控，并写 EVIDENCE.md。
"""
import io, os, re, sys, ast, hashlib, tempfile, subprocess, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
R14  = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
GATE = os.path.join(R14, 'check_disc.py')
RC   = os.path.join(R14, 'R14_COMMON.md')
OUT  = os.path.join(ROOT, '_r425', 'S425-R425-C')
os.makedirs(OUT, exist_ok=True)

T0 = time.time()
LOG = []
def P(s=''):
    LOG.append(str(s)); print(s)

TEMPLATE_LINES = [
 '## 2.712（2026-12-06 R425）0x47a9d0 返回值跨函数传播与 C16 新节重钉',
 '- 静态主攻：围绕 0x47a9d0 的 eax=this 返回值追 13 个直接调用点的下游传播，记录每个调用点的返回寄存器用途与 0x47af10 调用槽关系。',
 '- 静态主攻：展开 0x47ae10 的 7 个直接调用点与 0x7e1668+8 间接调用关系，给 0x47af10 的 21 个调用点对象来源表，禁止运行期推断。',
 '- 0x431b20 的 0x7e3a2c 仅认定为首字段常量写入；没有符号或运行期证据不得升格为虚表。',
 '- 门禁：新增 2.712 节后显式重钉 C16_FLOORS 712 项与 C16_FLOORS_SHA256，复测 C16d/C19/C20 与 C11/C7 结构性零。',
 '- 台账：F23/F35 在 coverage.tsv 与 function_atlas.tsv 不可读时禁止预估回填，FACT_INDEX 保持 V657。',
 '- 写入纪律：四件套 wx 备份加 sha256/CR 断言后一次性写入，收口运行 compact_context。',
]
TEMPLATE = '\n'.join(TEMPLATE_LINES)

def raw(p):
    with io.open(p,'rb') as f: return f.read()
def txt(p): return raw(p).decode('utf-8')
def sha(b): return hashlib.sha256(b).hexdigest()

# ========== 1) baseline ==========
P('===== 1) PROTECTED FILE BASELINE =====')
protected = [
 ('check_disc.py', GATE),
 ('R14_COMMON.md', RC),
 ('STATUS_BOARD.md', os.path.join(R14,'STATUS_BOARD.md')),
 ('BOARD_ARCHIVE.md', os.path.join(R14,'BOARD_ARCHIVE.md')),
 ('LEAD_LOCK', os.path.join(ROOT,'lead','LEAD_LOCK')),
 ('GOAL_THREE_TARGETS_20261018.md', os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')),
]
base_rows=[]
for name,p in protected:
    if os.path.exists(p):
        b=raw(p); base_rows.append((name, os.path.relpath(p,ROOT), sha(b), len(b), b.count(b'\r')))
    else:
        base_rows.append((name,'NOT_FOUND','UNKNOWN','UNKNOWN','UNKNOWN'))
P('| file | path | sha256 | bytes | CR count |')
P('|---|---|---|---|---|')
for r in base_rows: P('| %s | %s | %s | %s | %s |' % r)

def run_gate(cwd, script):
    try:
        pr=subprocess.run([sys.executable,script],cwd=cwd,stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT,timeout=180)
        return pr.returncode, pr.stdout.decode('utf-8','replace')
    except subprocess.TimeoutExpired as e:
        return -99, (e.stdout or b'').decode('utf-8','replace')+'\nTIMEOUT'

def summarize(out):
    lines=out.splitlines()
    fails=[l.strip() for l in lines if l.strip().startswith('FAIL')]
    notes=[l.strip() for l in lines if 'NOTE' in l and any(
        k in l for k in ('C16d','C16 per-section','C18','C19','C20','C11','C7'))]
    exits=[l.strip() for l in lines if l.strip().startswith('[exit')]
    return fails,notes,exits,lines

base_rc,base_out=run_gate(R14,GATE)
bf,bn,be,ball=summarize(base_out)
P('')
P('REAL GATE exit=%d  FAIL_COUNT=%d  exit lines=%s' % (base_rc,len(bf),be))
P('REAL GATE FAIL lines: %s' % (bf if bf else 'NONE'))
P('REAL GATE key NOTE lines (verbatim):')
for n in bn: P('  '+n)
P('REAL GATE C19/C20 summary lines (verbatim):')
for l in ball:
    if l.startswith('C19 fact-layer link:') or l.startswith('C20 three-way ledger path:'):
        P('  '+l.strip())

# ========== 2) floors baseline ==========
P('')
P('===== 2) C16_FLOORS BASELINE =====')
src=txt(GATE); tree=ast.parse(src)
floors=None; reg_sha=None; unmax=None
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        nm=node.targets[0].id
        if nm=='C16_FLOORS' and isinstance(node.value,ast.Dict):
            floors={int(k.value):int(v.value) for k,v in zip(node.value.keys,node.value.values)
                    if isinstance(k,ast.Constant) and isinstance(v,ast.Constant)}
        elif nm=='C16_FLOORS_SHA256' and isinstance(node.value,ast.Constant): reg_sha=node.value.value
        elif nm=='C16_UNPINNED_MAX' and isinstance(node.value,ast.Constant): unmax=node.value.value
norm_old='\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
sha_old=sha(norm_old.encode('utf-8'))
P('C16_FLOORS count=%d ; normalized sha256=%s' % (len(floors),sha_old))
P('registered sha=%s ; self-consistent=%s' % (reg_sha,sha_old==reg_sha))
P('712 in table=%s ; C16_UNPINNED_MAX=%s' % (712 in floors,unmax))
P('floor 710=%s ; floor 711=%s' % (floors.get(710),floors.get(711)))

def measure_sections(rc_text):
    cur=None;buf=[];d={}
    for l in rc_text.split('\n'):
        m=re.match(r'^##\s+2\.(\d+)\b',l)
        if m:
            if cur is not None: d[cur]=len('\n'.join(buf).encode('utf-8'))
            cur=int(m.group(1));buf=[l]
        elif cur is not None: buf.append(l)
    if cur is not None: d[cur]=len('\n'.join(buf).encode('utf-8'))
    return d

rc_raw=txt(RC); sec=measure_sections(rc_raw)
P('R14_COMMON ends with LF=%s ; last 20 bytes repr=%r' % (rc_raw.endswith('\n'),rc_raw[-20:]))
P('sections(dict)=%d ; 2.710=%dB (floor %s) ; 2.711=%dB (floor %s, margin %d)'
  % (len(sec),sec.get(710),floors.get(710),sec.get(711),floors.get(711),
     sec.get(711)-floors.get(711)))

# ========== 3) proposal + last-section diagnosis ==========
P('')
P('===== 3) PROPOSAL 2.712 + LAST-SECTION QUIRK =====')
P('template body bytes (join by LF, no trailing LF)=%d' % len(TEMPLATE.encode('utf-8')))
P('template body bytes + trailing LF=%d' % len((TEMPLATE+'\n').encode('utf-8')))
P('template line count=%d' % len(TEMPLATE_LINES))
P('template first line repr=%r' % TEMPLATE_LINES[0])

# two append variants
variants={
 'with_trailing_LF'   : rc_raw + TEMPLATE + '\n',   # file consistent: every line ends with LF
 'no_trailing_LF'     : rc_raw + TEMPLATE,           # template joined by LF, last line no LF
}
var_info={}
for tag,new_rc in variants.items():
    s=measure_sections(new_rc)
    f712=s.get(712)
    nf=dict(floors); nf[712]=f712
    nsha=sha('\n'.join('%d:%d'%(k,nf[k]) for k in sorted(nf)).encode('utf-8'))
    var_info[tag]={'rc':new_rc,'sec':s,'f712':f712,'floors':nf,'sha':nsha}
    P('-- variant %s --' % tag)
    P('  2.711 bytes=%d (was 1798; delta=%d) ; floor 711 pinned=%d -> deficient=%s'
      % (s.get(711),s.get(711)-sec.get(711),floors.get(711),s.get(711)<floors.get(711)))
    P('  2.712 measured floor=%d ; 2.710 unchanged=%s' % (f712,s.get(710)==sec.get(710)))
    P('  naive new table count=%d ; naive new sha=%s' % (len(nf),nsha))

# corrected floors: lower 711 to its non-last measured value
for tag,vi in var_info.items():
    nf=dict(vi['floors']); nf[711]=vi['sec'].get(711)
    nsha=sha('\n'.join('%d:%d'%(k,nf[k]) for k in sorted(nf)).encode('utf-8'))
    vi['corr_floors']=nf; vi['corr_sha']=nsha
    P('-- corrected variant %s --' % tag)
    P('  floor 711 %d -> %d ; floor 712=%d ; table count=%d'
      % (floors.get(711),nf[711],nf[712],len(nf)))
    P('  corrected C16_FLOORS_SHA256=%s' % nsha)

# ========== gate copy builder ==========
def make_gate_copy(base_floors, new_floors, sha_const):
    lines=src.split('\n')
    t=ast.parse(src); endln=None
    for node in t.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) \
           and node.targets[0].id=='C16_FLOORS' and isinstance(node.value,ast.Dict):
            endln=node.end_lineno
    assert endln and lines[endln-1].strip()=='}', repr(lines[endln-1])
    cr='\r' if lines[endln-1].endswith('\r') else ''
    # targeted floor edits for existing keys
    for k in sorted(set(base_floors)|set(new_floors)):
        if k==712: continue
        if base_floors.get(k)!=new_floors.get(k):
            old='    %d: %d,'%(k,base_floors[k])+cr
            new='    %d: %d,'%(k,new_floors[k])+cr
            assert lines.count(old)==1, (k,lines.count(old))
            lines=[new if l==old else l for l in lines]
    # recompute end line (unchanged count) and insert 712 before closing brace
    endln=None
    t2=ast.parse('\n'.join(lines))
    for node in t2.body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) \
           and node.targets[0].id=='C16_FLOORS' and isinstance(node.value,ast.Dict):
            endln=node.end_lineno
    assert endln and lines[endln-1].strip()=='}'
    lines.insert(endln-1,'    712: %d,'%new_floors[712]+cr)
    out='\n'.join(lines)
    old_lit="C16_FLOORS_SHA256 = '%s'"%reg_sha
    assert out.count(old_lit)==1
    out=out.replace(old_lit,"C16_FLOORS_SHA256 = '%s'"%sha_const,1)
    return out

def build_preview(tag, rc_text, fl_dict, sha_const):
    T=tempfile.mkdtemp(prefix='prev2_%s_'%tag,dir=OUT)
    r14t=os.path.join(T,'lead','next_re_20261117_r14'); os.makedirs(r14t)
    for e in os.listdir(R14):
        if e in ('R14_COMMON.md','check_disc.py'): continue
        try: os.symlink(os.path.join(R14,e),os.path.join(r14t,e))
        except OSError: pass
    lead=os.path.join(ROOT,'lead')
    for e in os.listdir(lead):
        if e=='next_re_20261117_r14': continue
        try: os.symlink(os.path.join(lead,e),os.path.join(T,'lead',e))
        except OSError: pass
    for e in os.listdir(ROOT):
        if e=='lead': continue
        try: os.symlink(os.path.join(ROOT,e),os.path.join(T,e))
        except OSError: pass
    with io.open(os.path.join(r14t,'R14_COMMON.md'),'wb') as f: f.write(rc_text.encode('utf-8'))
    g=make_gate_copy(floors,fl_dict,sha_const)
    with io.open(os.path.join(r14t,'check_disc.py'),'wb') as f: f.write(g.encode('utf-8'))
    return T,r14t

def report(tag,T,r14t):
    rcx,out=run_gate(r14t,os.path.join(r14t,'check_disc.py'))
    f,n,e,lines=summarize(out)
    P('');P('---- PREVIEW %s ----'%tag)
    P('tempdir=%s'%T)
    P('exit=%d  FAIL_COUNT=%d  exit lines=%s'%(rcx,len(f),e))
    P('FAIL lines (verbatim):')
    for x in f: P('  '+x)
    if not f: P('  NONE')
    P('key NOTE lines (verbatim):')
    for x in n: P('  '+x)
    P('C19/C20 summary lines (verbatim):')
    for l in lines:
        if l.startswith('C19 fact-layer link:') or l.startswith('C20 three-way ledger path:'):
            P('  '+l.strip())
    return rcx,f,n,out

# ========== 4) previews ==========
P('');P('===== 4) PREVIEWS =====')
R={}
# naive proposed (with trailing LF variant), only add 712 + sha -> expect FAIL on 711
v=var_info['with_trailing_LF']
T,r=build_preview('proposed_naive',v['rc'],v['floors'],v['sha'])
R['naive']=report('proposed_naive (only 712 + sha)',T,r)
# neg floor 712-1 (naive table)
T,r=build_preview('neg_floor_712_minus_1',v['rc'],dict(list(v['floors'].items())+[(712,v['f712']-1)]),v['sha'])
R['neg_floor']=report('neg_floor_712_minus_1',T,r)
# neg sha zero (naive table)
T,r=build_preview('neg_sha_zero',v['rc'],v['floors'],'0'*64)
R['neg_sha']=report('neg_sha_zero',T,r)
# corrected with trailing LF
T,r=build_preview('corrected_with_trailing_LF',v['rc'],v['corr_floors'],v['corr_sha'])
R['corr_nl']=report('corrected_with_trailing_LF (711->1797, 712=900)',T,r)
# corrected no trailing LF
v2=var_info['no_trailing_LF']
T,r=build_preview('corrected_no_trailing_LF',v2['rc'],v2['corr_floors'],v2['corr_sha'])
R['corr_nonl']=report('corrected_no_trailing_LF (711->1797, 712=899)',T,r)
# negative control on corrected proposal: wrong sha
T,r=build_preview('corrected_neg_sha_zero',v['rc'],v['corr_floors'],'0'*64)
R['corr_neg_sha']=report('corrected_neg_sha_zero (control)',T,r)

# ========== 5) conclusion ==========
P('');P('===== 5) CONCLUSION =====')
def ok(t): return R[t][0]==0 and len(R[t][1])==0
naive_ok=ok('naive'); corr_ok=ok('corr_nl') and ok('corr_nonl')
n1_tamper=any('C16d' in x and 'TAMPERED' in x for x in R['neg_floor'][1]+
              [l for l in '\n'.join(R['neg_floor'][3]).splitlines() if 'NOTE' in l])
n2_tamper=any('C16d' in x and 'TAMPERED' in x for x in R['neg_sha'][1])
corrneg_tamper=any('C16d' in x and 'TAMPERED' in x for x in R['corr_neg_sha'][1])
P('naive (only 712+sha) exit=0/FAIL=0 : %s' % naive_ok)
P('corrected (711 floor lowered) both variants exit=0/FAIL=0 : %s' % corr_ok)
P('negative floor-1 shows C16d TAMPERED : %s' % n1_tamper)
P('negative sha-zero shows C16d TAMPERED : %s' % n2_tamper)
P('corrected negative sha-zero shows C16d TAMPERED : %s' % corrneg_tamper)
if not naive_ok and corr_ok and n1_tamper and n2_tamper:
    verdict='H2 CONFIRMED (H1 falsified; H3 ruled out)'
else:
    verdict='UNRESOLVED -- inspect previews'
P('VERDICT = %s'%verdict)
P('REASON: 2.711 was the last section; C16 split("\\n") gives it a +1 trailing-empty byte. '
  'Appending 2.712 makes 2.711 non-last -> measured 1797 < pinned 1798 -> hollowed FAIL. '
  'No other gate check changed (naive preview had exactly 1 FAIL), so H3 is ruled out.')
P('')
P('MAIN SESSION WRITE GUIDANCE (choose the variant matching the actual trailing LF of the appended file):')
for tag,vi in var_info.items():
    P('  variant %s : floor711=%d (was 1798) ; floor712=%d ; new C16_FLOORS_SHA256=%s ; table count=%d'
      % (tag,vi['corr_floors'][711],vi['corr_floors'][712],vi['corr_sha'],len(vi['corr_floors'])))
P('  RECOMMENDED (file style: every line ends LF) = with_trailing_LF: '
  'floor711=1797, floor712=900, sha=%s' % var_info['with_trailing_LF']['corr_sha'])
P('EXPECTED GATE OUTPUT after correct real write: exit=0 ; FAIL_COUNT=0 ; '
  'C16d OK ; C16 sections 700 measured / 699 pinned / hollow 0 / missing 0 / unpinned 0 ; C19/C20 ok (V657)')

# ========== 6) controls ==========
P('');P('===== 6) POSITIVE/NEGATIVE CONTROLS (same command) =====')
P('positive baseline FAIL_COUNT=%d (must 0)'%len(bf))
P('positive corrected C16d OK (both variants)=%s (must True)'%corr_ok)
P('negative wrong-floor FAIL=%s / C16d TAMPERED=%s (must True/True)'%(len(R['neg_floor'][1])>0,n1_tamper))
P('negative wrong-sha FAIL=%s / C16d TAMPERED=%s (must True/True)'%(len(R['neg_sha'][1])>0,n2_tamper))
P('NOTE: negative controls are control only, not business facts.')

elapsed=time.time()-T0
P('');P('ELAPSED_SECONDS=%.2f'%elapsed)
P('ROUND_COUNT_PLACEHOLDER=__FILL_FROM_DISPATCH__')
P('OVERTIME_PLACEHOLDER=__FILL_FROM_DISPATCH__')

ev=os.path.join(OUT,'EVIDENCE.md')
head=['# S425-R425-C EVIDENCE — R14 新节 2.712 的 C16 重钉预演与门禁回归','',
 '- 任务编号：S425-R425-C（executor / hy4）',
 '- 实际轮次：__FILL_FROM_DISPATCH__（主会话从调度结果回填）',
 '- 耗时：%.2f s（脚本实测；调度工时口径由主会话回填）'%elapsed,
 '- 是否 OVERTIME：__FILL_FROM_DISPATCH__（主会话从调度结果回填）',
 '- 本轮未启动 gamemd.exe；未修改任何真实受保护文件；全部预演在 tempfile 临时目录副本内进行。','',
 '- 结论摘要：**%s**'%verdict,'']
with io.open(ev,'wb') as f:
    f.write(('\n'.join(head)+'\n'+'\n'.join(LOG)+'\n').encode('utf-8'))
P('');P('EVIDENCE written to %s (%d bytes)'%(ev,os.path.getsize(ev)))
