import re,os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
LES=os.path.join(ROOT,'_r160','facts_floors.py')
src=open(LES).read(); head=src.split("print('--- facts_floors.py")[0]
g={'__file__':LES,'__name__':'ff'}
import sys
old=sys.argv; sys.argv=['ff']
exec(compile(head,'ff','exec'),g); sys.argv=old
def canon_g(d): return '\n'.join("    '%s': '%s',"%(k,d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d),"%(k,d[k][0],d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s],"%(k,', '.join("'%s'"%x for x in d[k])) for k in sorted(d))
def canon_eb(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d,"%(k,d[k]) for k in sorted(d))
M=hashlib.sha256(('\n'.join([g['CUR_SHA256'],str(g['TOTAL_BYTES']),canon_g(g['GRADES']),canon_f(g['FLOORS']),
   canon_e(g['EVID']),canon_eb(g['EVIDB']),canon_l(g['LOST']),str(g['ITEMS']),str(g['UNIQ']),
   str(g['LOST_ITEMS']),str(g['LOST_UNIQ'])])).encode()).hexdigest()
t=open(LES).read()
t2=re.sub(r"MASTER_SHA256 = '[0-9a-f]{64}'","MASTER_SHA256 = '%s'"%M,t,count=1)
assert t2!=t
open(LES,'w').write(t2)
print('MASTER -> %s'%M)
print('CUR_SHA256=%s TOTAL_BYTES=%d ITEMS=%d UNIQ=%d LOST=%d/%d'%(g['CUR_SHA256'][:12],g['TOTAL_BYTES'],g['ITEMS'],g['UNIQ'],g['LOST_ITEMS'],g['LOST_UNIQ']))
