import re,os,hashlib,csv,io
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
LES=os.path.join(ROOT,'_r160','facts_floors.py')
t=open(LES).read()
t=re.sub(r"^ITEMS = \d+$","ITEMS = 433",t,count=1,flags=re.M)
t=re.sub(r"^UNIQ = \d+$","UNIQ = 323",t,count=1,flags=re.M)
open(LES,'w').write(t)
print('anchored fix done')
