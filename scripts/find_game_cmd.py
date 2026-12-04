import os,re
root=r"D:\Program Files\jkchess\AppData\logs"
for dp,dn,fn in os.walk(root):
 for f in fn:
  if not f.endswith(('.log','.txt')): continue
  p=os.path.join(dp,f)
  try: b=open(p,'rb').read()
  except: continue
  if b'jkchess_hd.exe' in b or b'Game\\x64' in b:
   print('FILE',p)
   for m in re.finditer(rb'[^\r\n]{0,300}(?:jkchess_hd\.exe|Game\\\\x64)[^\r\n]{0,500}',b):
    print(m.group(0)[:900])
