import re
p=r"C:\Windows\System32\ntoskrnl.exe";b=open(p,'rb').read()
for m in re.finditer(rb'[A-Za-z]:\\[^\x00]{0,120}\.pdb',b): print('path',m.group(0)[:200])
for m in re.finditer(rb'ntoskrnl\.pdb',b): print('name',hex(m.start()),b[m.start()-40:m.start()+80])
# GUID-like ASCII near pdb
for m in re.finditer(rb'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}',b): print('guid',m.group(0))
