import pefile,struct
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];ta=base+t.VirtualAddress
def va(fo):
 for s in pe.sections:
  if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:return base+s.VirtualAddress+(fo-s.PointerToRawData)
 return None
for term in [b'ILockStep',b'GetInstance',b'LockStep::LockStep',b'ILockStep::GetInstance',b'PopFrame',b'popframe']:
 i=b.find(term);print("\n",term,i,hex(va(i)) if i>=0 else None)
 if i<0: continue
 # all occurrences
 pos=0;occ=[]
 while True:
  j=b.find(term,pos)
  if j<0:break
  occ.append(j);pos=j+1
 print("count",len(occ),[hex(x) for x in occ[:10]])
