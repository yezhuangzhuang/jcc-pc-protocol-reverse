import pefile,struct
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];ta=base+t.VirtualAddress
def va(fo):
 for s in pe.sections:
  if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:return base+s.VirtualAddress+(fo-s.PointerToRawData)
 return None
terms=[b'LockStepImpl',b'LockStep::',b'PushFrame',b'OnRecvFrame',b'FrameData',b'CSRelay',b'stFrameData']
seen=set()
for term in terms:
 print("\nTERM",term)
 pos=0
 while True:
  i=b.find(term,pos)
  if i<0:break
  sva=va(i)
  if sva and sva not in seen:
   seen.add(sva)
   hits=[]
   for j in range(len(raw)-7):
    if raw[j] in (0x48,0x4c) and raw[j+1]==0x8d and (raw[j+2]&0xC7)==0x05:
     disp=struct.unpack_from('<i',raw,j+3)[0]
     if abs(ta+j+7+disp-sva)<0x40:
      hits.append(ta+j)
      if len(hits)>=5:break
   print(hex(sva),b[i:i+80], "xrefs",[hex(x) for x in hits])
  pos=i+1
