import pefile,struct
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];ta=base+t.VirtualAddress
def va(fo):
 for s in pe.sections:
  if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:return base+s.VirtualAddress+(fo-s.PointerToRawData)
 return None
terms=[b'PushFrame',b'AddFrame',b'LockStepCache.cpp',b'FrameData',b'DecodeFrame',b'OnRecvFrame',b'RecvFrame',b'frame_size']
for term in terms:
 i=b.find(term);print("\n",term,i,hex(va(i)) if i>=0 else None)
 if i<0: continue
 sva=va(i);hits=[]
 for j in range(len(raw)-7):
  if raw[j] in (0x48,0x4c) and raw[j+1]==0x8d and (raw[j+2]&0xC7)==0x05:
   disp=struct.unpack_from('<i',raw,j+3)[0]
   if abs(ta+j+7+disp-sva)<0x40:
    hits.append(ta+j)
    if len(hits)>=10:break
 print("xrefs",[hex(x) for x in hits])
