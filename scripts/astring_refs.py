import pefile,struct
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
text=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData];ta=base+text.VirtualAddress
targets=[0x18114625d,0x181146192,0x181142407,0x18114685b,0x180b0dd50]
for tgt in targets:
 hits=[]
 for i in range(len(raw)-7):
  if raw[i] in (0x48,0x4c) and raw[i+1]==0x8d and (raw[i+2]&0xC7)==0x05:
   d=struct.unpack_from('<i',raw,i+3)[0]
   if ta+i+7+d==tgt: hits.append(ta+i)
 print(hex(tgt),[hex(x) for x in hits[:10]])
