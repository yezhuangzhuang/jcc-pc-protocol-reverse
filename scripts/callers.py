import pefile,struct
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];ta=base+t.VirtualAddress
for tgt in [0x180b02880,0x180b361a0,0x180af13a0,0x180aef3f0]:
 hits=[]
 for i in range(len(raw)-5):
  if raw[i]==0xe8:
   rel=struct.unpack_from('<i',raw,i+1)[0]
   if ta+i+5+rel==tgt:
    hits.append(ta+i)
    if len(hits)>=20:break
 print(hex(tgt),[hex(x) for x in hits])
