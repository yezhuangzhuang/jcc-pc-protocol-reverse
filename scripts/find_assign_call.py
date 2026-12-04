import pefile,struct
p=r"D:\Program Files\jkchess\Game\jkchess_hd_Data\Plugins\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData];ta=base+t.VirtualAddress
pat=b'\x48\x8b\x90\xc8\x01\x00\x00'
pos=0
while True:
 i=raw.find(pat,pos)
 if i<0:break
 # find call e8 within next 30
 j=raw.find(b'\xe8',i,min(i+40,len(raw)))
 if j>=0:
  tgt=ta+j+5+struct.unpack_from('<i',raw,j+1)[0]
  print('mov',hex(ta+i),'callat',hex(ta+j),'target',hex(tgt),'bytes',raw[max(0,i-16):j+5].hex())
 pos=i+1
