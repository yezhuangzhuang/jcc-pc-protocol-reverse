import pefile,struct
p=r"C:\Windows\System32\ntoskrnl.exe";pefile.PE(p,fast_load=True)
b=open(p,'rb').read()
rva=0x42e70
for i in range(4):
 off=rva+i*28
 ch,ts,maj,minr,typ,sz,addr,ptr=struct.unpack_from('<IIHHIIII',b,off)
 print(i,hex(ch),hex(ts),maj,minr,hex(typ),sz,hex(addr),hex(ptr))
 if typ==2:
  d=b[ptr:ptr+sz]
  print('cv',d[:4],d.hex())
  if d[:4]==b'RSDS':
   g1,g2,g3=struct.unpack_from('<IHH',d,4);g4=d[12:20].hex();age=struct.unpack_from('<I',d,20)[0]
   guid=f'{g1:08X}{g2:04X}{g3:04X}{g4.upper()}'
   print('GUID',guid,'AGE',age,'PDB',d[24:].split(b'\0',1)[0].decode(errors='ignore'))
