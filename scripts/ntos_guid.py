import pefile,struct
p=r"C:\Windows\System32\ntoskrnl.exe"
pe=pefile.PE(p,fast_load=True)
for d in pe.DIRECTORY_ENTRY_DEBUG:
 data=pe.get_data(d.struct.AddressOfRawData,d.struct.SizeOfData)
 if data[:4]==b'RSDS':
  guid=struct.unpack('<I',data[4:8])[0],struct.unpack('<H',data[8:10])[0],struct.unpack('<H',data[10:12])[0],data[12:20].hex()
  age=struct.unpack('<I',data[20:24])[0]
  g='%08x%04x%04x%s'%(guid[0],guid[1],guid[2],guid[3])
  print(g,age,g.upper()+str(age))
