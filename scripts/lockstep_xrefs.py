import pefile,struct
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True); b=open(p,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase
t=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text'); raw=b[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]; ta=base+t.VirtualAddress
def va_of_fo(fo):
 for s in pe.sections:
  if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:return base+s.VirtualAddress+(fo-s.PointerToRawData)
 return None
for term in [b'gcloud_lockstep_popframe',b'gcloud_lockstep_getresult',b'gcloud_lockstep_login',b'gcloud_lockstep_send_to_server',b'lockstep_cs.cpp']:
 i=b.find(term); va=va_of_fo(i) if i>=0 else None; print("\n",term,i,hex(va) if va else None)
 if not va: continue
 hits=[]
 for j in range(len(raw)-7):
  if raw[j] in (0x48,0x4c) and raw[j+1]==0x8d and (raw[j+2]&0xC7)==0x05:
   disp=struct.unpack_from('<i',raw,j+3)[0]
   if abs(ta+j+7+disp-va)<0x40:
    hits.append(ta+j)
    if len(hits)>=20: break
 print("xrefs",[hex(x) for x in hits])
