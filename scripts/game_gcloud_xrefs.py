import pefile,struct,re
p=r"D:\Program Files\jkchess\Game\jkchess_hd_Data\Plugins\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
text=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData];ta=base+text.VirtualAddress
refs={}
for i in range(len(raw)-7):
 if raw[i] in (0x48,0x4c) and raw[i+1]==0x8d and (raw[i+2]&0xC7)==0x05:
  d=struct.unpack_from('<i',raw,i+3)[0];t=ta+i+7+d;refs.setdefault(t,[]).append(ta+i)
secs=list(pe.sections)
def va(fo):
 for s in secs:
  if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:return base+s.VirtualAddress+(fo-s.PointerToRawData)
 return None
for m in re.finditer(rb'[\x20-\x7e]{5,}',b):
 s=m.group(0)
 if b'LockStepConnector::Read' not in s and b'LockStepCache::PopFrame' not in s: continue
 v=va(m.start());hits=refs.get(v,[]) if v else []
 print(hex(v) if v else None,s[:120],'->',[hex(x) for x in hits[:8]])
