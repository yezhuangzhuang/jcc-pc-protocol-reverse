import pefile,struct,re
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
pe=pefile.PE(p,fast_load=True);b=open(p,'rb').read();base=pe.OPTIONAL_HEADER.ImageBase
text=next(s for s in pe.sections if s.Name.rstrip(b'\x00')==b'.text');raw=b[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData];ta=base+text.VirtualAddress
refs={}
for i in range(len(raw)-7):
 if raw[i] in (0x48,0x4c) and raw[i+1]==0x8d and (raw[i+2]&0xC7)==0x05:
  disp=struct.unpack_from('<i',raw,i+3)[0];tgt=ta+i+7+disp
  refs.setdefault(tgt,[]).append(ta+i)
print('refs',len(refs))
# map VA for all strings via file offsets
secs=list(pe.sections)
def va_of_fo(fo):
 for s in secs:
  if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:return base+s.VirtualAddress+(fo-s.PointerToRawData)
 return None
seen=set()
for m in re.finditer(rb'[\x20-\x7e]{6,}',b):
 s=m.group(0)
 if b'LockStep' not in s and b'lockstep' not in s: continue
 v=va_of_fo(m.start())
 if not v or v in seen: continue
 hits=refs.get(v,[])
 if hits:
  seen.add(v);print('\n',hex(v),s[:160],'xrefs',[hex(x) for x in hits[:8]])
