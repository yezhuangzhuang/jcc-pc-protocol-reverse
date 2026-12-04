import re
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloud.dll"
b=open(p,'rb').read()
for t in [b'TConnd',b'TDRUnpack',b'TDRPack',b'Unpack',b'Pack',b'Decode',b'Encode',b'Protobuf',b'Serialize']:
 print(t.decode(),b.count(t),b.find(t))
seen=set()
for m in re.finditer(rb'[\x20-\x7e]{6,}',b):
 s=m.group(0)
 if any(x in s for x in [b'TConnd',b'TDRUnpack',b'Unpack',b'Protobuf',b'Serialize']):
  if s not in seen:
   seen.add(s); print(s[:250])
   if len(seen)>40: break
