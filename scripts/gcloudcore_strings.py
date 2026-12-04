import os,re
p=r"D:\Program Files\jkchess\1.0.1.23\resources\app.asar.unpacked\game\GCloudCore.dll"
b=open(p,'rb').read(); print("size",len(b))
for t in [b'TDR',b'Unpack',b'Pack',b'Protobuf',b'ProtoBuf',b'Serialize',b'Deserialize',b'TConnd',b'LockStep',b'Relay']:
 print(t.decode(),b.count(t),b.find(t))
# printable strings containing terms
seen=set()
for m in re.finditer(rb'[\x20-\x7e]{5,}',b):
 s=m.group(0)
 if any(x in s for x in [b'TDR',b'Unpack',b'Protobuf',b'Serialize',b'TConnd']):
  if s not in seen:
   seen.add(s);print(s[:200])
   if len(seen)>30:break
