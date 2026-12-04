import struct, itertools, string
from scapy.all import sniff, IP, TCP, Raw
from scapy.sessions import TCPSession
from collections import defaultdict

def mx(v,k2,k3,s):
    return ((((v<<4)&0xffffffff)+k2) ^ (v+s) ^ ((v>>5)+k3))&0xffffffff

def tea_dec(block,key,rounds=13,sum0=0xf1bbcdc8,init=5,block_end='>',key_end='>'):
    v0,v1=struct.unpack(block_end+'II',block)
    k=struct.unpack(key_end+'IIII',key)
    delta=0x9e3779b9; s=sum0
    for _ in range(init): s=(s+delta)&0xffffffff
    for _ in range(rounds):
        v1=(v1-mx(v0,k[2],k[3],s))&0xffffffff
        v0=(v0-mx(v1,k[0],k[1],s))&0xffffffff
        s=(s-delta)&0xffffffff
    return struct.pack(block_end+'II',v0,v1)

def tea_enc(block,key,rounds=13,sum0=0xf1bbcdc8,init=5,block_end='>',key_end='>'):
    v0,v1=struct.unpack(block_end+'II',block)
    k=struct.unpack(key_end+'IIII',key)
    delta=0x9e3779b9; s=sum0
    for _ in range(init): s=(s+delta)&0xffffffff
    for _ in range(rounds):
        v0=(v0+mx(v1,k[0],k[1],s))&0xffffffff
        v1=(v1+mx(v0,k[2],k[3],s))&0xffffffff
        s=(s-delta)&0xffffffff
    return struct.pack(block_end+'II',v0,v1)

def score(b):
    if not b:return 0
    pr=sum(1 for c in b if 32<=c<127 or c in (9,10,13))
    return pr/len(b)

p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng"
streams=defaultdict(bytearray)
for pk in sniff(offline=p, session=TCPSession):
    if IP not in pk or TCP not in pk: continue
    ip=pk[IP]; t=pk[TCP]
    if t.sport==20008 and Raw in pk: streams[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(streams.values()))); ln=int.from_bytes(data[:4],'big'); body=data[4:4+ln]
print("body",len(body),body[:20].hex())
zsd=bytes.fromhex('01020000aabcdef0a13ca905fd458784ddecd075f50fa02ac123cbd94ef0')
uid=YOUR_UIN
cands={}
for name,k in {
 'zsd0':zsd[:16],'zsd4':zsd[4:20],'zsd8':zsd[8:24],'zsd14':zsd[14:30],
 'zsd_ascii':b'01020000aabcdef0','uid_ascii':str(uid).encode().ljust(16,b'\0'),
 'user_le':struct.pack('<Q',5865387891400996049)*2,
}.items():
    if len(k)==16: cands[name]=k
best=[]
for kname,key in cands.items():
 for be in ['>','<']:
  for ke in ['>','<']:
   for off in [0,4,8,12,14,16,18,20]:
    b=body[off:]; b=b[:len(b)//8*8]
    if len(b)<16: continue
    for fn,label in [(tea_dec,'dec'),(tea_enc,'enc')]:
      out=bytearray()
      for i in range(0,len(b),8): out+=fn(b[i:i+8],key,block_end=be,key_end=ke)
      sc=score(out)
      best.append((sc,kname,be,ke,off,label,bytes(out[:80])))
best.sort(reverse=True,key=lambda x:x[0])
for x in best[:20]: print(round(x[0],2),x[1],x[2],x[3],x[4],x[5],x[6][:60])
