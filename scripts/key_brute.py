import hashlib, struct, itertools
from scapy.all import sniff, IP, TCP, Raw
from scapy.sessions import TCPSession
from collections import defaultdict

def tea_dec(block,key):
    v0,v1=struct.unpack('>II',block); k=struct.unpack('>IIII',key)
    delta=0x9e3779b9; s=0xf1bbcdc8
    for _ in range(5): s=(s+delta)&0xffffffff
    for _ in range(13):
        v1=(v1-((((v0<<4)&0xffffffff)+k[2]) ^ (v0+s) ^ ((v0>>5)+k[3])))&0xffffffff
        v0=(v0-((((v1<<4)&0xffffffff)+k[0]) ^ (v1+s) ^ ((v1>>5)+k[1])))&0xffffffff
        s=(s-delta)&0xffffffff
    return struct.pack('>II',v0,v1)
def score(b):
    if not b:return 0
    return sum(1 for c in b if 32<=c<127 or c in (9,10,13))/len(b)
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng"
streams=defaultdict(bytearray)
for pk in sniff(offline=p, session=TCPSession):
    if IP not in pk or TCP not in pk: continue
    ip=pk[IP]; t=pk[TCP]
    if t.sport==20008 and Raw in pk: streams[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(streams.values()))); ln=int.from_bytes(data[:4],'big'); body=data[4:4+ln]
accounts=['YOUR_UIN','YOUR_UIN|20008|1','YOUR_UIN|20008','20008_1_YOUR_ROLE_ID','YOUR_ROLE_ID']
games=['20008','0','29138','2750337077416587730']
times=[1796310140,1796310144,1796310145,1796310072,1796311080]
for i in range(-600,601,1): times.append(1796310140+i)
seen=0
for g in games:
 for acc in accounts:
  for ts in times:
   raw=f'{g}{acc}{ts}'.encode()
   for hname,dig in [('md5',hashlib.md5(raw).digest()),('sha1',hashlib.sha1(raw).digest()[:16]),('sha256',hashlib.sha256(raw).digest()[:16])]:
    for key in [dig, dig.hex().encode()[:16]]:
     for off in [0,4,8,12,14,16,18,20]:
      b=body[off:]; b=b[:len(b)//8*8]
      out=b''.join(tea_dec(b[i:i+8],key) for i in range(0,len(b),8))
      sc=score(out)
      if sc>0.65:
       print('HIT',sc,g,acc,ts,hname,off,out[:100]); seen+=1
       if seen>10: raise SystemExit
print('done hits',seen)
