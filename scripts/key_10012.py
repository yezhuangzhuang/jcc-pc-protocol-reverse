import hashlib,struct
from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
def tea(block,key,end='>',ke='>'):
 v0,v1=struct.unpack(end+'II',block);k=struct.unpack(ke+'IIII',key);d=0x9e3779b9;s=0xf1bbcdc8
 for _ in range(5):s=(s+d)&0xffffffff
 for _ in range(13):
  v1=(v1-((((v0<<4)&0xffffffff)+k[2])^(v0+s)^((v0>>5)+k[3])))&0xffffffff
  v0=(v0-((((v1<<4)&0xffffffff)+k[0])^(v1+s)^((v1>>5)+k[1])))&0xffffffff
  s=(s-d)&0xffffffff
 return struct.pack(end+'II',v0,v1)
def score(b):return sum(1 for c in b if 32<=c<127 or c in (9,10,13))/len(b) if b else 0
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng";st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk:continue
 ip=pk[IP];t=pk[TCP]
 if (t.dport==10012 or t.sport==10012) and Raw in pk: st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
params=[('699867709','YOUR_UIN','1796282355'),('20008','YOUR_UIN','1796282355'),('20008','YOUR_UIN|20008|1','1796282355'),('699867709','YOUR_UIN|20008|1','1796282355')]
for keyname,data in st.items():
 print("\nSTREAM",keyname,"len",len(data),"head",bytes(data[:8]).hex())
 d=bytes(data); body=d[4:] if len(d)>4 else d; body=body[:len(body)//8*8]
 for g,a,t in params:
  raw=f'{g}{a}{t}'.encode()
  for hn in ['md5','sha1','sha256']:
   dig=getattr(hashlib,hn)(raw).digest()[:16]
   for ke in ['>','<']:
    for end in ['>','<']:
     out=b''.join(tea(body[i:i+8],dig,end,ke) for i in range(0,len(body),8))
     sc=score(out)
     if sc>0.6: print("HIT",sc,g,a,t,hn,ke,end,out[:80])
print("done")
