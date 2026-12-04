import hashlib,struct,itertools
from scapy.all import sniff,IP,TCP,Raw
from scapy.sessions import TCPSession
from collections import defaultdict
def tea(block,key,end='>',ke='>'):
 v0,v1=struct.unpack(end+'II',block); k=struct.unpack(ke+'IIII',key); d=0x9e3779b9; s=0xf1bbcdc8
 for _ in range(5): s=(s+d)&0xffffffff
 for _ in range(13):
  v1=(v1-((((v0<<4)&0xffffffff)+k[2])^(v0+s)^((v0>>5)+k[3])))&0xffffffff
  v0=(v0-((((v1<<4)&0xffffffff)+k[0])^(v1+s)^((v1>>5)+k[1])))&0xffffffff
  s=(s-d)&0xffffffff
 return struct.pack(end+'II',v0,v1)
def score(b): return sum(1 for c in b if 32<=c<127 or c in (9,10,13))/len(b) if b else 0
p=r"D:\deepseekh\jcc_coach\capture\jcc_20261203_231757.pcapng"; st=defaultdict(bytearray)
for pk in sniff(offline=p,session=TCPSession):
 if IP not in pk or TCP not in pk: continue
 ip=pk[IP];t=pk[TCP]
 if t.sport==20008 and Raw in pk: st[(ip.src,t.sport,ip.dst,t.dport)].extend(bytes(pk[TCP].payload))
data=bytes(next(iter(st.values()))); ln=int.from_bytes(data[:4],'big'); body=data[4:4+ln]
accounts=['YOUR_UIN','YOUR_UIN|20008|1','20008_1_YOUR_ROLE_ID','YOUR_ROLE_ID','YOUR_UIN|20008']
games=['20008','0','29138','2750337077416587730']
times=['1796310140','1796310140901','5865387891400996049','0','2750337077416587730','1796311080']
for g,a,t in itertools.product(games,accounts,times):
 raw=f'{g}{a}{t}'.encode()
 for hn,hf in [('md5',hashlib.md5),('sha1',hashlib.sha1),('sha256',hashlib.sha256)]:
  dig=hf(raw).digest()[:16]
  for ke in ['>','<']:
   for end in ['>','<']:
    for off in [0,12,14,16,18]:
     b=body[off:];b=b[:len(b)//8*8]
     out=b''.join(tea(b[i:i+8],dig,end,ke) for i in range(0,len(b),8))
     sc=score(out)
     if sc>0.7:
      print("HIT",sc,g,a,t,hn,ke,end,off,out[:120]); raise SystemExit
print("no")
