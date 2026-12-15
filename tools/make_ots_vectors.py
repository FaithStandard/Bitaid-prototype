# Independent OTS writer (stdlib only, written from the OTS serialization format, not from Bitaid's
# Rust): builds detached proofs for a BAAR payload and fake headers whose Merkle root matches.
import hashlib, json, os
sha=lambda b: hashlib.sha256(b).digest()
MAGIC=b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
BTC=bytes.fromhex("0588960d73d71901"); PEND=bytes.fromhex("83dfe30d2ef90c8e"); LTC=bytes.fromhex("06869a0d73d71b45")
def varuint(n):
    o=b""
    while True:
        b=n&0x7f; n>>=7
        if n: o+=bytes([b|0x80])
        else: return o+bytes([b])
def varbytes(b): return varuint(len(b))+b
# a timestamp node = list of items; item = ('att', tag, payload) or ('op', code, arg, child)
def ser(node):
    out=b""
    for k,it in enumerate(node):
        if k<len(node)-1: out+=b"\xff"
        if it[0]=='att': out+=b"\x00"+it[1]+varbytes(it[2])
        else:
            _,code,arg,child=it
            out+=bytes([code])+(varbytes(arg) if arg is not None else b"")+ser(child)
    return out
def apply(code,arg,msg):
    return {0x08:lambda:sha(msg),0xf0:lambda:msg+arg,0xf1:lambda:arg+msg,0x02:lambda:hashlib.sha1(msg).digest()}[code]()
def terminals(node,msg,acc):
    for it in node:
        if it[0]=='att': acc.append((it[1].hex(),it[2].hex(),msg.hex()))
        else: terminals(it[3],apply(it[1],it[2],msg),acc)
    return acc
def header(merkle_root, nonce):
    h=bytearray(os.urandom(4)+os.urandom(32)+merkle_root+os.urandom(4)+b"\xff\xff\x00\x1d"+nonce.to_bytes(4,'little'))
    return bytes(h)
payload=b"BAAR\x01"+bytes(range(32))
d=sha(payload)
# realistic shape: nonce append (blinding), sha256, prepend sibling, sha256, then a fork:
#   branch 1 -> Bitcoin attestation at 800000; branch 2 -> pending; branch 3 -> Litecoin (unknown)
tail=lambda: [('op',0x08,None,[('att',BTC,varuint(800000))])]
tree=[('op',0xf0,os.urandom(16),[('op',0x08,None,[('op',0xf1,os.urandom(32),[('op',0x08,None,[
        ('op',0xf0,os.urandom(32),tail()),
        ('att',PEND,varbytes(b"https://alice.btc.calendar.opentimestamps.org")),
        ('att',LTC,varuint(2000000)),
      ])])])])]
f=MAGIC+varuint(1)+b"\x08"+d+ser(tree)
terms=terminals(tree,d,[])
btc=[t for t in terms if t[0]==BTC.hex()][0]
hdr=header(bytes.fromhex(btc[2]),1)
vec={"payload":payload.hex(),"ots":f.hex(),"btc_height":800000,"btc_digest":btc[2],"header_800000":hdr.hex(),
     "block_hash":hashlib.sha256(hashlib.sha256(hdr).digest()).digest().hex(),"terminals":len(terms)}
# negatives
sha1_tree=[('op',0x02,None,tail())]
vec["neg_sha1"]=(MAGIC+varuint(1)+b"\x08"+d+ser(sha1_tree)).hex()
vec["neg_trailing"]=(f+b"\x00").hex()
vec["neg_wrong_digest"]=(MAGIC+varuint(1)+b"\x08"+sha(b"other")+ser(tree)).hex()
deep=tail()
for _ in range(129): deep=[('op',0x08,None,deep)]
vec["neg_deep_path"]=(MAGIC+varuint(1)+b"\x08"+d+ser(deep)).hex()
big=[('op',0xf0,b"\x00"*4097,tail())]
vec["neg_big_operand"]=(MAGIC+varuint(1)+b"\x08"+d+ser(big)).hex()
many=[('att',BTC,varuint(i)) for i in range(17)]
vec["neg_17_terminals"]=(MAGIC+varuint(1)+b"\x08"+d+ser(many)).hex()
vec["neg_version2"]=(MAGIC+varuint(2)+f[len(MAGIC)+1:]).hex()
json.dump(vec,open("/home/claude/ots-vectors/ots_vectors.json","w"),indent=1)
print("terminals",len(terms),"file bytes",len(f))
