#!/usr/bin/env python3
"""
miku_new_mii_cltp_builder.py

Build staged CLTP tests for a NEW Mii from Miku.ltd/any .ltd.
If cltp_hash_cracker finds a recipe, pass --hash-recipe to recalc the 16-byte field.

Usage:
  python3 miku_new_mii_cltp_builder.py received_latest.bin Miku.ltd --outdir miku-test --island LDN --creator GOD
  python3 miku_new_mii_cltp_builder.py received_latest.bin Miku.ltd --hash-recipe hash_out/best_recipe.json --outdir miku-test
"""
from __future__ import annotations
import argparse, hashlib, json, re, struct, uuid
from pathlib import Path
MII_BLOCK_LEN=156; MII_RAW_LEN=152; PERSONALITY_LEN=18*4; NAME_LEN=64; PRONOUNCE_LEN=128; SEXUALITY_LEN=4

def p32le(v): return struct.pack("<I",v&0xffffffff)
def split_cltp(data):
    if not data.startswith(b"CLTP "): raise SystemExit("base is not CLTP")
    nul=data.find(b"\0"); return data[:nul+1], bytearray(data[nul+1:])
def make_header(n): return f"CLTP SUPPLY 0x{n:x}".encode()+b"\0"
def decode_utf16_fixed(raw):
    chars=[]
    for i in range(0,len(raw)-1,2):
        c=raw[i]|(raw[i+1]<<8)
        if c==0: break
        chars.append(c)
    if not chars: return ""
    return bytes(bytearray(sum(([c&0xff,c>>8] for c in chars),[]))).decode("utf-16le","replace")
def c_strings(data,min_len=3):
    out=[]; i=0
    while i<len(data):
        if 32<=data[i]<=126:
            j=i
            while j<len(data) and 32<=data[j]<=126: j+=1
            if j-i>=min_len: out.append({"offset":i,"length":j-i,"text":data[i:j].decode("ascii","replace"),"nul_after":j<len(data) and data[j]==0})
            i=j
        else: i+=1
    return out
def upgrade_ltd_to_v3(buf):
    mii=list(buf); ov=mii[0]; del mii[4]
    if ov==2:
        def find_arr(arr,marker):
            for i in range(0,len(arr)-len(marker)+1):
                if arr[i:i+len(marker)]==marker: return i
            return -1
        def rfind_arr(arr,marker):
            for i in range(len(arr)-len(marker),-1,-1):
                if arr[i:i+len(marker)]==marker: return i
            return -1
        mii.insert(427,0); cm=find_arr(mii,[0xa3,0xa3,0xa3]); um=rfind_arr(mii,[0xa3,0xa3,0xa3])
        if cm<0: raise SystemExit("v2 LTD missing canvas marker")
        mii.insert(cm+3,0xa3); mii[um+1]=0xa4; mii[um+2]=0xa4; mii[um+3]=0xa4; mii.insert(um+3,0xa4)
    mii[0]=3; return bytes(mii)
def read_ltd(path):
    data=Path(path).read_bytes()
    if data[0]<3: data=upgrade_ltd_to_v3(data)
    p=4; mii=data[p:p+MII_BLOCK_LEN]; p+=MII_BLOCK_LEN; pers=data[p:p+PERSONALITY_LEN]; p+=PERSONALITY_LEN; name_raw=data[p:p+NAME_LEN]; p+=NAME_LEN; pron=data[p:p+PRONOUNCE_LEN]; p+=PRONOUNCE_LEN; sex=data[p:p+SEXUALITY_LEN]
    return {"path":str(path),"stem":Path(path).stem,"name":decode_utf16_fixed(name_raw) or Path(path).stem,"pronounce":decode_utf16_fixed(pron),"mii_block":mii,"personality_hex":pers.hex(),"sexuality_hex":sex.hex()}
def locate_mii_block(payload):
    hits=[]
    for off in range(0,len(payload)-MII_BLOCK_LEN+1):
        if payload[off:off+4]!=p32le(MII_RAW_LEN): continue
        name=decode_utf16_fixed(payload[off+0x14:off+0x14+20]); score=(12 if name else 0)+(6 if 0x70<=off<=0x180 else 0); hits.append((score,off,name))
    if not hits: raise SystemExit("no mii block found")
    hits.sort(reverse=True); return hits[0][1]
def uuid_field(payload):
    for s in c_strings(payload):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",s["text"]): return s
    return None
def patch_uuid(payload, value=None):
    f=uuid_field(payload)
    if not f: return None
    new=value or str(uuid.uuid4()); payload[f["offset"]:f["offset"]+f["length"]]=new.encode(); return {"offset":f["offset"],"old":f["text"],"new":new}
def slots(payload):
    arr=[]
    for s in c_strings(payload):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",s["text"]): continue
        if s["nul_after"] or s["offset"]<0x400: arr.append(s)
    return arr
def patch_slot(payload,idx,text):
    arr=slots(payload)
    if idx>=len(arr): return None
    s=arr[idx]; raw=text.encode("utf-8","replace"); trunc=False
    if len(raw)>s["length"]: raw=raw[:s["length"]]; trunc=True
    payload[s["offset"]:s["offset"]+s["length"]]=raw+b"\0"*(s["length"]-len(raw))
    return {"slot":idx,"offset":s["offset"],"old":s["text"],"new":text,"len":s["length"],"truncated":trunc}
def digest(name,data):
    if name=="md5": return hashlib.md5(data).digest()
    if name=="sha1_first16": return hashlib.sha1(data).digest()[:16]
    if name=="sha1_last16": return hashlib.sha1(data).digest()[-16:]
    if name=="sha256_first16": return hashlib.sha256(data).digest()[:16]
    if name=="sha256_last16": return hashlib.sha256(data).digest()[-16:]
    if name=="blake2s16": return hashlib.blake2s(data,digest_size=16).digest()
    if name=="blake2b16": return hashlib.blake2b(data,digest_size=16).digest()
    raise SystemExit(f"unsupported algo {name}")
def apply_recipe(payload, recipe_path):
    if not recipe_path: return None
    r=json.loads(Path(recipe_path).read_text())
    if r.get("found") is False: return {"applied":False,"reason":"recipe found=false"}
    off=int(r["hash_offset"]); start=int(r["range_start"]); end=int(r["range_end"]); region=bytes(payload[start:end]); local=off-start
    if r["variant"]=="hash_zeroed": region=region[:local]+b"\0"*16+region[local+16:]
    elif r["variant"]=="hash_removed": region=region[:local]+region[local+16:]
    elif r["variant"]=="hash_ff": region=region[:local]+b"\xff"*16+region[local+16:]
    elif r["variant"]!="raw": return {"applied":False,"reason":"bad variant"}
    d=digest(r["algo"],region)
    if r.get("orientation")=="reverse": d=d[::-1]
    old=bytes(payload[off:off+16]).hex(); payload[off:off+16]=d
    return {"applied":True,"offset":off,"old":old,"new":d.hex(),"algo":r["algo"],"variant":r["variant"],"range":r["range"]}
def build_payload(base_payload,ltd,island,creator,mode):
    p=bytearray(base_payload); meta={"mode":mode,"name":ltd["name"],"island":island,"creator":creator,"changes":[]}
    if mode in ["name","outer","full"]: meta["changes"].append({"name":patch_slot(p,0,ltd["name"])})
    if mode in ["outer","full"]:
        meta["changes"] += [{"island":patch_slot(p,1,island)},{"creator1":patch_slot(p,2,creator)},{"creator2":patch_slot(p,3,creator)}]
    if mode in ["mii","full"]:
        off=locate_mii_block(p); p[off:off+MII_BLOCK_LEN]=ltd["mii_block"]; meta["changes"].append({"mii_block":{"offset":off,"len":MII_BLOCK_LEN}})
    meta["changes"].append({"uuid":patch_uuid(p)})
    return p,meta
def write_out(outdir,name,payload,meta,recipe=None):
    if recipe: meta["hash"]=apply_recipe(payload,recipe)
    out=outdir/name; out.write_bytes(make_header(len(payload))+bytes(payload)); (outdir/(name+".meta.json")).write_text(json.dumps(meta,indent=2)); return out
def convert_one(base_data,ltd_path,outdir,island,creator,recipe):
    header,base_payload=split_cltp(base_data); ltd=read_ltd(ltd_path); outdir.mkdir(parents=True,exist_ok=True); stem=Path(ltd_path).stem; outs=[]
    for mode,fn in [("base",f"{stem}_00_base_uuid.bin"),("name",f"{stem}_01_name_uuid.bin"),("outer",f"{stem}_02_name_island_creator_uuid.bin"),("mii",f"{stem}_03_mii_uuid.bin"),("full",f"{stem}_04_full_uuid.bin")]:
        if mode=="base": p=bytearray(base_payload); meta={"mode":"base","note":"base clone + new UUID","uuid":patch_uuid(p)}
        else: p,meta=build_payload(base_payload,ltd,island,creator,mode)
        outs.append(str(write_out(outdir,fn,p,meta,recipe)))
    final=outdir/f"{stem}.bin"; final.write_bytes((outdir/f"{stem}_04_full_uuid.bin").read_bytes())
    return {"ltd":str(ltd_path),"name":ltd["name"],"outputs":outs,"final":str(final)}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("base_cltp"); ap.add_argument("ltd",nargs="?"); ap.add_argument("--batch",action="store_true"); ap.add_argument("--ltd-dir",default="ltd-files"); ap.add_argument("--outdir",default="miku-cltp-test"); ap.add_argument("--island",default="LDN"); ap.add_argument("--creator",default="GOD"); ap.add_argument("--hash-recipe"); args=ap.parse_args()
    base=Path(args.base_cltp).read_bytes(); outdir=Path(args.outdir); results=[]
    if args.batch:
        for ltd in sorted(Path(args.ltd_dir).glob("*.ltd")): results.append(convert_one(base,ltd,outdir/ltd.stem,args.island,args.creator,args.hash_recipe))
    else:
        if not args.ltd: raise SystemExit("provide Miku.ltd or use --batch")
        results.append(convert_one(base,Path(args.ltd),outdir,args.island,args.creator,args.hash_recipe))
    outdir.mkdir(parents=True,exist_ok=True); (outdir/"build_results.json").write_text(json.dumps(results,indent=2)); print(json.dumps(results,indent=2)); print("[out]",outdir)
if __name__=="__main__": main()
