#!/usr/bin/env python3
"""
tomodachi_reorganize_received.py

Re-sort an existing tomodachi_cltp_received_out folder using the improved v6
classifier.

It copies files into:
  <out>/mii/
  <out>/ugc/cloth/
  <out>/ugc/goods/game/
  <out>/ugc/goods/show/
  <out>/ugc/goods/goods/
  <out>/ugc/small_item/
  <out>/unknown/

Usage:
  python3 tomodachi_reorganize_received.py tomodachi_cltp_received_out --out tomodachi_sorted_v6

It only copies full CLTP .bin files. It skips:
  *.payload.bin
  late_probe_data_*.bin
  received_latest*.bin
"""

from __future__ import annotations

import argparse, json, re, shutil
from pathlib import Path

MII_BLOCK_LEN=156
MII_RAW_LEN=152
MARK_NAME=b"\xa2\xa2\xa2\xa2"
MARK_CANVAS=b"\xa3\xa3\xa3\xa3"
MARK_UGC=b"\xa4\xa4\xa4\xa4"
MARK_THUMB=b"\xa5\xa5\xa5\xa5"

def _p32le(v:int)->bytes: return int(v & 0xffffffff).to_bytes(4,"little")

def _decode_utf16_fixed(raw:bytes)->str:
    chars=[]
    for i in range(0,len(raw)-1,2):
        c=raw[i]|(raw[i+1]<<8)
        if c==0: break
        chars.append(c)
    if not chars: return ""
    return bytes(bytearray(sum(([c&0xff,c>>8] for c in chars), []))).decode("utf-16le","replace")

def _safe_filename(s:str)->str:
    s=re.sub(r"[^A-Za-z0-9._ -]+","_",s).strip(" .")
    return s or "transfer"

def split_cltp(data:bytes):
    if not data.startswith(b"CLTP "): return None,None
    nul=data.find(b"\0")
    if nul<0: return None,None
    return data[:nul+1], data[nul+1:]

def _ascii_strings(data:bytes,min_len:int=3):
    out=[]; i=0
    while i<len(data):
        if 32<=data[i]<=126:
            j=i
            while j<len(data) and 32<=data[j]<=126: j+=1
            if j-i>=min_len: out.append({"offset":i,"length":j-i,"text":data[i:j].decode("ascii","replace")})
            i=j
        else: i+=1
    return out

def _first_human_strings(payload:bytes):
    uuid_rx=re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    human=[]
    for s in _ascii_strings(payload):
        t=s["text"]
        if uuid_rx.match(t): continue
        if len(t)>64: continue
        if sum(ch.isalpha() for ch in t)==0 and not any(ch.isdigit() for ch in t): continue
        human.append(s)
        if len(human)>=8: break
    return human

def _locate_mii_block(payload:bytes):
    hits=[]
    for off in range(0,max(0,len(payload)-MII_BLOCK_LEN+1)):
        if payload[off:off+4]!=_p32le(MII_RAW_LEN): continue
        name14=_decode_utf16_fixed(payload[off+0x14:off+0x14+20])
        name18=_decode_utf16_fixed(payload[off+0x18:off+0x18+20])
        score=(12 if name14 else 0)+(4 if name18 else 0)+(6 if 0x70<=off<=0x180 else 0)
        hits.append({"offset":off,"name14":name14,"name18":name18,"score":score})
    if not hits: return None
    hits.sort(key=lambda x:x["score"], reverse=True)
    return hits[0]

def _ugc_kind_name(idx:int)->str:
    kinds=["Food","Cloth","Goods","Interior","Exterior","MapObject","MapFloor"]
    return kinds[idx] if 0<=idx<len(kinds) else f"Unknown{idx}"

def _locate_ugc_container(payload:bytes):
    pos=0; best=None
    while True:
        a2=payload.find(MARK_NAME,pos)
        if a2<0: break
        a3=payload.find(MARK_CANVAS,a2+4)
        a4=payload.find(MARK_UGC,a3+4) if a3>=0 else -1
        a5=payload.find(MARK_THUMB,a4+4) if a4>=0 else -1
        if min(a3,a4,a5)<0:
            pos=a2+4; continue
        for start in range(max(0,a2-512),a2):
            if start+4<=len(payload) and payload[start+1:start+4]==b"\0\0\0" and payload[start]<=6:
                kind=_ugc_kind_name(payload[start])
                names=payload[a2+4:a3]
                name=_decode_utf16_fixed(names[:128])
                hit={"offset":start,"name_marker":a2,"canvas_marker":a3,"ugctex_marker":a4,"thumb_marker":a5,"kind":kind,"kind_index":payload[start],"name":name,"score":a5-start}
                if best is None or hit["score"]>best["score"]: best=hit
        pos=a2+4
    return best

def _guess_goods_subtype(display_name:str,total_len:int):
    lower=(display_name or "").lower()
    if any(w in lower for w in ["pet","dog","cat","hamster"]): return "pet"
    if any(w in lower for w in ["game","console","ds","wii","switch"]): return "game"
    if any(w in lower for w in ["show","movie","dvd","tv"]): return "show"
    if any(w in lower for w in ["book","magazine","comic"]): return "book"
    if any(w in lower for w in ["cd","song","album","music"]): return "cd"
    if total_len>=20000: return "large"
    if total_len>=7000: return "goods"
    return "unknown"

def classify_cltp_payload(payload:bytes):
    ugc=_locate_ugc_container(payload)
    if ugc:
        label=ugc["kind"].lower()
        return {"kind":"ugc","subtype":label,"subdir":f"ugc/{label}","display_name":ugc.get("name") or label,"details":ugc}
    human=_first_human_strings(payload)
    display_name=human[0]["text"] if human else "unknown"
    mii=_locate_mii_block(payload)
    total_len=len(payload)
    if mii and total_len<=6000:
        name=mii.get("name14") or mii.get("name18") or display_name or "mii"
        return {"kind":"mii","subtype":"mii","subdir":"mii","display_name":name,"details":{"mii":mii,"human_strings":human,"payload_len":total_len}}
    if total_len>=6000:
        subtype=_guess_goods_subtype(display_name,total_len)
        return {"kind":"ugc","subtype":f"goods_{subtype}","subdir":f"ugc/goods/{subtype}","display_name":display_name,"details":{"human_strings":human,"payload_len":total_len,"false_mii_candidate":mii}}
    if human:
        subtype=_guess_goods_subtype(display_name,total_len)
        if subtype=="pet":
            return {"kind":"ugc","subtype":"goods_pet","subdir":"ugc/goods/pet","display_name":display_name,"details":{"human_strings":human,"payload_len":total_len}}
        return {"kind":"ugc","subtype":"small_item","subdir":"ugc/small_item","display_name":display_name,"details":{"human_strings":human,"payload_len":total_len}}
    return {"kind":"unknown","subtype":"unknown","subdir":"unknown","display_name":"unknown","details":{"payload_len":total_len}}

def should_skip(p:Path):
    n=p.name
    return n.endswith(".payload.bin") or n.startswith("late_probe_data_") or n.startswith("received_latest") or n.endswith(".extra.bin")

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("--out", default="tomodachi_sorted_v6")
    args=ap.parse_args()
    inp=Path(args.input); out=Path(args.out); out.mkdir(parents=True, exist_ok=True)
    results=[]
    for p in sorted(inp.rglob("*.bin")):
        if should_skip(p): continue
        data=p.read_bytes()
        header,payload=split_cltp(data)
        if payload is None: continue
        cls=classify_cltp_payload(payload)
        sub=out/cls["subdir"]; sub.mkdir(parents=True, exist_ok=True)
        clean=_safe_filename(cls.get("display_name") or cls["kind"])
        dest=sub/f"{p.stem}_{cls['kind']}_{cls['subtype']}_{clean}.bin"
        shutil.copy2(p,dest)
        meta={"source":str(p),"dest":str(dest),"classification":cls,"header":header.decode('ascii','replace') if header else None,"size":len(data)}
        dest.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2, default=str))
        results.append(meta)
        print(f"[{cls['subdir']}] {p.name} -> {dest.name}")
    (out/"reorg_index.json").write_text(json.dumps(results, indent=2, default=str))
    print("[out]", out)
if __name__=="__main__":
    main()
