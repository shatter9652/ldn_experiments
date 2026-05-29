#!/usr/bin/env python3
"""
tomodachi_ugc_toolkit_v2.py

Small compatibility toolkit for classifying/inspecting captured Tomodachi CLTP
UGC/goods transfers.

Fixes:
  - "No Name Pet" and similar small pet transfers classify as ugc/goods/pet,
    not small_item.

Commands:
  inspect <bin>
  classify <bin>
  patch-visible <bin> --slot 0 --text "New Name" --out out.bin
"""

from __future__ import annotations

import argparse, json, re
from pathlib import Path

MARK_NAME=b"\xa2\xa2\xa2\xa2"
MARK_CANVAS=b"\xa3\xa3\xa3\xa3"
MARK_UGC=b"\xa4\xa4\xa4\xa4"
MARK_THUMB=b"\xa5\xa5\xa5\xa5"

def split_cltp(data:bytes):
    if not data.startswith(b"CLTP "):
        return None, data
    nul=data.find(b"\0")
    if nul<0:
        raise SystemExit("bad CLTP header")
    return data[:nul+1], data[nul+1:]

def ascii_strings(data:bytes,min_len=3):
    out=[]; i=0
    while i<len(data):
        if 32<=data[i]<=126:
            j=i
            while j<len(data) and 32<=data[j]<=126: j+=1
            if j-i>=min_len:
                out.append({"offset":i,"length":j-i,"text":data[i:j].decode("ascii","replace"),"nul_after":j<len(data) and data[j]==0})
            i=j
        else:
            i+=1
    return out

def human_strings(payload:bytes):
    uuid_rx=re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    out=[]
    for s in ascii_strings(payload):
        t=s["text"]
        if uuid_rx.match(t): continue
        if len(t)>80: continue
        if sum(ch.isalpha() for ch in t)==0 and not any(ch.isdigit() for ch in t): continue
        out.append(s)
        if len(out)>=16: break
    return out

def guess_subtype(display_name:str,total_len:int):
    lower=(display_name or "").lower()
    if any(w in lower for w in ["pet","dog","cat","hamster"]): return "pet"
    if any(w in lower for w in ["game","console","ds","wii","switch"]): return "game"
    if any(w in lower for w in ["show","movie","dvd","tv"]): return "show"
    if any(w in lower for w in ["book","magazine","comic"]): return "book"
    if any(w in lower for w in ["cd","song","album","music"]): return "cd"
    if total_len>=20000: return "large"
    if total_len>=7000: return "goods"
    return "small_item"

def classify(payload:bytes):
    hs=human_strings(payload)
    name=hs[0]["text"] if hs else "unknown"
    subtype=guess_subtype(name,len(payload))
    if subtype=="pet":
        subdir="ugc/goods/pet"; out_sub="goods_pet"
    elif subtype in ["game","show","book","cd","large","goods"]:
        subdir=f"ugc/goods/{subtype}"; out_sub=f"goods_{subtype}"
    elif subtype=="small_item":
        subdir="ugc/small_item"; out_sub="small_item"
    else:
        subdir="unknown"; out_sub="unknown"
    return {"kind":"ugc","subtype":out_sub,"subdir":subdir,"display_name":name,"details":{"human_strings":hs,"payload_len":len(payload)}}

def inspect_file(path:Path):
    data=path.read_bytes()
    header,payload=split_cltp(data)
    return {
        "file":str(path),
        "size":len(data),
        "header":header.decode("ascii","replace") if header else None,
        "classification":classify(payload),
        "strings":ascii_strings(payload)[:100],
        "markers":{"a2":payload.find(MARK_NAME),"a3":payload.find(MARK_CANVAS),"a4":payload.find(MARK_UGC),"a5":payload.find(MARK_THUMB)}
    }

def make_header(n:int): return f"CLTP SUPPLY 0x{n:x}".encode()+b"\0"

def patch_visible(path:Path,slot:int,text:str,out:Path):
    data=path.read_bytes()
    header,payload=split_cltp(data)
    payload=bytearray(payload)
    hs=human_strings(payload)
    if slot>=len(hs): raise SystemExit("slot out of range")
    s=hs[slot]
    raw=text.encode("utf-8","replace")
    if len(raw)>s["length"]: raw=raw[:s["length"]]
    payload[s["offset"]:s["offset"]+s["length"]]=raw+b"\0"*(s["length"]-len(raw))
    out.write_bytes((make_header(len(payload)) if header else b"")+bytes(payload))
    return {"out":str(out),"slot":slot,"old":s["text"],"new":text,"offset":s["offset"],"field_len":s["length"]}

def main():
    ap=argparse.ArgumentParser()
    sub=ap.add_subparsers(dest="cmd",required=True)
    p=sub.add_parser("inspect"); p.add_argument("file")
    p=sub.add_parser("classify"); p.add_argument("file")
    p=sub.add_parser("patch-visible"); p.add_argument("file"); p.add_argument("--slot",type=int,required=True); p.add_argument("--text",required=True); p.add_argument("--out",required=True)
    args=ap.parse_args()
    if args.cmd in ["inspect","classify"]:
        info=inspect_file(Path(args.file))
        if args.cmd=="classify": info=info["classification"]
        print(json.dumps(info,indent=2))
    elif args.cmd=="patch-visible":
        print(json.dumps(patch_visible(Path(args.file),args.slot,args.text,Path(args.out)),indent=2))
if __name__=="__main__":
    main()
