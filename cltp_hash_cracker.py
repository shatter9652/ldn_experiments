#!/usr/bin/env python3
"""
cltp_hash_cracker.py

Tomodachi Life CLTP integrity/hash finder.

Given two or more VALID CLTP files, this tries to find whether a 16-byte field
is a known digest of some CLTP payload region.

Usage:
  python3 cltp_hash_cracker.py fileA.bin fileB.bin --out hash_out
  python3 cltp_hash_cracker.py fileA.bin fileB.bin --hash-offset 0xa0 --out hash_out
"""
from __future__ import annotations
import argparse, hashlib, json, math, re, struct
from pathlib import Path
from collections import Counter

YB_MAGIC=b"YB\x07\x00"; MII_BLOCK_LEN=156; MII_RAW_LEN=152

def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "): raise SystemExit("not CLTP")
    nul=data.find(b"\x00")
    if nul<0: raise SystemExit("CLTP header missing NUL")
    return data[:nul+1], data[nul+1:]

def parse_header(h: bytes):
    text=h.rstrip(b"\x00").decode("ascii","replace")
    m=re.match(r"CLTP\s+([A-Z]+)\s+0x([0-9a-fA-F]+)", text)
    return {"text":text,"command":m.group(1) if m else None,"declared_len":int(m.group(2),16) if m else None,"header_len":len(h)}

def entropy(data: bytes):
    if not data: return 0.0
    c=Counter(data); n=len(data)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def yb_records(p: bytes):
    starts=[]; i=0
    while True:
        off=p.find(YB_MAGIC,i)
        if off<0: break
        starts.append(off); i=off+4
    recs=[]
    for idx,off in enumerate(starts):
        nxt=starts[idx+1] if idx+1<len(starts) else len(p)
        rec={"index":idx,"start":off,"end":nxt,"len":nxt-off}
        if off+32<=len(p):
            vals=struct.unpack_from("<IIIIIIII",p,off)
            rec.update({"record_len":vals[3],"type_id":vals[4],"field_len":vals[6]})
        recs.append(rec)
    return recs

def locate_mii_block(p: bytes):
    marker=struct.pack("<I",MII_RAW_LEN); hits=[]
    for off in range(0,len(p)-MII_BLOCK_LEN+1):
        if p[off:off+4]==marker:
            hits.append({"start":off,"end":off+MII_BLOCK_LEN,"score":6 if 0x70<=off<=0x180 else 0})
    if not hits: return None
    hits.sort(key=lambda x:x["score"], reverse=True); return hits[0]

def load_file(path: Path):
    data=path.read_bytes(); h,p=split_cltp(data)
    return {"path":str(path),"data":data,"header":h,"payload":p,"header_info":parse_header(h),"records":yb_records(p),"mii":locate_mii_block(p)}

def algos():
    return {
      "md5": lambda d: hashlib.md5(d).digest(),
      "sha1_first16": lambda d: hashlib.sha1(d).digest()[:16],
      "sha1_last16": lambda d: hashlib.sha1(d).digest()[-16:],
      "sha256_first16": lambda d: hashlib.sha256(d).digest()[:16],
      "sha256_last16": lambda d: hashlib.sha256(d).digest()[-16:],
      "blake2s16": lambda d: hashlib.blake2s(d,digest_size=16).digest(),
      "blake2b16": lambda d: hashlib.blake2b(d,digest_size=16).digest(),
    }

def variants(payload: bytes, start: int, end: int, hash_off: int|None):
    base=payload[start:end]; out={"raw":base}
    if hash_off is not None and start<=hash_off and hash_off+16<=end:
        local=hash_off-start
        out["hash_zeroed"]=base[:local]+b"\0"*16+base[local+16:]
        out["hash_removed"]=base[:local]+base[local+16:]
        out["hash_ff"]=base[:local]+b"\xff"*16+base[local+16:]
    return out

def ranges_for(f, hash_off: int|None):
    p=f["payload"]; rs=[("payload_full",0,len(p))]
    if hash_off is not None:
        rs += [("payload_0_to_hash",0,hash_off),("payload_after_hash",hash_off+16,len(p)),("payload_hash_to_end",hash_off,len(p))]
    for r in f["records"]:
        rs.append((f"record_{r['index']}_full",r["start"],r["end"]))
        if hash_off is not None and r["start"]<=hash_off<r["end"]:
            rs.append((f"record_{r['index']}_after_hash",hash_off+16,r["end"]))
            rs.append((f"record_{r['index']}_before_hash",r["start"],hash_off))
    if f["mii"]:
        rs += [("mii_block",f["mii"]["start"],f["mii"]["end"]),("before_mii_block",0,f["mii"]["start"]),("after_mii_block",f["mii"]["end"],len(p))]
    seen=set(); out=[]
    for name,s,e in rs:
        s=max(0,s); e=min(len(p),e)
        if e<=s or (s,e) in seen: continue
        seen.add((s,e)); out.append((name,s,e))
    return out

def changed_16(files):
    payloads=[f["payload"] for f in files]; min_len=min(map(len,payloads)); wins=[]
    for off in range(0,min_len-15):
        vals=[p[off:off+16] for p in payloads]
        if len(set(vals))<=1: continue
        ent=sum(entropy(v) for v in vals)/len(vals)
        printable=sum(sum(32<=b<=126 for b in v) for v in vals)/(16*len(vals))
        wins.append({"offset":off,"offset_hex":f"0x{off:04x}","score":ent-printable,"entropy_avg":ent,"printable_ratio":printable,"values_hex":[v.hex() for v in vals]})
    wins.sort(key=lambda x:x["score"], reverse=True); return wins

def test(files, hash_off, rname, start, end, vname, aname, afn):
    matches=[]
    for f in files:
        p=f["payload"]
        if hash_off+16>len(p) or end>len(p): return None
        expected=p[hash_off:hash_off+16]
        vs=variants(p,start,end,hash_off)
        if vname not in vs: return None
        d=afn(vs[vname])
        matches.append({"file":f["path"],"expected":expected.hex(),"calc":d.hex(),"direct":d==expected,"reverse":d[::-1]==expected})
    direct=sum(m["direct"] for m in matches); rev=sum(m["reverse"] for m in matches); best=max(direct,rev)
    if best==0: return None
    return {"hash_offset":hash_off,"hash_offset_hex":f"0x{hash_off:04x}","range":rname,"range_start":start,"range_start_hex":f"0x{start:04x}","range_end":end,"range_end_hex":f"0x{end:04x}","variant":vname,"algo":aname,"orientation":"direct" if direct>=rev else "reverse","match_count":best,"file_count":len(files),"all_match":best==len(files),"matches":matches}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("files",nargs="+"); ap.add_argument("--out",default="cltp_hash_out"); ap.add_argument("--hash-offset",type=lambda x:int(x,0)); ap.add_argument("--top-windows",type=int,default=300); args=ap.parse_args()
    if len(args.files)<2: raise SystemExit("Need 2+ valid CLTP files")
    files=[load_file(Path(p)) for p in args.files]; out=Path(args.out); out.mkdir(parents=True,exist_ok=True)
    if args.hash_offset is not None:
        offsets=[args.hash_offset]
    else:
        wins=changed_16(files); offsets=[w["offset"] for w in wins[:args.top_windows]]; (out/"changed_16byte_windows.json").write_text(json.dumps(wins[:1000],indent=2))
    cands=[]
    for hoff in offsets:
        for rname,s,e in ranges_for(files[0], hoff):
            for vname in ["raw","hash_zeroed","hash_removed","hash_ff"]:
                for aname,afn in algos().items():
                    res=test(files,hoff,rname,s,e,vname,aname,afn)
                    if res: cands.append(res)
    cands.sort(key=lambda c:(c["all_match"],c["match_count"],-c["range_start"]), reverse=True)
    (out/"cltp_hash_candidates.json").write_text(json.dumps(cands,indent=2))
    best=cands[0] if cands else None
    if best and best["all_match"]:
        (out/"best_recipe.json").write_text(json.dumps(best,indent=2))
    else:
        (out/"best_recipe.json").write_text(json.dumps({"found":False,"note":"No standard unkeyed digest matched all files. Likely keyed/custom or field-level hash.","best_partial":best},indent=2))
    lines=["CLTP hash cracker report","",*(f"  {f['path']} payload={len(f['payload'])} header={f['header_info']['text']}" for f in files),"", "Best candidate:", json.dumps(best,indent=2)[:4000] if best else "None", "", f"[out] {out}"]
    (out/"report.txt").write_text("\n".join(lines)+"\n"); print((out/"report.txt").read_text())
if __name__=="__main__": main()
