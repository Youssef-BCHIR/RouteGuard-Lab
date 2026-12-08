import subprocess, glob, os, json, sys, collections
T=r"C:\Program Files\Wireshark\tshark.exe"
def rows(f, flt, fields):
    if not os.path.exists(f) or os.path.getsize(f)==0: return None
    a=[T,"-r",f,"-Y",flt,"-T","fields","-E","separator=|"]+sum([["-e",x] for x in fields],[])
    out=subprocess.run(a,capture_output=True,text=True).stdout.strip()
    return [l.split("|") for l in out.splitlines() if l]
res={}
for js in sorted(glob.glob("results/T*-2026*.json")):
    rid=os.path.basename(js)[:-5]
    if rid.endswith(("probes","resources")): continue
    base=f"captures/{rid}"
    if not os.path.exists(base+"-attacker.pcap"): continue
    r={}
    up=["ip.src","ip.dst","bgp.nlri_prefix","bgp.prefix_length","bgp.withdrawn_prefix","bgp.ext_com.type","bgp.ext_com.stype_ntr_opaque"]
    for link in ["attacker","ibgp","client"]:
        x=rows(f"{base}-{link}.pcap","bgp.type==2",up+["frame.time_relative"])
        if x is None: r[link]=None; continue
        ann25=[z for z in x if "198.51.100.0" in z[2] and "25" in z[3].split(",")]
        wd25=[z for z in x if "198.51.100.0" in z[4]]
        ovs=[z for z in ann25 if "0x43" in z[5]]
        r[link]={"updates":len(x),"announce_25":len(ann25),"withdraw_any_25":len(wd25),"announce_25_with_ovs":len(ovs)}
    x=rows(f"{base}-client.pcap","icmp.type==8",["ip.src"]); r["client_icmp_req"]=len(x) if x is not None else None
    x=rows(f"{base}-rtr.pcap","rpkirtr",["rpki-rtr.pdu_type"]); r["rtr_pdus"]=collections.Counter(z[0] for z in x) if x is not None else None
    res[rid]=r
    print(rid, json.dumps(r, default=dict))
json.dump(res, open(sys.argv[1],"w"), indent=1, default=dict)
