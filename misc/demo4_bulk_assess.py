#!/usr/bin/env python3
"""Read-only Demo 4 flow assessment. It never changes routes or firewall state."""
import argparse, hashlib, ipaddress, json, re, subprocess
from collections import defaultdict
from datetime import datetime, timezone

FLOW_RE = re.compile(r"(?:dst|destination)=([^ ]+).*?(?:bytes|orig-bytes)=(\d+)")
EXCLUDED = [ipaddress.ip_network("100.64.0.0/10")]

def eligible(value):
    try: ip=ipaddress.ip_address(value)
    except ValueError: return False
    return ip.is_global and not any(ip in network for network in EXCLUDED)

def assess(lines, limit=20):
    totals=defaultdict(lambda: {"bytes":0,"flows":0})
    for line in lines:
        match=FLOW_RE.search(line)
        if not match or not eligible(match.group(1)): continue
        row=totals[match.group(1)]; row["bytes"]+=int(match.group(2)); row["flows"]+=1
    ranked=sorted(({"destination":k,**v} for k,v in totals.items()),key=lambda r:(-r["bytes"],r["destination"]))[:limit]
    return ranked

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--input",help="fixture/log file; omit to read conntrack")
    p.add_argument("--server-id",required=True); p.add_argument("--server-name",required=True)
    p.add_argument("--approve",action="store_true",help="mark reviewed; still makes no network change")
    p.add_argument("--limit",type=int,default=20)
    a=p.parse_args()
    started=datetime.now(timezone.utc)
    if a.input:
        with open(a.input,encoding="utf-8") as handle: lines=handle.readlines()
    else:
        result=subprocess.run(["conntrack","-L","-o","extended"],capture_output=True,text=True,check=True)
        lines=result.stdout.splitlines()
    candidates=assess(lines,max(1,min(a.limit,50)))
    policy=json.dumps(candidates,sort_keys=True,separators=(",",":"))
    output={"schema":"tarasec.demo4.bulk-assessment.v1","server_id":a.server_id,
      "server_name":a.server_name,"observed_start":started.isoformat(),
      "observed_end":datetime.now(timezone.utc).isoformat(),"flow_count":sum(x["flows"] for x in candidates),
      "total_bytes":sum(x["bytes"] for x in candidates),"candidates":candidates,
      "policy_hash":hashlib.sha256(policy.encode()).hexdigest(),
      "policy_state":"approved" if a.approve else "observed"}
    print(json.dumps(output,indent=2))
if __name__=="__main__": main()
