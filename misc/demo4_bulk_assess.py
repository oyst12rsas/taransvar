#!/usr/bin/env python3
"""Build read-only Demo 4 bulk-route candidates from TaraSec's traffic table."""
import argparse, hashlib, ipaddress, json, shutil, socket, subprocess, urllib.request
from datetime import datetime, timezone

EXCLUDED = [ipaddress.ip_network("100.64.0.0/10")]

def eligible(value):
    try: ip = ipaddress.ip_address(value)
    except ValueError: return False
    return ip.is_global and not any(ip in network for network in EXCLUDED)

def parse_rows(lines, limit=20):
    candidates=[]
    for line in lines:
        parts=line.rstrip("\n").split("\t")
        if len(parts) != 6 or not eligible(parts[0]): continue
        try:
            candidates.append({"destination":parts[0],"observations":int(parts[1]),
                "flow_rows":int(parts[2]),"ports":parts[3],
                "first_seen":parts[4],"last_seen":parts[5]})
        except ValueError: continue
    return sorted(candidates,key=lambda row:(-row["observations"],row["destination"]))[:limit]

def policy_text(candidates):
    """Text the policy hash covers; must match bulkCanonical() in demo4BulkLib.php."""
    return json.dumps(candidates,sort_keys=True,separators=(",",":"))

def traffic_rows(database, hours):
    client=shutil.which("mariadb") or shutil.which("mysql")
    if not client: raise RuntimeError("mariadb/mysql client is required")
    sql=("SELECT INET_NTOA(ipTo),COALESCE(SUM(count),0),COUNT(*),"
         "GROUP_CONCAT(DISTINCT portTo ORDER BY portTo SEPARATOR ','),"
         "MIN(created),MAX(COALESCE(lastSeen,created)) FROM traffic "
         "WHERE isLan=b'1' AND created>=NOW()-INTERVAL %d HOUR "
         "GROUP BY ipTo ORDER BY SUM(count) DESC LIMIT 200" % hours)
    result=subprocess.run([client,"--batch","--skip-column-names",database,"-e",sql],
        capture_output=True,text=True,check=True)
    return result.stdout.splitlines()

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--input",help="tab-separated test fixture; default is local traffic table")
    p.add_argument("--database",default="taransvar"); p.add_argument("--hours",type=int,default=24,help="traffic rows are kept 1 day by default")
    p.add_argument("--server-id",default=socket.gethostname()); p.add_argument("--server-name",default=socket.gethostname())
    p.add_argument("--approve",action="store_true",help="mark reviewed; still makes no network change")
    p.add_argument("--limit",type=int,default=20)
    p.add_argument("--submit-url",help="Demo 4 API; this host must be a recently seen TaraSec unit")
    p.add_argument("--vpn-ready",action="store_true"); p.add_argument("--fail-closed-ready",action="store_true")
    p.add_argument("--control-ready",action="store_true")
    a=p.parse_args(); hours=max(1,min(a.hours,24*31)); started=datetime.now(timezone.utc)
    if a.input:
        with open(a.input,encoding="utf-8") as handle: lines=handle.readlines()
    else: lines=traffic_rows(a.database,hours)
    candidates=parse_rows(lines,max(1,min(a.limit,50)))
    policy=policy_text(candidates)
    observed_start=min((x["first_seen"] for x in candidates),default=started.replace(microsecond=0).isoformat())
    observed_end=max((x["last_seen"] for x in candidates),default=datetime.now(timezone.utc).replace(microsecond=0).isoformat())
    output={"schema":"tarasec.demo4.bulk-assessment.v2","source":"traffic_table",
      "server_id":a.server_id,"server_name":a.server_name,
      "observed_start":observed_start,"observed_end":observed_end,
      "flow_count":sum(x["observations"] for x in candidates),"total_bytes":0,
      "ranking_basis":"observation_count_then_recency","candidates":candidates,
      "policy_hash":hashlib.sha256(policy.encode()).hexdigest(),
      "policy_state":"approved" if a.approve else "observed",
      "vpn_ready":a.vpn_ready,"fail_closed_ready":a.fail_closed_ready,"control_ready":a.control_ready}
    print(json.dumps(output,indent=2))
    if a.submit_url:
        request=urllib.request.Request(a.submit_url,data=json.dumps(output).encode(),
            headers={"Content-Type":"application/json"},method="POST")
        with urllib.request.urlopen(request,timeout=20) as response: print(response.read().decode())

if __name__=="__main__": main()
