#!/usr/bin/env python3
# ============================================================
#  THEREAL v3.0 — Network + Port + Vulnerability Scanner
#  Features: Multi-probe, Retry, Confidence Score, CVE Check
# ============================================================
import os, sys, socket, subprocess, ipaddress, json, time, re, ssl
from datetime import datetime
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---------- COLORS ----------
R="\033[91m"; G="\033[92m"; Y="\033[93m"; B="\033[94m"
M="\033[95m"; C="\033[96m"; W="\033[97m"; D="\033[0m"; BOLD="\033[1m"

EYE_LOGO = f"""{C}{BOLD}
                    .-''''''''''-.
                 .-'   .------.   '-.
               .'    .'        '.    '.
              /    .'   {W}◉{C}    {W}◉{C}   '.    \\
             |    /   .--------.   \\    |
             |   |   (  {W}THEREAL{C}  )  |   |
              \\   \\   '--------'   /   /
               '.  '.            .'  .'
                 '-. '----------' .-'
                    '-.________.-'
        {M}{BOLD}T H E R E A L   v3.0{D}
     {Y}Network • Port • Vulnerability • Advisor{D}
        {D}----------------------------------------------------{D}
"""

# ---------- TEMPLATES (lokal, atau load dari JSON) ----------
TEMPLATES = {
    "common": [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,
               1723,3306,3389,5432,5900,6379,8080,8443,27017],
    "web":    [80,443,8080,8443,8000,8888],
    "windows":[135,139,445,3389,5985,5986],
    "db":     [1433,3306,5432,6379,27017,9200],
    "full":   list(range(1,65536)),
}
REMEDIATION = {
    21:"FTP plaintext — ganti SFTP/FTPS.",
    22:"SSH — key auth, disable password.",
    23:"Telnet — matikan, ganti SSH.",
    25:"SMTP — disable open-relay.",
    80:"HTTP — redirect HTTPS, WAF.",
    135:"MSRPC — batasi internal.",
    139:"NetBIOS — disable.",
    445:"SMB — JANGAN ekspos internet!",
    1433:"MSSQL — batasi akses, TLS.",
    3306:"MySQL — bind localhost, TLS.",
    3389:"RDP — VPN + NLA + MFA.",
    5432:"PostgreSQL — pg_hba.conf, TLS.",
    5900:"VNC — tunnel SSH.",
    6379:"Redis — requirepass, localhost.",
    8080:"HTTP alt — batasi akses.",
    27017:"MongoDB — auth, localhost.",
}

# ---------- VULNERABILITY DATABASE (banner fingerprint) ----------
VULN_DB = {
    # (regex banner, severity, title, advice)
    r"OpenSSH_([0-7])\.(\d)": ("HIGH", "OpenSSH < 8 — banyak CVE (user enumeration, Terrapin)",
                               "Update OpenSSH ke >= 9.x, disable root login."),
    r"OpenSSH_8\.[0-8]":      ("MED",  "OpenSSH 8.0-8.8 — ada CVE Terrapin/regreSSHion",
                               "Update ke >= 9.8."),
    r"Apache/2\.[0-3]":       ("HIGH", "Apache 2.0-2.3 — EOL, banyak CVE",
                               "Update Apache ke 2.4.x terbaru."),
    r"Apache/2\.4\.[0-9]:":   ("MED",  "Apache 2.4 lama — cek CVE lokal",
                               "Update ke 2.4.58+."),
    r"nginx/1\.[0-9]\.|nginx/1\.1[0-7]": ("MED", "nginx lama — cek CVE",
                               "Update nginx ke 1.24+."),
    r"Microsoft-IIS/[1-7]":   ("HIGH", "IIS lama — banyak CVE",
                               "Update IIS / Windows Server."),
    r"ProFTPD 1\.[0-3]":      ("HIGH", "ProFTPD lama — CVE-2010-4221 dll",
                               "Update ProFTPD ke 1.3.8+."),
    r"vsftpd 2\.3\.4":        ("CRIT", "vsftpd 2.3.4 — BACKDOOR (CVE-2011-2523)",
                               "GANTI vsftpd segera!"),
    r"Samba [23]\.",          ("HIGH", "Samba lama — CVE-2017-7494 (SambaCry)",
                               "Update Samba ke 4.x."),
    r"MySQL 5\.[0-6]":        ("HIGH", "MySQL 5.0-5.6 — EOL",
                               "Update ke MySQL 8.x / MariaDB 10.x."),
    r"MariaDB 5\.|MariaDB 10\.[0-4]": ("MED", "MariaDB lama",
                               "Update MariaDB."),
    r"Redis server":          ("MED",  "Redis — cek auth & bind",
                               "requirepass + bind 127.0.0.1."),
    r"MongoDB":               ("MED",  "MongoDB — cek auth",
                               "Aktifkan auth, bind localhost."),
    r"Telnet":                ("HIGH", "Telnet plaintext",
                               "Matikan Telnet, ganti SSH."),
    r"220.*ftp.*anonymous":   ("HIGH", "FTP anonymous login aktif",
                               "Disable anonymous FTP."),
}

# ---------- HELPERS ----------
def now(): return datetime.now().strftime("%H:%M:%S")
def log(t,m,c=W): print(f"{D}[{now()}] {c}{t:<8}{D} {m}",flush=True)
def line(c=D): print(f"{c}{'─'*60}{D}")

def clean_host(t):
    t=t.strip()
    if "://" in t: t=urlparse(t).hostname or t
    else: t=t.split("/")[0].split(":")[0]
    return t.strip()

def resolve_target(t):
    t=clean_host(t)
    if not t: return []
    try:
        if "/" in t:
            return [str(ip) for ip in ipaddress.ip_network(t,strict=False).hosts()]
        try: ipaddress.ip_address(t); return [t]
        except ValueError: pass
        return [socket.gethostbyname(t)]
    except Exception as e:
        log("ERR",f"Bad target '{t}': {e}",R); return []

def is_public(ip):
    try: return ipaddress.ip_address(ip).is_global
    except Exception: return False

def confirm_public(ip):
    if not is_public(ip): return True
    print(f"\n{Y}⚠️  TARGET PUBLIK: {ip}{D}")
    a=input(f"{C}   Lanjut? [y/N]: {D}").strip().lower()
    return a=="y"

# ---------- MULTI-PROBE PING (kurangi FN) ----------
def ping_icmp(ip,timeout=1):
    try:
        r=subprocess.run(["ping","-c","1","-W","1",ip],
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                         timeout=timeout+1)
        return r.returncode==0
    except Exception: return False

def ping_tcp(ip,port=80,timeout=1):
    s=socket.socket(); s.settimeout(timeout)
    try:
        if s.connect_ex((ip,port))==0: return True
    except Exception: pass
    finally: s.close()
    return False

def ping_arp(ip):
    """ARP probe — paling akurat di LAN (butuh arp-scan / root)"""
    try:
        out=subprocess.check_output(["arp","-n",ip],
                                     stderr=subprocess.DEVNULL,timeout=2).decode()
        return "no entry" not in out.lower() and ip in out
    except Exception: return False

def host_alive(ip,retries=2):
    """Multi-probe + retry → confidence score"""
    score=0
    ev=[]
    for _ in range(retries):
        if ping_icmp(ip): score+=40; ev.append("ICMP"); break
    for p in (80,443,22,445):
        if ping_tcp(ip,p): score+=40; ev.append(f"TCP:{p}"); break
    if ping_arp(ip): score+=60; ev.append("ARP")
    return score, ev

def rdns(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except Exception: return ""

# ---------- PORT SCAN (multi-probe + retry) ----------
def port_scan(ip,port,timeout=1.0,retries=2):
    for _ in range(retries):
        s=socket.socket(); s.settimeout(timeout)
        try:
            if s.connect_ex((ip,port))==0:
                try:
                    s.settimeout(1.5)
                    ban=s.recv(256).decode(errors="ignore").strip().replace("\n"," ")
                except Exception: ban=""
                return (port,ban)
        except Exception: pass
        finally: s.close()
    return None

def svc(port):
    try: return socket.getservbyport(port)
    except Exception: return "unknown"

def port_scan_host(ip,ports,workers=300,timeout=1.0):
    log("PORT",f"{ip} ({len(ports)} ports)...",Y)
    found=[]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs={ex.submit(port_scan,ip,p,timeout):p for p in ports}
        for f in as_completed(futs):
            r=f.result()
            if r:
                p,ban=r; s=svc(p)
                found.append({"port":p,"service":s,"banner":ban})
                log("OPEN",f"{ip}:{p:5} {s:12} {ban[:50]}",M)
    found.sort(key=lambda x:x["port"])
    return found

# ---------- VULN SCAN ----------
def vuln_scan_port(ip,port,banner):
    """Cocokkan banner ke VULN_DB"""
    hits=[]
    b=banner or ""
    for regex,(sev,title,adv) in VULN_DB.items():
        if re.search(regex,b,re.IGNORECASE):
            hits.append({"port":port,"severity":sev,"title":title,
                         "banner":b[:80],"advice":adv})
    return hits

def tls_check(ip,port):
    """Cek TLS certificate (port 443/8443)"""
    try:
        ctx=ssl.create_default_context()
        ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        with socket.create_connection((ip,port),timeout=3) as sock:
            with ctx.wrap_socket(sock,server_hostname=ip) as ss:
                cert=ss.getpeercert()
                proto=ss.version()
                return {"tls_version":proto,"subject":cert.get("subject",[])}
    except Exception as e:
        return {"error":str(e)}

def vuln_scan_host(ip,open_ports):
    """Vuln scan dari hasil port scan"""
    hits=[]
    for p in open_ports:
        hits.extend(vuln_scan_port(ip,p["port"],p["banner"]))
        if p["port"] in (443,8443):
            tls=tls_check(ip,p["port"])
            if "error" not in tls:
                if tls.get("tls_version") in ("SSLv2","SSLv3","TLSv1","TLSv1.0","TLSv1.1"):
                    hits.append({"port":p["port"],"severity":"MED",
                                 "title":f"TLS lama: {tls['tls_version']}",
                                 "banner":"","advice":"Upgrade ke TLS 1.2+."})
    return hits

def advise(findings):
    out=[]
    for f in findings:
        p=f["port"]
        out.append(f"  • {p} ({f['service']}): "+
                   REMEDIATION.get(p,"Verifikasi perlu-tidak; tutup via firewall."))
    return out

# ---------- SAVE ----------
def save(data):
    os.makedirs("reports",exist_ok=True)
    fn=f"reports/thereal_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(fn,"w") as f: json.dump(data,f,indent=2)
    log("SAVE",f"→ {fn}",G)

def parse_ports(s):
    out=set()
    for part in s.split(","):
        part=part.strip()
        if "-" in part:
            a,b=part.split("-",1); out.update(range(int(a),int(b)+1))
        elif part.isdigit(): out.add(int(part))
    return sorted(out)

def pick_template():
    print(f"\n{BOLD}Templates:{D}")
    keys=list(TEMPLATES.keys())
    for i,k in enumerate(keys,1):
        print(f"  {BOLD}{i}.{D} {k:10} ({len(TEMPLATES[k])} ports)")
    c=input(f"\n{C}Template (default=common): {D}").strip() or "common"
    if c in TEMPLATES: return c,TEMPLATES[c]
    if c.isdigit() and 1<=int(c)<=len(keys):
        k=keys[int(c)-1]; return k,TEMPLATES[k]
    return "common",TEMPLATES["common"]

# ---------- SCAN FLOWS ----------
def scan_pipeline(targets, mode, tpl_name, ports, do_vuln):
    """Pipeline lengkap: net → port → vuln"""
    res={"mode":mode,"template":tpl_name,
         "timestamp":datetime.now().isoformat(),"hosts":[]}

    # NET SCAN
    if mode in ("net","full"):
        log("NET",f"Scanning {len(targets)} host(s)...",Y)
        active=[]
        with ThreadPoolExecutor(max_workers=200) as ex:
            futs={ex.submit(host_alive,ip):ip for ip in targets}
            for f in as_completed(futs):
                ip=futs[f]; score,ev=f.result()
                if score>=40:
                    active.append(ip)
                    log("ALIVE",f"{ip:15} score={score:3}% {'+'.join(ev)}",G)
        log("NET",f"Active: {len(active)}/{len(targets)}",C)
    else:
        active=targets

    # PORT SCAN + VULN
    for ip in active:
        host_res={"ip":ip,"hostname":rdns(ip),"open_ports":[],
                  "vulns":[],"advice":[]}
        if mode in ("port","full","vuln"):
            findings=port_scan_host(ip,ports)
            host_res["open_ports"]=findings
            if findings:
                host_res["advice"]=advise(findings)
                print(f"\n{Y}Advice for {ip}:{D}")
                for l in host_res["advice"]: print(l)

            if do_vuln and findings:
                log("VULN",f"Vulnerability check {ip}...",R)
                hits=vuln_scan_host(ip,findings)
                host_res["vulns"]=hits
                for v in hits:
                    sev=v["severity"]
                    col={"CRIT":R,"HIGH":R,"MED":Y,"LOW":C}.get(sev,W)
                    log(sev.upper(),f"{ip}:{v['port']} — {v['title']}",col)
                    print(f"    {D}→ {v['advice']}")
        res["hosts"].append(host_res)
    return res

# ---------- SINGLE ----------
def single_scan():
    line(); print(f"{BOLD}SINGLE SCAN{D}"); line()
    t=input(f"{C}Target (IP/URL/CIDR): {D}").strip()
    targets=resolve_target(t)
    if not targets:
        input(f"\n{Y}ENTER...{D}"); return

    mode=input(f"{C}Mode [net/port/vuln/full] (default=full): {D}").strip().lower() or "full"
    tpl_name,ports="common",TEMPLATES["common"]
    if mode in ("port","full","vuln"):
        tpl_name,ports=pick_template()

    do_vuln = mode in ("vuln","full")

    if len(targets)==1 and mode!="net":
        if not confirm_public(targets[0]):
            log("SKIP","Dibatalkan.",Y)
            input(f"\n{Y}ENTER...{D}"); return

    res=scan_pipeline(targets,mode,tpl_name,ports,do_vuln)
    res["target"]=t
    save(res)
    input(f"\n{G}✓ Done. ENTER...{D}")

# ---------- MASS ----------
def mass_scan():
    line(); print(f"{BOLD}MASS SCAN{D}"); line()
    path=input(f"{C}Target file: {D}").strip()
    if not os.path.isfile(path):
        log("ERR","File not found.",R); input(f"\n{Y}ENTER...{D}"); return

    mode=input(f"{C}Mode [net/port/vuln/full] (default=port): {D}").strip().lower() or "port"
    tpl_name,ports="common",TEMPLATES["common"]
    if mode in ("port","full","vuln"):
        tpl_name,ports=pick_template()
    do_vuln=mode in ("vuln","full")

    raw=[l.strip() for l in open(path) if l.strip() and not l.startswith("#")]
    targets=[]
    for t in raw: targets.extend(resolve_target(t))
    if not targets:
        log("ERR","No valid targets.",R); input(f"\n{Y}ENTER...{D}"); return

    log("MASS",f"Total targets: {len(targets)}",Y)
    pubs=[ip for ip in targets if is_public(ip)]
    if pubs and mode!="net":
        print(f"\n{Y}⚠️  {len(pubs)} target publik.{D}")
        a=input(f"{C}Lanjut? [y/N]: {D}").strip().lower()
        if a!="y":
            log("SKIP","Dibatalkan.",Y); input(f"\n{Y}ENTER...{D}"); return

    res=scan_pipeline(targets,mode,tpl_name,ports,do_vuln)
    res["file"]=path
    save(res)
    input(f"\n{G}✓ Done. ENTER...{D}")

# ---------- MENU LOOP ----------
def menu():
    while True:
        os.system("clear" if os.name!="nt" else "cls")
        print(EYE_LOGO)
        print(f"{BOLD}1.{D} Single Scan   (net/port/vuln/full)")
        print(f"{BOLD}2.{D} Mass Scan     (dari file)")
        print(f"{BOLD}3.{D} Templates     (lihat semua)")
        print(f"{BOLD}4.{D} Exit\n")
        c=input(f"{C}Choose [1-4]: {D}").strip()
        if c=="1": single_scan()
        elif c=="2": mass_scan()
        elif c=="3": show_templates()
        elif c in ("4","0","q"):
            print(f"\n{G}👁  Goodbye.{D}\n"); sys.exit(0)
        else:
            log("ERR","Pilihan tidak valid",R); time.sleep(1)

def show_templates():
    line(); print(f"{BOLD}TEMPLATES{D}"); line()
    for k,v in TEMPLATES.items():
        print(f"{BOLD}{k:10}{D} ({len(v):5}) → {v[:8]}{'...' if len(v)>8 else ''}")
    input(f"\n{C}ENTER...{D}")

# ---------- ENTRY ----------
if __name__=="__main__":
    try: menu()
    except KeyboardInterrupt:
        print(f"\n{Y}Interrupted.{D}\n"); sys.exit(0)
