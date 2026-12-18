#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ARPGuard - détecteur d'usurpation ARP (ARP spoofing / homme du milieu)

Bibliothèque standard uniquement (aucune installation, aucun internet).
Fonctionne sous Linux, Windows et macOS (lecture de `arp -a`, repli sur `ip neigh`).

Sous-commandes :
  learn     Apprentissage : construit la table de référence IP -> MAC (réseau SAIN uniquement)
  monitor   Surveillance : lit la table ARP toutes les 2 s et lève des alertes
  protect   Contre-mesure : génère (et sur demande applique) des entrées ARP statiques
  verify    Vérifie l'intégrité du journal chaîné (SHA-256)

Ne l'utiliser que sur le réseau isolé du labo du groupe.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, asdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IS_WIN = platform.system() == "Windows"
if IS_WIN:
    os.system("")  # active les couleurs ANSI dans la console Windows

# ----------------------------------------------------------------------------
# 1. Lecture et analyse de la table ARP
# ----------------------------------------------------------------------------
RE_MAC = r"[0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5}"
RE_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
# Linux/macOS "arp -a" : ? (10.0.0.1) at aa:bb:.. [ether] on eth0   |  Windows : 10.0.0.1  aa-bb-..  dynamique
RE_ARP = re.compile(r"(" + RE_IP + r")\)?\s+(?:at\s+)?(" + RE_MAC + r")")
# Linux "ip neigh" : 10.0.0.1 dev eth0 lladdr aa:bb:.. REACHABLE
RE_NEIGH = re.compile(r"^(" + RE_IP + r")\s+dev\s+(\S+)\s+lladdr\s+(" + RE_MAC + r")")
RE_IFACE = re.compile(r"\b(?:on|dev)\s+(\S+)")
RE_WIN_IF = re.compile(r"(?:Interface|Interface\s*:)\s*:?\s*(" + RE_IP + r")\s+---\s+0x([0-9a-fA-F]+)")


@dataclass
class Entry:
    mac: str
    iface: str = ""


def normalize_mac(mac):
    """aa-bb-c-d... -> aa:bb:0c:0d:..  (minuscules, 2 chiffres par octet)"""
    return ":".join(p.zfill(2) for p in re.split(r"[:-]", mac.strip())).lower()


def ip_key(ip):
    return tuple(int(x) for x in ip.split("."))


def ignorable(ip, mac):
    """Ignore diffusion, multicast et entrées vides (bruit normal)."""
    first = int(ip.split(".")[0])
    if 224 <= first <= 239 or ip.endswith(".255") or ip == "255.255.255.255":
        return True
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return True
    return bool(int(mac[:2], 16) & 1)  # bit multicast


def parse_arp(text):
    """Transforme la sortie texte de arp -a / ip neigh en dict {ip: Entry}."""
    table, win_iface = {}, ""
    for line in text.splitlines():
        m = RE_WIN_IF.search(line)
        if m:
            win_iface = str(int(m.group(2), 16))
            continue
        m = RE_NEIGH.match(line.strip())
        if m:
            ip, iface, mac = m.group(1), m.group(2), normalize_mac(m.group(3))
        else:
            m = RE_ARP.search(line)
            if not m:
                continue
            ip, mac = m.group(1), normalize_mac(m.group(2))
            im = RE_IFACE.search(line)
            iface = im.group(1) if im else win_iface
        if not ignorable(ip, mac):
            table[ip] = Entry(mac, iface)
    return table


def _run(cmd):
    """Exécute une commande et décode la sortie (la console Windows française utilise cp850, pas UTF-8)."""
    try:
        raw = subprocess.run(cmd, capture_output=True, timeout=5).stdout or b""
    except (OSError, subprocess.SubprocessError):
        return ""
    for enc in ("utf-8", "cp850"):  # cp850 décode tous les octets : jamais d'erreur
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def read_arp_table():
    table = parse_arp(_run(["arp", "-a"]))
    if not table and not IS_WIN:
        table = parse_arp(_run(["ip", "neigh"]))
    return table


def find_gateway():
    """Passerelle par défaut (None si introuvable : utiliser --gateway)."""
    if IS_WIN:
        out = _run(["route", "print", "-4", "0.0.0.0"])
        m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(" + RE_IP + r")", out)
    else:
        out = _run(["ip", "route", "show", "default"])
        m = re.search(r"default via (" + RE_IP + r")", out)
        if not m:
            m = re.search(r"default\s+(" + RE_IP + r")", _run(["netstat", "-rn"]))
    return m.group(1) if m else None


# ----------------------------------------------------------------------------
# 2. Moteur de détection
# ----------------------------------------------------------------------------
LEVELS = ["INFO", "WARN", "HIGH", "CRITICAL"]


@dataclass
class Alert:
    ts: str
    level: str
    kind: str      # MAC_CHANGE | DUPLICATE_MAC | FLAPPING | NEW_HOST | RESOLVED
    ip: str
    mac: str
    old_mac: str
    suspect: str
    message: str


class Detector:
    """
    Règles :
      MAC_CHANGE    la MAC d'une IP connue change (CRITICAL si c'est la passerelle)
      DUPLICATE_MAC une même MAC est associée à plusieurs IP (signature classique de arpspoof)
      FLAPPING      la MAC d'une IP change au moins 3 fois en 60 s (attaque en cours)
      NEW_HOST      IP absente de la référence (information)
      RESOLVED      une anomalie a disparu depuis 3 relevés
    """
    RESOLVE_AFTER = 3
    FLAP_COUNT, FLAP_WINDOW = 3, 60

    def __init__(self, known=None, gateway=None, learning=False, allow_macs=()):
        self.known = dict(known or {})
        self.gateway = gateway
        self.learning = learning
        self.allow_macs = {normalize_mac(m) for m in allow_macs}
        self.active = {}   # clé -> {"ips": [...], "miss": n}
        self.changes = {}  # ip -> [timestamps]

    def flagged_ips(self):
        out = set()
        for key, v in self.active.items():
            if key[0] in ("MAC_CHANGE", "DUPLICATE_MAC", "FLAPPING") and v["miss"] == 0:
                out.update(v["ips"])
        return out

    def analyse(self, table, now=None):
        now = time.time() if now is None else now
        ts = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
        alerts, current = [], {}
        by_mac = {}
        for ip, e in table.items():
            by_mac.setdefault(e.mac, []).append(ip)

        for ip in sorted(table, key=ip_key):
            mac = table[ip].mac
            ref = self.known.get(ip)
            if ref is None:
                self.known[ip] = mac
                if self.learning:
                    continue
                key = ("NEW_HOST", ip, mac)
                current[key] = [ip]
                if key not in self.active:
                    alerts.append(Alert(ts, "INFO", "NEW_HOST", ip, mac, "", "",
                                        f"Nouvel équipement hors référence : {ip} ({mac})"))
            elif ref != mac:
                if self.learning:
                    self.known[ip] = mac
                    continue
                key = ("MAC_CHANGE", ip, mac)
                is_gw = ip == self.gateway
                others = [o for o in by_mac[mac] if o != ip]
                suspect = others[0] if others else ""
                current[key] = [ip] + others
                reappeared = key in self.active and self.active[key]["miss"] > 0
                if key not in self.active or reappeared:
                    lst = [t for t in self.changes.get(ip, []) if now - t <= self.FLAP_WINDOW] + [now]
                    self.changes[ip] = lst
                    if key not in self.active:
                        what = "de la PASSERELLE" if is_gw else "de l'hôte"
                        msg = f"MAC {what} {ip} modifiée : {ref} -> {mac}."
                        if is_gw:
                            msg += " Interception du trafic probable (homme du milieu)."
                        if suspect:
                            msg += f" Suspect : l'équipement {suspect} possède cette même MAC."
                        alerts.append(Alert(ts, "CRITICAL" if is_gw else "HIGH", "MAC_CHANGE",
                                            ip, mac, ref, suspect, msg))
                    fkey = ("FLAPPING", ip, "")
                    if len(lst) >= self.FLAP_COUNT and fkey not in self.active:
                        current[fkey] = [ip]
                        alerts.append(Alert(ts, "CRITICAL", "FLAPPING", ip, mac, ref, suspect,
                                            f"{ip} change de MAC {len(lst)} fois en {self.FLAP_WINDOW} s : "
                                            f"attaque ARP en cours (l'attaquant et l'hôte légitime se disputent l'entrée)."))
                fk = ("FLAPPING", ip, "")
                if fk in self.active:
                    current[fk] = [ip]

        for mac, ips in by_mac.items():
            if len(ips) > 1 and mac not in self.allow_macs and not self.learning:
                ips = sorted(ips, key=ip_key)
                key = ("DUPLICATE_MAC", mac, tuple(ips))
                current[key] = ips
                if key not in self.active:
                    gw = self.gateway in ips
                    msg = (f"La MAC {mac} est associée à {len(ips)} adresses IP ({', '.join(ips)}) : "
                           f"signature typique d'une usurpation ARP.")
                    if gw:
                        msg += " La passerelle est concernée."
                    alerts.append(Alert(ts, "CRITICAL" if gw else "HIGH", "DUPLICATE_MAC",
                                        ips[0], mac, "", "", msg))

        # mise à jour de l'état et résolution (après 3 relevés propres)
        for key, ips in current.items():
            self.active[key] = {"ips": ips, "miss": 0}
        for key in list(self.active):
            if key in current:
                continue
            self.active[key]["miss"] += 1
            if self.active[key]["miss"] >= self.RESOLVE_AFTER:
                if key[0] in ("MAC_CHANGE", "DUPLICATE_MAC"):
                    alerts.append(Alert(ts, "INFO", "RESOLVED", self.active[key]["ips"][0], "", "", "",
                                        f"Retour à la normale pour {key[0]} ({', '.join(self.active[key]['ips'])})"))
                del self.active[key]
        return alerts


# ----------------------------------------------------------------------------
# 3. Journal horodaté et chaîné (SHA-256) : toute modification est détectable
# ----------------------------------------------------------------------------
class Journal:
    def __init__(self, path):
        self.path = path
        self.prev = self._last_hash()

    def _last_hash(self):
        last = "0" * 64
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = json.loads(line)["hash"]
        return last

    @staticmethod
    def _digest(prev, record):
        return hashlib.sha256((prev + json.dumps(record, sort_keys=True, ensure_ascii=False)).encode()).hexdigest()

    def write(self, alert):
        record = asdict(alert)
        h = self._digest(self.prev, record)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"record": record, "prev": self.prev, "hash": h}, ensure_ascii=False) + "\n")
        self.prev = h

    @staticmethod
    def verify(path):
        """Retourne (ok, nb_lignes, numéro_de_ligne_fautive)."""
        prev, n = "0" * 64, 0
        with open(path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                d = json.loads(line)
                if d["prev"] != prev or Journal._digest(prev, d["record"]) != d["hash"]:
                    return False, n, n
                prev = d["hash"]
        return True, n, None


# ----------------------------------------------------------------------------
# 4. Affichage console + interface web locale (sans CDN)
# ----------------------------------------------------------------------------
COL = {"INFO": "\033[36m", "WARN": "\033[33m", "HIGH": "\033[91m", "CRITICAL": "\033[97;41m",
       "OK": "\033[32m", "DIM": "\033[90m"}
RST = "\033[0m"


def show(alert, bell=False):
    c = COL.get(alert.level, "")
    print(f"{COL['DIM']}{alert.ts}{RST} {c} {alert.level:<8}{RST} [{alert.kind}] {alert.message}")
    if bell and alert.level in ("HIGH", "CRITICAL"):
        print("\a", end="")


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {"mode": "monitor", "gateway": "", "table": {}, "flagged": [], "alerts": [],
                     "updated": "", "cycles": 0}

    def update(self, **kw):
        with self.lock:
            self.data.update(kw)

    def add_alerts(self, alerts):
        with self.lock:
            self.data["alerts"] = (self.data["alerts"] + [asdict(a) for a in alerts])[-200:]

    def dump(self):
        with self.lock:
            return json.dumps(self.data)


PAGE = """<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>ARPGuard</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
:root{--bg:#0e1116;--card:#161b22;--tx:#e6edf3;--mut:#8b949e;--ok:#2ea043;--bad:#f85149;--warn:#d29922;--inf:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.5 system-ui,Segoe UI,sans-serif}
header{padding:18px 24px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #30363d}
h1{margin:0;font-size:20px;letter-spacing:.5px}small{color:var(--mut)}
#banner{margin:20px 24px;padding:18px 22px;border-radius:12px;font-size:20px;font-weight:700}
.ok{background:rgba(46,160,67,.15);border:1px solid var(--ok);color:var(--ok)}
.bad{background:rgba(248,81,73,.15);border:1px solid var(--bad);color:var(--bad);animation:p 1s infinite}
@keyframes p{50%{box-shadow:0 0 18px var(--bad)}}
main{display:grid;grid-template-columns:1fr 1.4fr;gap:20px;padding:0 24px 24px}
@media(max-width:900px){main{grid-template-columns:1fr}}
section{background:var(--card);border:1px solid #30363d;border-radius:12px;padding:16px;overflow-x:auto}
h2{margin:0 0 10px;font-size:15px;color:var(--mut);text-transform:uppercase;letter-spacing:1px}
table{width:100%;border-collapse:collapse;font-family:ui-monospace,Consolas,monospace;font-size:13px}
td,th{padding:6px 8px;text-align:left;border-bottom:1px solid #21262d}tr.f td{background:rgba(248,81,73,.18);color:#ffb3ad}
.gw{color:var(--warn)}.lv{padding:1px 8px;border-radius:10px;font-size:11px;font-weight:700}
.INFO{background:#1f3b5c}.WARN{background:#5c4a1f}.HIGH{background:#7a2a26}.CRITICAL{background:var(--bad);color:#fff}
#al div{padding:7px 0;border-bottom:1px solid #21262d;font-size:13px}#al time{color:var(--mut);margin-right:8px}
</style></head><body>
<header><h1>🛡️ ARPGuard <small>détection d'usurpation ARP</small></h1><small id="meta"></small></header>
<div id="banner" class="ok">…</div>
<main><section><h2>Table ARP en direct</h2><table id="t"></table></section>
<section><h2>Journal des alertes</h2><div id="al"></div></section></main>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function tick(){try{const d=await (await fetch('/api/state')).json();
const bad=d.flagged.length>0;$('#banner').className=bad?'bad':'ok';
$('#banner').textContent=bad?'⚠ ATTAQUE ARP SUSPECTÉE — '+d.flagged.join(', '):'✔ Aucune anomalie : table ARP conforme à la référence';
$('#meta').textContent='passerelle '+(d.gateway||'?')+' · relevé n°'+d.cycles+' · '+d.updated;
$('#t').innerHTML='<tr><th>IP</th><th>MAC</th><th>Interface</th></tr>'+Object.keys(d.table).sort((a,b)=>a.split('.').map(Number).reduce((x,y)=>x*256+y)-b.split('.').map(Number).reduce((x,y)=>x*256+y))
.map(ip=>`<tr class="${d.flagged.includes(ip)?'f':''}"><td class="${ip==d.gateway?'gw':''}">${esc(ip)}${ip==d.gateway?' (passerelle)':''}</td><td>${esc(d.table[ip].mac)}</td><td>${esc(d.table[ip].iface||'')}</td></tr>`).join('');
$('#al').innerHTML=d.alerts.slice().reverse().map(a=>`<div><time>${esc(a.ts)}</time><span class="lv ${a.level}">${a.level}</span> ${esc(a.message)}</div>`).join('')||'<small>Aucune alerte.</small>';
}catch(e){$('#banner').className='bad';$('#banner').textContent='Connexion au détecteur perdue'}}
tick();setInterval(tick,1500);
</script></body></html>"""


def start_web(state, port):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/api/state"):
                body, ctype = state.dump().encode(), "application/json"
            else:
                body, ctype = PAGE.encode(), "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = None
    for p in range(port, port + 30):  # si le port est occupé ou réservé (Windows : erreur 10013), on essaie le suivant
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", p), H)  # local uniquement
            break
        except OSError:
            continue
    if srv is None:
        return None, port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, p


# ----------------------------------------------------------------------------
# 5. Commandes
# ----------------------------------------------------------------------------
def load_replay(path):
    with open(path, encoding="utf-8") as f:
        snaps = json.load(f)
    return [{ip: Entry(normalize_mac(m), "eth0") for ip, m in s.items()} for s in snaps]


def cmd_learn(a):
    gw = a.gateway or find_gateway()
    det = Detector(gateway=gw, learning=True)
    snaps = load_replay(a.replay) if a.replay else None
    print(f"{COL['OK']}Apprentissage pendant {a.duration} s{RST} (passerelle : {gw or 'inconnue'}). "
          f"À faire UNIQUEMENT sur un réseau sain. Générez du trafic (ping vers les machines du labo).")
    end, i = time.time() + a.duration, 0
    while (i < len(snaps)) if snaps else time.time() < end:
        table = snaps[i] if snaps else read_arp_table()
        det.analyse(table, now=time.time())
        i += 1
        print(f"\r  {len(det.known)} équipement(s) appris", end="", flush=True)
        if not snaps:
            time.sleep(a.interval)
    print()
    if gw and gw not in det.known:
        print(f"{COL['WARN']}Attention : la passerelle {gw} n'est pas dans la table ARP. "
              f"Faites un ping vers elle puis relancez l'apprentissage.{RST}")
    with open(a.baseline, "w", encoding="utf-8") as f:
        json.dump({"created": datetime.now().isoformat(timespec="seconds"), "gateway": gw,
                   "hosts": det.known}, f, indent=2)
    print(f"Référence enregistrée dans {a.baseline} :")
    for ip in sorted(det.known, key=ip_key):
        print(f"  {ip:<16} {det.known[ip]}{'   <- passerelle' if ip == gw else ''}")


def cmd_monitor(a):
    if not os.path.exists(a.baseline):
        sys.exit(f"Référence introuvable ({a.baseline}). Lancez d'abord :  python3 arpguard.py learn")
    with open(a.baseline, encoding="utf-8") as f:
        base = json.load(f)
    gw = a.gateway or base.get("gateway") or find_gateway()
    det = Detector(base["hosts"], gw, allow_macs=a.allow_mac)
    journal = Journal(a.journal)
    state = State()
    state.update(gateway=gw or "")
    if a.web:
        srv, real_port = start_web(state, a.web)
        if srv:
            print(f"Interface web : http://127.0.0.1:{real_port}")
        else:
            print("Interface web indisponible (aucun port libre) : la surveillance continue en console.")
            a.web = None
    snaps = load_replay(a.replay) if a.replay else None
    print(f"{COL['OK']}Surveillance active{RST} · passerelle {gw or '?'} · {len(base['hosts'])} hôtes de référence · "
          f"relevé toutes les {a.interval} s · Ctrl+C pour arrêter")
    i, fake_now = 0, time.time()
    try:
        while True:
            if snaps:
                if i >= len(snaps):
                    break
                table, now = snaps[i], fake_now + i * 2
            else:
                table, now = read_arp_table(), time.time()
            alerts = det.analyse(table, now)
            for al in alerts:
                show(al, a.bell)
                journal.write(al)
            i += 1
            state.add_alerts(alerts)
            state.update(table={k: asdict(v) for k, v in table.items()}, flagged=sorted(det.flagged_ips(), key=ip_key),
                         updated=datetime.now().strftime("%H:%M:%S"), cycles=i)
            time.sleep(a.interval if not snaps else a.replay_delay)
    except KeyboardInterrupt:
        pass
    print(f"\nArrêt. Journal : {a.journal} (vérification : python3 arpguard.py verify)")
    if snaps and a.web:
        print("Replay terminé ; l'interface web reste active 60 s...")
        time.sleep(60)


def cmd_verify(a):
    ok, n, bad = Journal.verify(a.journal)
    if ok:
        print(f"{COL['OK']}Journal intègre{RST} ({n} lignes, chaîne SHA-256 valide).")
    else:
        print(f"{COL['CRITICAL']} JOURNAL ALTÉRÉ {RST} : rupture de la chaîne à la ligne {bad}.")
        sys.exit(1)


def cmd_protect(a):
    with open(a.baseline, encoding="utf-8") as f:
        base = json.load(f)
    gw = a.gateway or base.get("gateway")
    live = read_arp_table()
    targets = base["hosts"] if a.all else {gw: base["hosts"].get(gw)}
    if not gw or not base["hosts"].get(gw):
        sys.exit("Passerelle absente de la référence : refaites 'learn' (ou utilisez --gateway).")
    cmds, undo = [], []
    for ip, mac in sorted(targets.items(), key=lambda kv: ip_key(kv[0])):
        iface = a.iface or (live[ip].iface if ip in live else "") or ("Ethernet" if IS_WIN else "eth0")
        if IS_WIN:
            m = mac.replace(":", "-")
            cmds.append(f'netsh interface ipv4 add neighbors "{iface}" {ip} {m}')
            undo.append(f'netsh interface ipv4 delete neighbors "{iface}" {ip}')
        else:
            cmds.append(f"sudo ip neigh replace {ip} lladdr {mac} dev {iface} nud permanent")
            undo.append(f"sudo ip neigh del {ip} dev {iface}")
    print("Entrées ARP statiques à poser sur la machine à protéger :")
    for c in cmds:
        print("  " + c)
    print("Pour annuler :")
    for c in undo:
        print("  " + c)
    if not a.apply:
        print(f"\n{COL['DIM']}(rien n'a été exécuté ; ajoutez --apply pour appliquer){RST}")
        return
    bad = [ip for ip in targets if ip in live and live[ip].mac != targets[ip]]
    if bad:
        sys.exit(f"{COL['CRITICAL']} REFUS {RST} La table ARP actuelle diverge de la référence pour {', '.join(bad)} : "
                 f"attaque possible en cours. Nettoyez d'abord le cache (ip neigh flush all) puis relancez.")
    if input("Appliquer ces commandes ? [o/N] ").lower() != "o":
        return
    for c in cmds:
        print(">", c)
        if IS_WIN:
            subprocess.run(c, shell=True)
        else:
            parts = shlex.split(c)
            if os.geteuid() == 0:
                parts = parts[1:]  # déjà root : on retire sudo
            subprocess.run(parts)


def main():
    p = argparse.ArgumentParser(prog="arpguard", description="Détecteur d'usurpation ARP (labo isolé uniquement).")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--baseline", default="baseline.json", help="fichier de référence IP->MAC")
        sp.add_argument("--gateway", help="IP de la passerelle (sinon détectée)")
        sp.add_argument("--interval", type=float, default=2.0, help="secondes entre deux relevés")
        sp.add_argument("--replay", help="rejoue un scénario JSON (démo/test sans réseau)")

    s = sub.add_parser("learn", help="apprendre la table de référence")
    common(s)
    s.add_argument("--duration", type=int, default=30)
    s.set_defaults(f=cmd_learn)

    s = sub.add_parser("monitor", help="surveiller")
    common(s)
    s.add_argument("--journal", default="arpguard_journal.jsonl")
    s.add_argument("--web", type=int, metavar="PORT", help="tableau de bord sur 127.0.0.1:PORT")
    s.add_argument("--bell", action="store_true", help="bip sonore sur alerte grave")
    s.add_argument("--allow-mac", action="append", default=[], help="MAC autorisée à avoir plusieurs IP")
    s.add_argument("--replay-delay", type=float, default=1.0, help="pause entre relevés en mode replay")
    s.set_defaults(f=cmd_monitor)

    s = sub.add_parser("protect", help="contre-mesure : ARP statique")
    s.add_argument("--baseline", default="baseline.json")
    s.add_argument("--gateway")
    s.add_argument("--iface")
    s.add_argument("--all", action="store_true", help="tous les hôtes de la référence (défaut : passerelle seule)")
    s.add_argument("--apply", action="store_true", help="exécuter réellement (sinon affichage seul)")
    s.set_defaults(f=cmd_protect)

    s = sub.add_parser("verify", help="vérifier l'intégrité du journal")
    s.add_argument("--journal", default="arpguard_journal.jsonl")
    s.set_defaults(f=cmd_verify)

    a = p.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
