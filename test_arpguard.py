import json, os, tempfile, unittest
from arpguard import Detector, Entry, Journal, parse_arp, normalize_mac

GW, V, ATT = "10.10.10.1", "10.10.10.10", "10.10.10.66"
mGW, mV, mATT = "08:00:27:aa:00:01", "08:00:27:bb:00:10", "08:00:27:cc:00:66"
BASE = {GW: mGW, V: mV, ATT: mATT}
T = lambda d: {ip: Entry(m, "eth0") for ip, m in d.items()}
kinds = lambda al: [a.kind for a in al]

class Parsing(unittest.TestCase):
    def test_linux(self):
        t = parse_arp("? (10.10.10.1) at 08:00:27:AA:00:01 [ether] on eth0\n? (10.10.10.9) at <incomplete> on eth0\n")
        self.assertEqual(t["10.10.10.1"].mac, mGW); self.assertEqual(t["10.10.10.1"].iface, "eth0"); self.assertEqual(len(t), 1)
    def test_windows(self):
        t = parse_arp("Interface : 10.10.10.10 --- 0x5\n  10.10.10.1   08-00-27-aa-00-01   dynamique\n  224.0.0.22  01-00-5e-00-00-16 statique\n  10.10.10.255 ff-ff-ff-ff-ff-ff statique\n")
        self.assertEqual(list(t), ["10.10.10.1"]); self.assertEqual(t["10.10.10.1"].iface, "5")
    def test_ip_neigh(self):
        t = parse_arp("10.10.10.1 dev enp0s3 lladdr 08:00:27:aa:00:01 REACHABLE\n10.10.10.7 dev enp0s3  FAILED\n")
        self.assertEqual(t["10.10.10.1"].iface, "enp0s3")
    def test_mac_norm(self):
        self.assertEqual(normalize_mac("8-0-27-AA-0-1"), "08:00:27:aa:00:01")

class Rules(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(Detector(BASE, GW).analyse(T(BASE), 0), [])
    def test_gateway_change_with_suspect(self):
        al = Detector(BASE, GW).analyse(T({GW: mATT, V: mV, ATT: mATT}), 0)
        self.assertEqual(set(kinds(al)), {"MAC_CHANGE", "DUPLICATE_MAC"})
        mc = [a for a in al if a.kind == "MAC_CHANGE"][0]
        self.assertEqual((mc.level, mc.suspect, mc.old_mac), ("CRITICAL", ATT, mGW))
    def test_no_spam_and_resolved(self):
        d = Detector(BASE, GW); bad = T({GW: mATT, V: mV, ATT: mATT})
        self.assertTrue(d.analyse(bad, 0)); self.assertEqual(d.analyse(bad, 2), [])
        out = []
        for i in range(4): out += d.analyse(T(BASE), 4 + 2 * i)
        self.assertEqual(kinds(out).count("RESOLVED"), 2)
    def test_flapping(self):
        d = Detector(BASE, GW); out = []
        for i in range(6):
            out += d.analyse(T({GW: mATT, V: mV, ATT: mATT} if i % 2 == 0 else BASE), i * 2)
        self.assertIn("FLAPPING", kinds(out))
    def test_new_host_and_host_change(self):
        d = Detector(BASE, GW)
        self.assertEqual(kinds(d.analyse(T({**BASE, "10.10.10.99": "08:00:27:dd:00:99"}), 0)), ["NEW_HOST"])
        al = d.analyse(T({**BASE, V: mATT}), 2)
        self.assertEqual([a.level for a in al if a.kind == "MAC_CHANGE"], ["HIGH"])
    def test_allow_mac(self):
        d = Detector(BASE, GW, allow_macs=[mATT])
        self.assertNotIn("DUPLICATE_MAC", kinds(d.analyse(T({**BASE, "10.10.10.77": mATT}), 0)))
    def test_learning_mode_silent(self):
        d = Detector(gateway=GW, learning=True)
        self.assertEqual(d.analyse(T(BASE), 0), []); self.assertEqual(d.known, BASE)

class JournalChain(unittest.TestCase):
    def test_tamper(self):
        p = os.path.join(tempfile.mkdtemp(), "j.jsonl"); j = Journal(p)
        for al in Detector(BASE, GW).analyse(T({GW: mATT, V: mV, ATT: mATT}), 0): j.write(al)
        self.assertTrue(Journal.verify(p)[0])
        lines = open(p).read().splitlines(); d = json.loads(lines[0]); d["record"]["ip"] = "1.2.3.4"
        lines[0] = json.dumps(d); open(p, "w").write("\n".join(lines) + "\n")
        self.assertEqual(Journal.verify(p)[0], False)

if __name__ == "__main__": unittest.main(verbosity=1)
