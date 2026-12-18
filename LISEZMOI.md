# Thème 9 : ARPGuard, détection d'usurpation ARP

Outil en Python (bibliothèque standard uniquement, aucun internet requis), testé : 12 tests unitaires et un scénario complet rejoué.

## 1. Ce que fait l'outil et pourquoi il se démarque

| Exigence du sujet | Réalisation dans ARPGuard |
|---|---|
| Lire `arp -a` toutes les 2 s | `read_arp_table()` : `arp -a` (Linux, Windows, macOS), repli sur `ip neigh` |
| Mémoriser IP → MAC | Commande `learn` : référence enregistrée dans `baseline.json` |
| Alerte si la MAC d'une IP change (surtout la passerelle) | `MAC_CHANGE` : niveau CRITICAL pour la passerelle, HIGH pour les autres |
| Alerte si 2 IP partagent la même MAC | `DUPLICATE_MAC` |
| Journal horodaté (bonus) | `arpguard_journal.jsonl`, **chaîné par SHA-256** : `verify` détecte toute altération |
| Mode d'apprentissage (bonus) | `learn --duration 30` |
| Contre-mesure ARP statique (bonus) | `protect` : génère les commandes, les applique seulement avec `--apply`, et refuse si une attaque semble en cours |
| Interface (bonus) | Console colorée + tableau de bord web local (`--web 8080`), sans CDN |

Ce qui va au-delà du sujet, à mettre en avant :

- **Attribution du suspect** : l'alerte nomme l'IP de l'attaquant (celle qui possède la MAC usurpatrice).
- **Détection d'attaque continue (`FLAPPING`)** : arpspoof renvoie des réponses falsifiées en boucle, donc l'entrée oscille. L'outil le reconnaît.
- **Anti-spam** : une anomalie n'alerte qu'une fois, puis un message `RESOLVED` arrive après 3 relevés propres.
- **Journal infalsifiable** : un attaquant qui prend la main sur la machine ne peut pas effacer ses traces sans casser la chaîne.
- **Mode replay** : `--replay` rejoue un scénario d'attaque sans réseau. C'est une démo de secours si le labo plante le jour J.

## 2. Utilisation rapide

```bash
python3 arpguard.py learn   --duration 30                   # réseau SAIN, avec du trafic (pings)
python3 arpguard.py monitor --web 8080 --bell               # surveillance + tableau de bord
python3 arpguard.py verify                                  # intégrité du journal
python3 arpguard.py protect                                 # affiche l'ARP statique à poser
python3 arpguard.py protect --apply                         # l'applique (root, avec confirmation)
python3 -m unittest test_arpguard                           # tests
```

Démo sans labo (secours) :

```bash
python3 arpguard.py learn   --replay demo_learn.json --baseline demo_base.json --gateway 10.10.10.1
python3 arpguard.py monitor --replay demo_replay.json --baseline demo_base.json --web 8080
```

Sous Windows, utiliser `python` à la place de `python3`, dans un terminal administrateur pour `protect --apply`.

## 3. Montage du labo (≤ 3 h, à faire avant le jour J)

Réseau interne VirtualBox nommé `intnet` (aucune carte en pont, aucun accès au réseau de l'établissement).

| VM | Rôle | IP | Système |
|---|---|---|---|
| Passerelle | simule le routeur, serveur web de test | 10.10.10.1 | Ubuntu/Debian |
| Victime | porte ARPGuard | 10.10.10.10 | Ubuntu/Debian |
| Attaquant | usurpation ARP | 10.10.10.66 | Kali (ou Ubuntu + dsniff) |

1. Dans VirtualBox, pour chaque VM : Réseau → Adaptateur 1 → « Réseau interne » → nom `intnet`.
2. IP statiques, par exemple avec `sudo ip addr add 10.10.10.X/24 dev enp0s3` (ou netplan).
3. Sur la passerelle : `sudo sysctl -w net.ipv4.ip_forward=1`, puis `python3 -m http.server 80` pour avoir du trafic en clair à intercepter.
4. Installer `dsniff` (contient `arpspoof`) et/ou `ettercap-text-only` **avant** de couper internet. Prendre un **instantané** de chaque VM.
5. Copier `arpguard.py` sur la victime. Test : `ping` entre les trois machines.

Vérification de l'isolation : `ping 8.8.8.8` doit échouer depuis chaque VM.

## 4. Déroulé de la démonstration (7 minutes)

**Étape 1 : réseau sain**
- Victime : `python3 arpguard.py learn --duration 30` pendant que `ping 10.10.10.1` tourne.
- Victime : `python3 arpguard.py monitor --web 8080`. Ouvrir `http://127.0.0.1:8080` : bandeau vert.

**Étape 2 : l'attaque (rôle C)**
- Attaquant : `sudo sysctl -w net.ipv4.ip_forward=1`
- Attaquant, terminal 1 : `sudo arpspoof -i eth0 -t 10.10.10.10 10.10.10.1`
- Attaquant, terminal 2 : `sudo arpspoof -i eth0 -t 10.10.10.1 10.10.10.10`
- Variante Ettercap : `sudo ettercap -T -q -M arp:remote /10.10.10.10// /10.10.10.1//`
- Victime : `curl http://10.10.10.1/` pendant que Wireshark tourne sur l'attaquant : on voit la requête HTTP en clair.

**Étape 3 : la détection**
- Le bandeau devient rouge, la ligne de la passerelle est surlignée, l'alerte CRITICAL nomme `10.10.10.66`.
- Montrer sur la victime : `ip neigh show 10.10.10.1` (la MAC est celle de l'attaquant).
- Montrer le journal et `python3 arpguard.py verify` (intègre), puis modifier une ligne à la main et relancer `verify` : rupture de chaîne.

**Étape 4 : la protection**
- Arrêter l'attaque, `sudo ip neigh flush all`, `ping 10.10.10.1`.
- `python3 arpguard.py protect --apply`, puis `ip neigh show 10.10.10.1` : état `PERMANENT`.
- Relancer l'attaque : la MAC de la passerelle ne bouge plus et le trafic de la victime n'est plus détourné. Montrer Wireshark (les paquets falsifiés arrivent, la victime les ignore) et le `curl` qui n'est plus intercepté.

## 5. Captures Wireshark à produire et annoter

Filtres utiles : `arp`, `arp.opcode == 2` (réponses), `arp.duplicate-address-detected`.

1. **Trafic ARP normal** : requête « Who has 10.10.10.1? » puis une seule réponse.
2. **Attaque** : flux de réponses ARP non sollicitées (gratuitous) provenant de la MAC de l'attaquant, annonçant `10.10.10.1 is at 08:00:27:cc:...`. Wireshark affiche l'avertissement « duplicate use of 10.10.10.1 detected ».
3. **Trafic HTTP en clair** visible côté attaquant (Follow TCP Stream).
4. **Après contre-mesure** : les réponses falsifiées arrivent toujours, mais la table de la victime reste correcte.

Annoter chaque capture : champs `Sender MAC`, `Sender IP`, `Opcode`, et l'intervalle régulier entre les paquets.

## 6. Répartition conseillée (3 × 10 h)

| Rôle | Tâches | Livrables |
|---|---|---|
| A (dév.) | `Detector`, lecture/parsing de la table ARP, règles et tests unitaires | `arpguard.py` (sections 1 et 2), `test_arpguard.py` |
| B (dév.) | Journal chaîné, mode `learn`, console colorée, tableau de bord web, `--replay` | sections 3 et 4 du code, démo de secours |
| C (sécurité) | Labo, attaque arpspoof/Ettercap, captures Wireshark annotées, `protect`, analyse des limites, rapport de sécurité | VM, captures, section « Sécurité » |

Chaque membre doit pouvoir expliquer tout le code : relisez-vous mutuellement les parties des autres.

## 7. Plan de rapport (6 à 8 pages)

1. **Contexte et problématique** (0,5 p) : ARP sans authentification, cache empoisonnable, conséquences (écoute du trafic non chiffré, modification, déni de service).
2. **Rappels techniques** (1 p) : fonctionnement d'ARP (requête/réponse, cache), schéma de l'attaque (la victime croit que la passerelle est l'attaquant et inversement, l'attaquant relaie), pourquoi ça marche (réponses non sollicitées acceptées).
3. **Conception** (1 p) : architecture (lecture → détecteur → journal → affichage), règles de détection et leur justification, diagramme d'états alerte/résolution.
4. **Réalisation** (1,5 p) : points techniques (parsing multi-OS, normalisation des MAC, anti-spam, FLAPPING, journal chaîné). Extraits de code courts.
5. **Sécurité** (1,5 p) : labo isolé, attaque réalisée, captures, analyse, contre-mesure ARP statique et résultat.
6. **Tests** (0,5 p) : 12 tests unitaires, scénario de replay, scénario réel dans le labo, tableau attendu/obtenu.
7. **Limites et améliorations** (1 p) : voir section 8.
8. **Répartition du travail** (0,25 p).

## 8. Limites à présenter franchement (ça valorise le travail)

- **Détection locale** : l'outil ne voit que le cache ARP de sa machine. Un attaquant qui falsifie des réponses plus vite que le relevé de 2 s peut passer entre deux lectures. La détection par capture de paquets (Scapy) serait plus fine.
- **Dépend d'une référence saine** : si l'apprentissage est fait pendant une attaque, la référence est empoisonnée (d'où le refus de `protect --apply` quand la table diverge).
- **Faux positifs** : DHCP qui change les baux, cartes réseau remplacées, proxy ARP, basculement de routeurs (HSRP/VRRP). Option `--allow-mac` et mode apprentissage à refaire.
- **ARP statique** : efficace mais ingérable à grande échelle et à poser sur chaque machine.
- **Solutions d'entreprise** : Dynamic ARP Inspection et DHCP snooping sur les commutateurs, sécurité des ports, segmentation en VLAN.
- **Défense en profondeur** : même si l'attaque réussit, HTTPS, SSH, VPN et HSTS rendent le trafic interceptable inutilisable.

## 9. Présentation de 10 minutes (8 diapositives)

1. Titre et problématique (30 s)
2. Comment fonctionne ARP, et sa faille (1 min)
3. Schéma de l'attaque de l'homme du milieu (1 min)
4. Architecture d'ARPGuard (1 min)
5. **Démo en direct** : attaque, alerte, protection (4 min)
6. Ce qui rend l'outil original : attribution, FLAPPING, journal chaîné (1 min)
7. Limites et solutions d'entreprise (1 min)
8. Conclusion (30 s)

## 10. Questions probables du jury

- *Pourquoi ARP est-il vulnérable ?* Aucune authentification, et les réponses non sollicitées sont acceptées.
- *Pourquoi `DUPLICATE_MAC` seul ne suffit pas ?* Proxy ARP et machines à plusieurs IP légitimes : on le combine avec `MAC_CHANGE` et on propose `--allow-mac`.
- *Pourquoi une entrée statique protège-t-elle ?* Une entrée `permanent` n'est jamais mise à jour par une réponse ARP reçue.
- *Pourquoi chaîner le journal ?* Intégrité : toute modification casse le hachage de la ligne suivante.
- *Et si l'attaquant est sur la machine victime ?* Il peut arrêter l'outil ; il faudrait exécuter la surveillance depuis une machine séparée ou envoyer le journal à distance.
- *Pourquoi pas Scapy ?* Le sujet demande une solution simple, sans bibliothèque, qui marche hors-ligne.

## 11. Éthique

Toute attaque se fait uniquement sur les VM du groupe, en réseau interne, jamais sur le réseau de l'établissement. À rappeler dans le rapport.
