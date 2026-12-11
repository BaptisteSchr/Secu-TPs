# TP7 - Défendre

## 1. Préparation et vérification d'intégrité (SHA-256)

Avant d'ouvrir le fichier `capture.pcapng` (181 Ko) dans un analyseur réseau, son empreinte cryptographique **SHA-256** est calculée afin de garantir qu'il n'a pas été altéré ou corrompu lors du téléchargement.

### Commande exécutée

```bash
ls -lh capture.pcapng
sha256sum capture.pcapng
```

### Résultat obtenu

* **Empreinte calculée :** `3ef7a9011bcc2901080d3800d52fd5bb5cbcc1aeb8b5943bed3810868400aa58`
* **Empreinte attendue :** `3ef7a9011bcc2901080d3800d52fd5bb5cbcc1aeb8b5943bed3810868400aa58`

Les **64 caractères hexadécimaux** correspondent exactement.

> **Ce que cela prouve :** Cette empreinte garantit que le fichier téléchargé est strictement identique au bit près à celui fourni par l'enseignant (qui a calculé ce hash). En revanche, l'auteur d'origine de la capture (Chris Sanders) ne publiant pas d'empreinte officielle, ce hash ne prouve pas à lui seul l'authenticité auprès de l'auteur initial : il faudrait pour cela que l'empreinte provienne directement de l'auteur via un canal distinct, idéalement signée numériquement.

![Vérification de l'empreinte SHA-256 de capture.pcapng](Capture/1_verification_sha256.png)

---

## 2. Mission 1 - Analyser une capture réseau comme un défenseur

L'analyse de la capture `capture.pcapng` a été réalisée en ligne de commande avec `tshark` (équivalent terminal de Wireshark).

### Questions d'investigation (Q1 à Q5)

#### Q1. Quelles machines se parlent ? Laquelle a commencé ?

* **Machines en communication :**
  * `172.16.0.8` (adresse IP privée, RFC 1918)
  * `64.13.134.52` (adresse IP publique)
* **Initiateur :** C'est la machine interne **`172.16.0.8`** qui initie toutes les connexions TCP en envoyant les premiers paquets `SYN` vers `64.13.134.52`.

```bash
tshark -r capture.pcapng -q -z conv,tcp
```

![Identification des machines et conversations TCP](Capture/2_identification_machines.png)

---

#### Q2. Que fait-elle ? Dites-le en une phrase, avec la preuve.

La machine `172.16.0.8` réalise un **scan de ports TCP SYN (half-open scan)** vers le serveur `64.13.134.52` en envoyant massivement des paquets TCP avec uniquement le drapeau `SYN` activé (`tcp.flags.syn == 1 && tcp.flags.ack == 0`) vers une large plage de ports de destination en quelques secondes, sans jamais finaliser les poignées de main TCP (`ACK`).

---

#### Q3. Combien de ports différents contacte-t-elle, et en combien de temps ?

* **Nombre de ports distincts contactés :** **1 000 ports** différents.
* **Volume total de paquets `SYN` envoyés :** **1 994 paquets `SYN`** (environ 2 tentatives par port lorsqu'il n'y a pas de réponse).
* **Durée totale du scan :** **5,142 secondes** (entre le premier `SYN` à `1278275056.274870` et le dernier `SYN` à `1278275061.416441`).

```bash
# Nombre de ports distincts contactés
tshark -r capture.pcapng -Y 'ip.src == 172.16.0.8 && ip.dst == 64.13.134.52 && tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e tcp.dstport | sort -nu | wc -l

# Nombre total de paquets SYN envoyés
tshark -r capture.pcapng -Y 'ip.src == 172.16.0.8 && ip.dst == 64.13.134.52 && tcp.flags.syn == 1 && tcp.flags.ack == 0' | wc -l

# Durée exacte du scan
tshark -r capture.pcapng -Y 'ip.src == 172.16.0.8 && ip.dst == 64.13.134.52 && tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e frame.time_epoch | awk 'NR==1 {first=$1} {last=$1} END {printf "Duree du scan : %.3f secondes\n", last-first}'
```

![Comptage des ports contactés et calcul de la durée du scan](Capture/3_ports_et_duree.png)

---

#### Q4. Lesquels répondent ? Que veut dire chaque réponse ?

Sur les **1 000 ports** sondés, seuls **7 ports** renvoient une réponse explicite depuis `64.13.134.52` :

| Type de réponse TCP | Ports concernés | Service associé | Signification côté réseau |
| :--- | :--- | :--- | :--- |
| **`SYN-ACK`** (`syn=1, ack=1`) | **22** (4 paquets)<br>**53** (4 paquets)<br>**80** (4 paquets) | **SSH** (22)<br>**DNS** (53)<br>**HTTP** (80) | **Ports ouverts :** un service actif écoute sur ces ports et accepte d'ouvrir une connexion TCP. |
| **`RST`** (`reset=1`) | **25** (1 paquet)<br>**70** (1 paquet)<br>**113** (2 paquets)<br>**31337** (1 paquet) | **SMTP** (25)<br>**Gopher** (70)<br>**Ident/Auth** (113)<br>**Elite / Back Orifice** (31337) | **Ports fermés :** la machine cible est joignable et répond, mais aucun service n'écoute sur ces ports. |
| **Aucune réponse** | **993 autres ports** | - | **Ports filtrés :** les paquets `SYN` sont silencieusement ignorés (*dropped*) par un pare-feu en amont ou sur l'hôte. |

```bash
# Ports ouverts (SYN-ACK)
tshark -r capture.pcapng -Y 'ip.src == 64.13.134.52 && ip.dst == 172.16.0.8 && tcp.flags.syn == 1 && tcp.flags.ack == 1' -T fields -e tcp.srcport | sort -n | uniq -c

# Ports fermés (RST)
tshark -r capture.pcapng -Y 'ip.src == 64.13.134.52 && ip.dst == 172.16.0.8 && tcp.flags.reset == 1' -T fields -e tcp.srcport | sort -n | uniq -c
```

![Analyse des réponses SYN-ACK et RST](Capture/4_analyse_reponses.png)

---

#### Q5. Côté ATT&CK : dans quelle tactique la rangez-vous ?

* **Technique MITRE ATT&CK :** `T1046 - Network Service Discovery`
* **Tactique retenue :** **`TA0007 - Discovery`** (et non `TA0043 - Reconnaissance`).
* **Justification :** Les deux tactiques impliquent de la collecte d'informations, mais elles se distinguent par **l'origine du trafic** :
  * *Reconnaissance* (`TA0043`) désigne une collecte effectuée **depuis l'extérieur**, avant d'avoir obtenu un accès initial au système d'information.
  * *Discovery* (`TA0007`) désigne l'exploration menée **depuis une machine déjà compromise à l'intérieur du réseau**. Ici, la source `172.16.0.8` appartient à une plage d'adressage privée (`172.16.0.0/12`), ce qui prouve que l'activité part déjà de l'intérieur du réseau local.

---

### Application D3FEND sur la Mission 1

1. **Résultat dans *Offensive Lookup* pour `T1046` :**
   Aucune relation défensive inférée n'est proposée automatiquement par l'outil pour `T1046` (illustration directe d'une limite du graphe automatique D3FEND).
2. **Parade identifiée manuellement dans la matrice D3FEND :**
   * **Nom de la parade :** `Connection Attempt Analysis` (`D3-CAA`)
   * **Tactique D3FEND :** `Detect` (catégorie *Network Traffic Analysis*)
   * **Action :** Cette technique analyse le taux de tentatives de connexion échouées et les anomalies du trafic réseau. Elle permet de repérer immédiatement un balayage rapide de 1 000 ports en 5 secondes provenant d'un hôte interne.

---

## 3. Mission 2 - Choisir les parades d'un incident réel (Colonial Pipeline)

> **Contexte de l'incident (Mai 2021) :** Le groupe ransomware *DarkSide* compromet le réseau informatique de gestion de Colonial Pipeline en utilisant un ancien compte VPN oublié, sans authentification multifacteur (MFA), à l'aide d'un mot de passe compromis.

### Étape 1 - Sélection de 4 parades D3FEND

| # | Parade D3FEND | Tactique D3FEND | Étape de l'attaque cassée |
| :--- | :--- | :--- | :--- |
| **1** | **Multi-factor Authentication** (`D3-MFA`) | **Harden** | Bloque la connexion initiale au VPN : le seul mot de passe compromis ne suffit plus sans second facteur d'authentification. |
| **2** | **Account Locking** (`D3-AL`) | **Harden** | Désactive ou verrouille les comptes VPN inactifs/obsolètes, empêchant l'attaquant d'exploiter un compte oublié. |
| **3** | **Network Traffic Analysis** (`D3-NTA`) | **Detect** | Repère les communications réseau inhabituelles après l'intrusion (reconnaissance interne, mouvements latéraux) et alerte les équipes SOC. |
| **4** | **Network Isolation** (`D3-NI`) | **Isolate** | Segmente et isole les systèmes compromis afin de bloquer la propagation latérale du ransomware vers le reste du SI et l'OT. |

* **Parade qui aurait bloqué l'entrée à elle seule :** **`Multi-factor Authentication (D3-MFA)`** (ainsi que la désactivation du compte inutilisé via *Account Locking*), car l'attaquant ne disposait que du mot de passe volé et n'aurait pas pu valider la seconde preuve d'identité lors de la connexion VPN.

---

### Étape 2 - Comparaison avec le graphe officiel MITRE

Après consultation du graphe *Colonial Pipeline Incident* dans la section OT de MITRE D3FEND :

* **Parades retrouvées dans le graphe MITRE :**
  * `Multi-factor Authentication`
  * `Account Locking`
* **Parades proposées mais non présentes sous ce nom exact :**
  * `Network Traffic Analysis`
  * `Network Isolation`
* **Parades supplémentaires proposées par MITRE :**
  * `Change Default Password`, `Password Rotation`, `Network Node Inventory`, `Administrative Network Activity Analysis`, `Executable Allowlisting`, `Kernel Based Process Isolation`, `I/O Port Restriction`, `Directional Network Link`.
* **Parade pertinente qui m'avait échappé :**
  * **`Executable Allowlisting`** : en n'autorisant que l'exécution de binaires connus et validés, cette parade bloque ou ralentit fortement le lancement de la charge utile du ransomware *DarkSide* sur les postes et serveurs.
* **Parade personnelle absente du graphe mais pertinente :**
  * **`Network Traffic Analysis`** : bien qu'absente du graphe spécifique de MITRE, elle reste très pertinente pour détecter des flux anormaux (exfiltration de données avant chiffrement, connexions C2 ou propagation latérale).

---

## 4. Exercice supplémentaire - Incident NotPetya (2017)

> **Contexte de l'incident (Juin 2017) :** Cyberattaque destructrice propagée initialement via une mise à jour compromise du logiciel comptable M.E.Doc, puis diffusée à grande vitesse sur les réseaux internes via l'exploitation de SMB (*EternalBlue*) et le vol d'identifiants en mémoire (*Mimikatz*).

### Étape 1 - Sélection de 4 parades D3FEND

| # | Parade D3FEND | Tactique D3FEND | Étape de l'attaque cassée |
| :--- | :--- | :--- | :--- |
| **1** | **Executable Allowlisting** | **Harden** | Empêche l'exécution de binaires non autorisés et bloque le lancement initial du malware sur les postes. |
| **2** | **Network Traffic Filtering** | **Isolate** | Filtre et restreint les flux réseau internes (notamment le protocole SMB entre postes clients) pour stopper la propagation automatisée. |
| **3** | **Credential Hardening** | **Harden** | Protège les identifiants stockés en mémoire (LSASS) afin d'empêcher leur extraction et leur réutilisation latérale. |
| **4** | **Network Traffic Analysis** | **Detect** | Détecte les pics soudains de connexions SMB et les tentatives de déplacement latéral entre machines. |

---

### Étape 2 - Comparaison avec le graphe officiel MITRE

Après consultation du graphe *NotPetya Ransomware Attack* sur MITRE D3FEND :

* **Parades retrouvées dans le graphe MITRE :**
  * `Executable Allowlisting`
  * `Network Traffic Analysis`
* **Parades proposées mais absentes sous ce nom exact :**
  * `Network Traffic Filtering`
  * `Credential Hardening`
* **Parades supplémentaires proposées par MITRE :**
  * `Service Binary Verification`, `Network Traffic Policy Mapping`, `Firmware Behavior Analysis`, `Software Update`, `Dynamic Analysis`, `Logical Link Mapping`, `Network Vulnerability Assessment`, `Encrypted Tunnels`, `Routing Access Mediation`.
* **Parade pertinente qui m'avait échappé :**
  * **`Network Vulnerability Assessment`** : permet d'identifier proactivement les machines non patchées vulnérables à *EternalBlue* (MS17-010) avant que le ver ne puisse les exploiter.
* **Parade personnelle absente du graphe mais pertinente :**
  * **`Credential Hardening`** : reste essentielle face à NotPetya, car le malware combinait l'exploit SMB avec le vol d'identifiants en mémoire pour infecter même les machines déjà patchées.

---

## 5. Bilan et réponses aux objectifs du TP

1. **Placer une parade D3FEND face à une étape ATT&CK :** Associer une technique offensive à une des 7 tactiques défensives (`Model`, `Harden`, `Detect`, `Isolate`, `Deceive`, `Evict`, `Restore`) en précisant l'étape cassée (ex. `D3-MFA` en *Harden* casse l'accès VPN par mot de passe compromis).
2. **Lire une capture réseau en défenseur :** Identifier la source (`172.16.0.8`), la cible (`64.13.134.52`), la volumétrie (1 000 ports, 1 994 paquets `SYN` en 5,142 s) et les réponses (`SYN-ACK` sur 22, 53, 80 ; `RST` sur 25, 70, 113, 31337) pour qualifier l'attaque en `T1046` (*Discovery*, car source interne).
3. **Expliquer le fonctionnement et les limites de D3FEND :** D3FEND relie les attaques aux parades via des **artefacts numériques** (un compte, un fichier, un flux réseau). Ses limites principales sont : certaines techniques ATT&CK n'ont pas de parade inférée (`T1046`), les liens automatiques peuvent manquer l'essentiel, et D3FEND ne hiérarchise pas les parades par priorité.
4. **Vérifier une empreinte SHA-256 :** Comparer les 64 caractères garantit l'intégrité du fichier par rapport à la source ayant fourni le hash, mais ne prouve l'authenticité auprès de l'auteur original que si l'empreinte provient de cet auteur par un canal séparé et idéalement signé.
