# Fiche de Révision Examen - TP6 : Exploitation, Post-exploitation & Défense

> **Problématique centrale :** *Jusqu'où un attaquant peut-il aller avec le premier serveur qu'il compromet, et où aurait-on pu l'arrêter ?*

---

## 1. De la version exposée à la session Metasploit

### Mécanisme complet (Kill Chain initiale)
1. **Énumération & Identification :** Un scan ciblé (ex. `nmap -sV -p 61616`) ou la bannière HTTP (`8161`) révèle le service exact et sa version : **Apache ActiveMQ 5.17.3** (protocole OpenWire). *Remarque : un scan par défaut (top 1000 ports) rate les ports non standards comme `61616` ou `8161`.*
2. **Corrélation CVE / KEV :** La version `5.17.3` est vulnérable à la **CVE-2023-46604** (CVSS **10.0**), inscrite au catalogue **CISA KEV** (exploitée activement par des ransomwares).
3. **Principe technique de la faille :** Désérialisation non sécurisée dans le protocole OpenWire. L'attaquant force ActiveMQ à instancier la classe Spring `ClassPathXmlApplicationContext` pour charger un fichier XML distant via HTTP et exécuter du code arbitraire (**RCE**).
4. **Exploitation & Session :** Le module Metasploit automatise l'envoi du payload malveillant. Un stager HTTP (`cmd/linux/http/...`) fait télécharger la charge utile par la cible, ouvrant une session **Meterpreter** avec les droits `root` sur le conteneur exposé.

### Scanner de vulnérabilités (Nuclei) vs Exploitation manuelle
* **Ce que fait le scanner (Nuclei) :** Il identifie et qualifie la vulnérabilité (`CVE-2023-46604` sur `61616`, `CVE-2022-41678` sur `8161`) à condition de cibler les bons ports.
* **Ce qu'il ne fait pas :** Il n'ouvre **pas de session**, ne fait **pas de pivot** et ne permet **pas d'élévation de privilèges**. Le scanner repère la porte ; l'exploitation permet de la franchir et de mesurer l'impact réel.

---

## 2. Le Pivot Réseau & Segmentation

### Pourquoi le service exposé sert-il de pivot ?
* Le serveur compromis (`activemq`) est **dual-homed** (multi-hébergé) : il possède une interface dans le réseau exposé/DMZ (`172.23.0.10`) et une interface dans le réseau interne (`172.24.0.10`).
* L'attaquant (`172.23.0.2`) ne peut pas joindre directement le réseau interne (`172.24.0.0/24`), mais il peut **faire rebondir son trafic** à travers la session ouverte sur la machine compromise.

### Ce que bloque la segmentation réseau
Une bonne **segmentation** (pare-feu inter-zones avec règle *Default Deny*) bloque tout flux initié depuis la DMZ (`172.23.0.0/24`) vers le réseau interne (`172.24.0.0/24`), empêchant le rebond même si le serveur en DMZ est compromis.

### Les 3 outils de pivot dans Metasploit (À savoir différencier !)

| Outil / Commande | Rôle et fonctionnement | Quand l'utiliser ? |
| :--- | :--- | :--- |
| **`route`** | Commande manuelle (`route add`) pour ajouter statiquement un sous-réseau vers une session donnée dans la table interne de Metasploit. | Quand on connaît précisément le sous-réseau cible et qu'on veut le configurer à la main. |
| **`autoroute`** | Module de post-exploitation (`post/multi/manage/autoroute`) qui détecte automatiquement les réseaux attachés à la victime et ajoute les routes dans Metasploit. | Pour configurer rapidement le routage interne **uniquement pour les modules Metasploit** (ex. `portscan`, `ssh_login`, `mysql_sql`). |
| **`socks_proxy`** | Module auxiliaire (`auxiliary/server/socks_proxy`) ouvrant un proxy local (SOCKS5 sur `127.0.0.1:1080`) qui s'appuie sur les routes Metasploit. | Indispensable pour faire passer le trafic d'**outils externes à Metasploit** (`curl`, navigateur Firefox, `nmap`, etc.) vers le réseau interne. |

---

## 3. Élévation de privilèges : Binaire SUID & GTFOBins

### Reconnaître un binaire SUID
* Le bit **SUID** (*Set User ID*, valeur octale `4000`) permet à un exécutable de tourner avec les droits de son **propriétaire** (`euid` = Effective UID) plutôt que ceux de l'utilisateur qui l'exécute.
* **Repérage :** `find / -perm -4000 2>/dev/null` (affiche un `s` dans les permissions du propriétaire : `-rwsr-xr-x`).
* Ici, le binaire anormal est **`/usr/bin/find`** appartenant à `root`.

### Pourquoi GTFOBins donne `root` ?
* **GTFOBins** référence les binaires Unix légitimes détournables pour contourner les restrictions de sécurité.
* `find` possède l'option `-exec` permettant de lancer une commande système. Comme `find` s'exécute avec `euid=0` (`root`), le processus enfant hérite de ces privilèges.
* En lançant un shell avec l'option `-p` (ex. `/bin/sh -p`), le shell **conserve l'EUID `0` (`root`)** au lieu de le rabaisser à l'UID réel de l'utilisateur (`jump`, `uid=1000`), donnant un accès total au système (ex. lecture de `/etc/shadow`).

---

## 4. Tableau Défense & Risques Résiduels (Par étape)

| Étape de l'attaque | Faille / Cause | Parade (en anglais) | Risque résiduel (ce qui subsiste) |
| :--- | :--- | :--- | :--- |
| **1. Service exposé (RCE)** | Version ActiveMQ `5.17.3` vulnérable et port `61616` exposé. | **Patch Management & Attack Surface Reduction** (mise à jour, fermeture/filtrage du port `61616`). | Vulnérabilité **Zero-Day** non encore patchée, ou délai entre la sortie du patch et son application (*patch window*). |
| **2. Pivot réseau** | Machine *dual-homed* sans filtrage entre DMZ et réseau interne. | **Network Segmentation & Default Deny Firewall** (isolation des zones, interdiction des flux DMZ $\rightarrow$ Interne). | **Flux légitimes autorisés** (ex. flux applicatif indispensable entre un serveur web en DMZ et une BDD interne) détournables par l'attaquant. |
| **3. Accès SSH interne** | Mot de passe faible (`jump3r!`) sans authentification forte. | **Strong Authentication & MFA** (clés SSH obligatoires, MFA, bastion, restriction IP, `fail2ban`). | **Vol de clé privée SSH** ou détournement d'une session déjà ouverte (*Session Hijacking*) depuis un poste admin compromis. |
| **4. Escalade `root`** | Bit SUID actif sur `/usr/bin/find`. | **Principle of Least Privilege (PoLP) & SUID Auditing** (suppression du SUID, audit régulier, usage de `sudo` granulaire). | Mauvaise configuration de `sudo`, faille **Kernel** locale (*Local Privilege Escalation*), ou secrets exposés en clair. |

---

## 5. Checklist de révision rapide (Questions types examen)

* [ ] **Chaîne d'exploitation :** Version exposée $\rightarrow$ Recherche CVE/KEV $\rightarrow$ Désérialisation OpenWire (`CVE-2023-46604`) $\rightarrow$ Module Metasploit + Stager HTTP $\rightarrow$ Session Meterpreter.
* [ ] **Pivot :** Pourquoi ActiveMQ ? Parce qu'il est *dual-homed* (un pied dans chaque réseau). Que bloque la segmentation ? Les connexions initiées de la DMZ vers l'interne.
* [ ] **Routing Metasploit :** `route` (manuel) vs `autoroute` (automatique pour Metasploit) vs `socks_proxy` (pour les outils externes comme `curl`).
* [ ] **SUID / GTFOBins :** SUID = exécution avec l'`euid` du propriétaire (`root`). `find` + `-exec` + `/bin/sh -p` permet de conserver `euid=0` et de passer `root`.
* [ ] **Défense :** Toujours associer **1 parade nommée en anglais** + **1 risque résiduel réaliste** pour chacune des 4 étapes.
