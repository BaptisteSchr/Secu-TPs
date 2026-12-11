# Fiche de révision - TP7 :


## 1. Les 7 tactiques de la matrice MITRE D3FEND

D3FEND est le pendant défensif de MITRE ATT&CK. Il classe les parades en **7 tactiques** :

| Tactique D3FEND | Rôle clé (à retenir) | Exemple concret |
| :--- | :--- | :--- |
| **1. Model** | **Savoir ce qu'on défend** (inventaire, cartographie) | Inventaire des actifs réseau (*Network Node Inventory*) |
| **2. Harden** | **Durcir avant l'attaque** (réduire la surface d'attaque) | Activer la MFA (*D3-MFA*), patcher, verrouiller les vieux comptes (*D3-AL*) |
| **3. Detect** | **Voir l'attaque** (surveillance, détection d'anomalies) | Détecter un scan de ports (*Connection Attempt Analysis*) |
| **4. Isolate** | **Limiter la portée** (cloisonner, bloquer la propagation) | Segmentation réseau (*Network Isolation*), filtrage SMB |
| **5. Deceive** | **Tromper l'attaquant** (leurres, honeypots) | Faux services ou faux identifiants (*Decoy Credentials*) |
| **6. Evict** | **Mettre l'attaquant dehors** (éradication) | Révoquer des sessions actives, tuer un processus malveillant |
| **7. Restore** | **Revenir à la normale** (remédiation, reprise) | Restaurer depuis des sauvegardes saines |

---

## 2. Comment D3FEND relie ATT&CK aux parades (et ses limites)

* **Mécanisme de liaison :** D3FEND ne relie pas directement une attaque à une défense : il passe par des **artefacts numériques** (un compte utilisateur, un fichier exécutable, un paquet réseau, un processus) manipulés par l'attaque et protégés par la parade.
* **3 limites à connaître pour l'examen :**
  1. **Techniques sans parade inférée :** Une recherche dans *Offensive Lookup* peut ne renvoyer aucune parade (ex. `T1046 - Network Service Discovery`), obligeant le défenseur à chercher manuellement dans la matrice.
  2. **Lien automatique imparfait :** L'ontologie automatique peut passer à côté de la mesure la plus efficace sur un scénario réel.
  3. **Absence de priorisation :** D3FEND liste toutes les parades possibles au même niveau sans indiquer laquelle déployer en premier (coût/efficacité).

---

## 3. Lire une capture réseau comme un défenseur

### Méthode d'analyse en 4 étapes (Wireshark / `tshark`)

1. **Qui parle à qui ?** Identifier les IP source et destination, et repérer qui envoie le premier paquet (`SYN`).
2. **Que se passe-t-il et combien ?** Compter les paquets, les ports distincts ciblés et la durée totale (`Statistics > Conversations` et `Endpoints`).
3. **Que répond la cible ?**
   * **`SYN-ACK`** = **Port ouvert** (un service écoute et accepte la connexion).
   * **`RST`** = **Port fermé** (la machine répond, mais aucun service n'écoute).
   * **Aucune réponse** = **Port filtré** (paquets bloqués silencieusement par un pare-feu).
4. **Quelle tactique ATT&CK ? (Piège classique : Reconnaissance vs Discovery)**
   * **IP source externe (Internet)** avant intrusion $
ightarrow$ **`TA0043 - Reconnaissance`**.
   * **IP source interne (plage privée RFC 1918 : `10.x`, `172.16-31.x`, `192.168.x`)** $
ightarrow$ **`TA0007 - Discovery`** (l'attaquant est déjà à l'intérieur du réseau).

---

## 4. Empreinte cryptographique SHA-256

* **Principe :** Empreinte de **256 bits** soit **64 caractères hexadécimaux** (insensible à la casse). Propriété d'effet avalanche : **si un seul bit change, toute l'empreinte change**.
* **Ce que prouve une correspondance des 64 caractères :**
  1. Le fichier est **strictement identique** à celui qui a servi au calcul du hash (intégrité vérifiée, pas de corruption ni de modification).
  2. Cela prouve qu'il vient de **l'auteur légitime uniquement si** l'empreinte a été publiée directement par cet auteur, récupérée via un **canal distinct** (hors du lien de téléchargement du fichier), et idéalement **signée numériquement**.

---

## 5. Cas concrets révisés en TP

### Cas A - Colonial Pipeline (Ransomware DarkSide, 2021)
* **Vecteur d'entrée :** Ancien compte VPN oublié + mot de passe compromis + **absence de MFA**.
* **Parade décisive :** **`Multi-factor Authentication (D3-MFA)`** (*Harden*) aurait bloqué l'intrusion à elle seule en rendant le mot de passe volé inutilisable.
* **Autres parades clés :** `Account Locking` (*Harden*), `Network Isolation` (*Isolate*), `Executable Allowlisting` (*Harden*).

### Cas B - NotPetya (2017)
* **Vecteurs :** Mise à jour logicielle compromise + propagation latérale rapide via SMB (*EternalBlue*) et vol d'identifiants en mémoire.
* **Parades clés :** `Network Vulnerability Assessment` (*Model* - repérer les failles SMB non patchées), `Executable Allowlisting` (*Harden*), `Network Traffic Filtering` (*Isolate* - bloquer SMB interne), `Credential Hardening` (*Harden*).
