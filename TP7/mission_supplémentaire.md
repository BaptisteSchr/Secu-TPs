# Exercice supplémentaire - NotPetya (2017)

> **Contexte :** Analyse défensive de l'attaque **NotPetya (2017)** à l'aide de la matrice **MITRE D3FEND**, suivie d'une comparaison avec le graphe officiel proposé par MITRE.

---

## Étape 1 - Parades D3FEND sélectionnées

| # | Parade D3FEND | Tactique | Rôle et étape de l'attaque bloquée |
| :--- | :--- | :--- | :--- |
| **1** | **Executable Allowlisting** | **Harden** | Empêche l'exécution de programmes non autorisés, limitant ainsi le lancement du malware sur les machines infectées. |
| **2** | **Network Traffic Filtering** | **Isolate** | Filtre les communications réseau (notamment le protocole **SMB**) entre les postes afin de freiner la propagation latérale de NotPetya. |
| **3** | **Credential Hardening** | **Harden** | Renforce la protection des identifiants afin de limiter le vol et la réutilisation des mots de passe pour se déplacer vers d'autres machines. |
| **4** | **Network Traffic Analysis** | **Detect** | Repère les communications inhabituelles entre les hôtes, notamment les tentatives de propagation latérale sur le réseau. |

---

## Étape 2 - Comparaison avec le graphe officiel MITRE

### Bilan des correspondances

* **Parades retrouvées dans le graphe MITRE :**
  * `Executable Allowlisting`
  * `Network Traffic Analysis`
* **Parades proposées mais absentes sous ce nom exact :**
  * `Network Traffic Filtering`
  * `Credential Hardening`
* **Parades supplémentaires proposées par MITRE :**
  * `Service Binary Verification`
  * `Network Traffic Policy Mapping`
  * `Firmware Behavior Analysis`
  * `Software Update`
  * `Dynamic Analysis`
  * `Logical Link Mapping`
  * `Network Vulnerability Assessment`
  * `Encrypted Tunnels`
  * `Routing Access Mediation`

### Analyse critique

* **Parade de MITRE qui m'avait échappé - `Network Vulnerability Assessment` :**
  Cette parade permet d'identifier les vulnérabilités des machines ainsi que les systèmes nécessitant des correctifs. Elle aurait permis de repérer en amont les machines vulnérables exploitées pour la propagation de NotPetya.
* **Parade personnelle absente du graphe - `Credential Hardening` :**
  Cette protection reste pleinement pertinente car elle renforce la sécurité des identifiants et limite leur vol ou leur réutilisation lors des mouvements latéraux.

---

## Conclusion

Les parades **D3FEND** permettent à la fois de limiter l'exécution initiale du malware, de détecter sa propagation sur le réseau et de réduire les vulnérabilités exploitables. L'ajout de **`Network Vulnerability Assessment`** aurait notamment permis d'identifier les systèmes vulnérables avant le déclenchement de l'attaque.
