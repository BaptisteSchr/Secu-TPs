EXERCICE SUPPLEMENTAIRE - NOTPETYA (2017)

ETAPE 1 - PARADES D3FEND

1. Executable Allowlisting

Tactique : Harden

Empêche l'exécution de programmes non autorisés. Cela peut limiter l'exécution du malware sur les machines infectées.

2. Network Traffic Filtering

Tactique : Isolate

Permet de filtrer les communications réseau, notamment SMB, entre les machines. Cela limite la propagation de NotPetya sur le réseau.

3. Credential Hardening

Tactique : Harden

Renforce la protection des identifiants afin de limiter le vol et la réutilisation des mots de passe pour se déplacer vers d'autres machines.

4. Network Traffic Analysis

Tactique : Detect

Permet de repérer les communications inhabituelles entre machines, notamment les tentatives de propagation latérale.

ETAPE 2 - COMPARAISON AVEC LE GRAPHE MITRE

Parades retrouvées dans le graphe :

Executable Allowlisting

Network Traffic Analysis

Parades proposées mais non retrouvées sous le même nom :

Network Traffic Filtering

Credential Hardening

Parades supplémentaires proposées par MITRE :

Service Binary Verification

Network Traffic Policy Mapping

Firmware Behavior Analysis

Software Update

Dynamic Analysis

Logical Link Mapping

Network Vulnerability Assessment

Encrypted Tunnels

Routing Access Mediation

Parade de MITRE qui m'avait échappé :

Network Vulnerability Assessment. Cette parade permet d'identifier les vulnérabilités des machines et les systèmes qui nécessitent des correctifs. Elle aurait pu aider à repérer les machines vulnérables utilisées pour la propagation de NotPetya.

Parade personnelle absente du graphe :

Credential Hardening. Cette protection reste pertinente car elle permet de renforcer la sécurité des identifiants et de limiter leur vol ou leur réutilisation.

Conclusion :

Les parades D3FEND permettent de limiter l'exécution du malware, de détecter sa propagation et de réduire les vulnérabilités exploitables. Network Vulnerability Assessment aurait notamment permis d'identifier certains systèmes vulnérables avant l'attaque.