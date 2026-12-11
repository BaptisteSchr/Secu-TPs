MISSION 2 - COLONIAL PIPELINE
ETAPE 1 - PARADES D3FEND

1. Multi-factor Authentication (D3-MFA)
Tactique : Harden
Bloque la connexion VPN avec uniquement le mot de passe compromis.
L'attaquant aurait eu besoin d'une deuxième preuve d'identité.

2. Account Locking (D3-AL)
Tactique : Harden
Permet de désactiver le compte VPN inutilisé.
L'attaquant n'aurait donc pas pu utiliser ce compte oublié.

3. Network Traffic Analysis (D3-NTA)
Tactique : Detect
Permet de détecter les communications réseau inhabituelles
après l'intrusion et d'alerter les équipes de sécurité.

4. Network Isolation (D3-NI)
Tactique : Isolate
Permet d'isoler les systèmes compromis et de limiter
la propagation du ransomware.

PARADE QUI AURAIT BLOQUE L'ENTREE A ELLE SEULE :
Multi-factor Authentication (MFA), car le mot de passe volé
n'aurait pas suffi pour accéder au VPN.

ETAPE 2 - COMPARAISON AVEC LE GRAPHE MITRE

Parades retrouvées dans le graphe :
- Multi-factor Authentication
- Account Locking

Parades proposées mais non retrouvées sous le même nom :
- Network Traffic Analysis
- Network Isolation

Parades supplémentaires proposées par MITRE :
- Change Default Password
- Password Rotation
- Network Node Inventory
- Administrative Network Activity Analysis
- Executable Allowlisting
- Kernel Based Process Isolation
- I/O Port Restriction
- Directional Network Link

La parade de MITRE qui m'avait échappé :
Executable Allowlisting. Elle limite l'exécution de logiciels
non autorisés et peut ralentir ou empêcher l'exécution d'un ransomware.

Ma parade absente du graphe :
Network Traffic Analysis. Elle reste pertinente car elle permet
de détecter des communications réseau inhabituelles.

CONCLUSION :
Multi-factor Authentication aurait à elle seule bloqué l'entrée
de l'attaquant avec le seul mot de passe compromis.