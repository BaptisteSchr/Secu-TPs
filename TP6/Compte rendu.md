### 1. Service exposé - ActiveMQ RCE

**Parade : Security Patching & Network Segmentation**

- Mettre à jour Apache ActiveMQ vers une version corrigée de la vulnérabilité CVE-2023-46604.
- Restreindre l'accès au port 61616 aux machines autorisées avec un pare-feu.
- Exécuter ActiveMQ avec un compte utilisateur non privilégié.

**Risque résiduel :**

Même après la mise à jour, une mauvaise configuration ou une nouvelle vulnérabilité dans ActiveMQ peut permettre une compromission. Un attaquant déjà présent sur le réseau peut également tenter d'exploiter les services encore accessibles.

### 2. Pivot réseau - Accès au réseau interne

**Parade : Network Segmentation & Egress Filtering**

- Séparer le réseau exposé (DMZ) du réseau interne avec des règles de pare-feu strictes.
- Autoriser uniquement les communications indispensables entre les deux réseaux.
- Bloquer les connexions sortantes et les tunnels réseau non autorisés.
- Surveiller les connexions inhabituelles entre les machines.

**Risque résiduel :**

Une machine compromise peut toujours communiquer avec les services explicitement autorisés par le pare-feu. Un attaquant peut donc exploiter ces accès légitimes pour progresser dans le réseau.

### 3. SSH faible - Identifiants trop simples

**Parade : SSH Hardening & Multi-Factor Authentication (MFA)**

- Remplacer les mots de passe simples par des mots de passe longs et uniques.
- Privilégier l'authentification par clés SSH.
- Activer l'authentification multifacteur (MFA) lorsque c'est possible.
- Limiter les utilisateurs autorisés à se connecter avec la directive `AllowUsers`.
- Désactiver l'authentification par mot de passe si elle n'est plus nécessaire.

**Risque résiduel :**

Une clé SSH volée ou un compte compromis peut toujours permettre à un attaquant d'accéder au serveur. Le MFA réduit ce risque, mais ne protège pas contre toutes les vulnérabilités du service SSH ni contre le détournement d'une session déjà ouverte.

### 4. SUID - Élévation de privilèges avec `find`

**Parade : Least Privilege & SUID Auditing**

- Retirer le bit SUID des programmes qui n'en ont pas besoin.
- Auditer régulièrement les fichiers SUID avec la commande :
  `find / -perm -4000 -type f 2>/dev/null`
- Limiter les permissions des utilisateurs et supprimer les outils inutiles.
- Mettre en place une surveillance des modifications des permissions sensibles.

**Risque résiduel :**

La suppression du SUID sur `find` empêche cette méthode précise d'élévation de privilèges, mais un autre binaire SUID vulnérable ou une mauvaise configuration du système peut encore permettre à un utilisateur local d'obtenir des privilèges élevés.

### En compétition - Portail interne et annuaire

**Méthode utilisée : SOCKS5 Proxy**

Le proxy SOCKS5 de Metasploit a permis d'accéder au portail `172.24.0.4:80` en réutilisant la route réseau déjà établie.

**Titre de la page :** INTERNAL CORP PORTAL

**Employés identifiés :**

| Nom | Rôle | Extension |
|---|---|---|
| Alice Adams | Executive | x1001 |
| Bob Banter | IT Operations | x1002 |
| Carol Coffee | Finance | x1003 |

**Deux utilisations possibles pour un attaquant :**

1. **Social Engineering :** utiliser les noms et les fonctions des employés pour construire des messages de phishing ciblés et crédibles.
2. **Internal Reconnaissance :** identifier les responsables et les services informatiques ou financiers afin de mieux cibler les comptes et les systèmes internes, notamment grâce aux extensions téléphoniques.

**Conclusion :** l'accès au portail révèle des informations internes qui facilitent la reconnaissance et peuvent préparer d'autres attaques.

## Bonus - Scan de vulnérabilités avec Nuclei

### 1. Installation et préparation

Nuclei a été installé sur la machine virtuelle Kali Linux avec `apt install nuclei`. Les templates ont ensuite été téléchargés et mis à jour avec `nuclei -update-templates`.

### 2. Reconnaissance de la console ActiveMQ

La console Web a été identifiée sur `172.23.0.10:8161`.

Après authentification avec les identifiants du laboratoire, la page d'administration `/admin/` a confirmé :
- Produit : Apache ActiveMQ
- Version : **5.17.3**
- Port Web : 8161
- Port OpenWire : 61616

La console renvoyait initialement `401 Unauthorized` sans authentification.

### 3. Résultats de Nuclei

Un scan de la console Web a notamment identifié :

- `CVE-2022-41678` — niveau High, sur un endpoint Jolokia.

Le scan complet de la console n'a pas pu aller jusqu'à son terme, car le processus a été interrompu pendant le chargement et l'exécution des templates.

Un scan ciblé a ensuite été effectué sur le port OpenWire 61616 avec le template `CVE-2023-46604.yaml`.

Résultat :

```text
[CVE-2023-46604:dsl-1] [javascript] [critical] 172.23.0.10:61616
[INF] Scan completed in 8.49002702s. 1 matches found.
```

Nuclei a donc confirmé la présence de **CVE-2023-46604**, classée Critical. Le test a également déclenché une interaction DNS externe, ce qui constitue une preuve de comportement exploitable à distance.

### 4. Limites du scanner

Nuclei a identifié et testé la vulnérabilité, mais n'a pas :
- créé de session Meterpreter interactive ;
- réalisé de pivot vers le réseau interne ;
- obtenu un accès root interactif.

Il faut distinguer la validation automatisée d'une vulnérabilité de son exploitation manuelle.

Lors de la mission précédente, l'exploitation avec Metasploit avait permis d'obtenir une session Meterpreter avec les privilèges root.

### 5. Conclusion

Le scan confirme que le service Apache ActiveMQ 5.17.3 exposé sur le réseau reste vulnérable à CVE-2023-46604.

Un défenseur peut donc lui aussi détecter cette vulnérabilité avec Nuclei. Le scanner permet d'identifier une porte d'entrée, mais la sécurisation nécessite notamment l'application des correctifs, la limitation de l'exposition du service et la segmentation réseau.

**Bilan :** la détection automatisée confirme les résultats de la reconnaissance et de l'exploitation manuelles réalisées pendant le TP.