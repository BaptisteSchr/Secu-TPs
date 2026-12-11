# TP1 - OSINT : l'empreinte d'une entreprise, du renseignement au phishing

* **Auteur** : Baptiste Schraepen
* **Cibles autorisées** : ACME-BE en local (`http://localhost:8080` et ses fichiers) + `ephec.be` en lecture seule / OSINT passif (sans toucher aux serveurs de l'EPHEC) + recherche sur soi-même uniquement
* **Cadre** : MITRE ATT&CK - Tactique *Reconnaissance* (`TA0043`), techniques `T1594`, `T1589`, `T1593`, `T1591` ; démonstration encadrée de *Phishing* (`T1566`) en laboratoire isolé (VM locale uniquement)

---

## 0. Mise en bouche - Vous, vu d'Internet

### Démarche et observations
Avant d'analyser ACME-BE, les vérifications ont porté uniquement sur l'empreinte publique personnelle en lecture seule :
1. **Recherche nominale dans un moteur de recherche** : la recherche exacte `"Baptiste Schraepen"` fait ressortir en premier des profils publics de réseaux sociaux (notamment LinkedIn et Facebook) ainsi que des vignettes d'images associées.
2. **Vérification de fuites de données (*Have I Been Pwned*)** : la vérification sur `haveibeenpwned.com` indique `0 Data Breaches` pour l'adresse testée.
3. **Services associés à une adresse e-mail (*Epieos*)** : la requête sur `epieos.com` montre un compte Google rattaché à l'adresse ainsi que d'autres icônes de services partiellement masquées par l'invite de connexion.
4. **Recherche d'un pseudo sur plusieurs plateformes (*Sherlock*)** : la commande `sherlock BapMatSyl` interroge des dizaines de services et identifie des profils correspondants sur plusieurs plateformes (`7Cups`, `Airliners`, `Apple Developer`, `Apple Discussions`, `Archive.org`, `CGTrader`, `Championat`, `Chatujme.cz`, `Discord`, `Envato Forum`, `F3.cool`, `Freelance.habr`, `Freelancer`, `GaiaOnline`, `GeeksforGeeks`, `GitHub`, `HackerEarth`, `Hashnode`, `Hubski`, `kaskus` visibles à l'écran).

![Recherche nominale dans le moteur de recherche](Captures/1.png)
![Vérification de brèches sur Have I Been Pwned](Captures/2.png)
![Recherche d'adresse e-mail sur Epieos](Captures/3.png)
![Recherche de pseudo avec Sherlock](Captures/4.png)

### Réponse aux questions de la mise en bouche
* **Combien de comptes oubliés retrouve-t-on ?** Plusieurs profils apparaissent sur des plateformes variées (réseaux, forums, services techniques ou anciens comptes), ce qui montre qu'un pseudonyme laisse une trace multi-plateformes souvent oubliée.
* **Quel risque à réutiliser le même pseudo partout ?** Un attaquant peut relier facilement plusieurs comptes entre eux (corrélation d'identité), reconstituer des habitudes, des centres d'intérêt ou d'anciennes informations personnelles, et cibler des attaques de type *credential stuffing* ou ingénierie sociale.

---

## 1. Mission 0 - Lancer la cible ACME

### Étapes exécutées
1. Clonage du dépôt contenant les ressources du TP :
   ```bash
   git clone [https://github.com/xavierdubruille/secu_tp.git](https://github.com/xavierdubruille/secu_tp.git)
   ```
2. Configuration des droits Docker (`newgrp docker` après ajout au groupe `docker`) et démarrage du conteneur cible dans `secu_tp/TP1-osint/cible` :
   ```bash
   cd secu_tp/TP1-osint/cible && docker compose up -d && docker ps
   ```
3. Vérification du conteneur actif (`tp1-cible-acme`, basé sur `nginx:alpine`, port `8080` exposé) et ouverture de la vitrine locale sur `http://localhost:8080`.

![Clonage du dépôt secu_tp](Captures/5.png)
![Démarrage du conteneur Docker et docker ps](Captures/6.png)
![Vitrine ACME-BE sur localhost:8080 et préparation Docker](Captures/7.png)

---

## 2. Mission 1 - La vitrine (Flags 1 et 2)

### Personnes, rôles, e-mails et informations publiées sur la vitrine
* **Page `equipe.html`** :
  * **Jean Lefevre** - *CEO*
  * **Sophie Maes** - *Responsable IT* (`s.maes@acme-be.example`)
  * **Karim Haddad** - *Développeur* (`k.haddad@acme-be.example`)
  * **Format des adresses e-mail** explicitement indiqué : `premiere lettre du prenom, point, nom, @acme-be.example` (`p.nom@acme-be.example`).
* **Page `blog.html`** :
  * **Déplacement du CEO** : Jean Lefevre représente ACME au salon *EuroElec 2026* à **Munich du 17 au 20 novembre** et sera joignable **uniquement par e-mail** durant cette période.
  * **Projet interne** : Sophie et son équipe préparent la **migration du VPN** (`Photo de la reunion` -> `equipe-2024.jpg`).
  * **Autres liens publics** : photo du siège (`siege.jpg`), rapport public 2025 (`rapport-2025.pdf`) et QR code Wi-Fi invités (`qr.png`).
* **Fichier `robots.txt` et répertoire `/interne-old/`** :
  * `robots.txt` contient `Disallow: /interne-old/` ainsi qu'un commentaire rappelant que `robots.txt` n'interdit rien et ne constitue pas une protection.
  * L'accès à `http://localhost:8080/interne-old/` révèle une ancienne sauvegarde laissée accessible contenant le flag **`ACME{robots_cache_le_backup}`**, une note indiquant que le **webmail** et le **VPN** utilisent le **même couple identifiant / mot de passe que la session Windows** (avec appel à activer la double authentification avant migration), ainsi que la mention de **M. Vandenberghe** (administrateur système ayant fixé un mot de passe admin partagé).
* **Photo `equipe-2024.jpg` (post-it visible à l'image)** :
  * Un post-it jaune collé sur le tableau blanc indique `WiFi invités`, `SSID : ACME-Guest` et le mot de passe / flag **`ACME{zoom_sur_le_post_it}`**.
* **Fichier `files/notes.txt`** :
  * Contient un pense-bête interne (`TODO (MV) : desactiver l'autoindex de /files/...`) et une chaîne base64 étiquetée `jeton de demo (base64)`.

![Page Equipe d'ACME-BE et format des adresses e-mail](Captures/8.png)
![Page Blog d'ACME-BE et absence du CEO](Captures/9.png)
![Consultation de robots.txt](Captures/10.png)
![Post-it visible sur equipe-2024.jpg](Captures/11.png)
![Page /interne-old/ et flag ACME{robots_cache_le_backup}](Captures/12.png)
![Extrait du billet sur le déplacement à Munich](Captures/22.png)
![Extrait de robots.txt](Captures/23.png)

### Réponses aux questions de la Mission 1
* **Informations publiées volontairement vs fuites** :
  * *Publiées volontairement* : noms/rôles de l'équipe sur `equipe.html`, format d'adresse e-mail, annonce du déplacement du CEO à Munich sur `blog.html`, rapport d'activité public 2025.
  * *Fuites / expositions involontaires* : répertoire `/interne-old/` listé dans `robots.txt` révélant l'architecture d'authentification partagée et M. Vandenberghe, mot de passe/flag du Wi-Fi invité visible sur un post-it sur `equipe-2024.jpg`, pense-bête et jeton dans `files/notes.txt`.
* **Pourquoi la différence compte-t-elle ?** Les informations publiées volontairement relèvent de la communication (parfois trop détaillée), tandis que les fuites révèlent des erreurs de configuration, d'hygiène ou de publication (sauvegardes oubliées, mots de passe exposés, notes internes) que l'organisation peut corriger immédiatement par du durcissement et de la sensibilisation.

---

## 3. Mission 2 - Les fichiers parlent (Flags associés aux métadonnées et fichiers)

### Analyse des métadonnées et des fichiers (`exiftool` et inspection)
1. **`siege.jpg`** (`exiftool siege.jpg`) :
   * Appareil et logiciel : `Apple`, `iPhone 13`, logiciel `16.3.1`, date de modification `2025:03:12 08:47:00`.
   * Auteur / organisation : `Artist : Sophie Maes`, `Copyright : ACME`.
   * **Coordonnées GPS** : `50 deg 40' 9.84" N` et `4 deg 36' 51.84" E` (`50°40'09.8"N 4°36'51.8"E`), correspondant à **Ottignies-Louvain-la-Neuve** (code Plus `MJ97+QQ2`), confirmant la localisation du siège.
2. **`rapport-2025.pdf`** (`exiftool rapport-2025.pdf` et lecture du document) :
   * Métadonnées : `Producer : Microsoft Word 2019`, `Author : j.lefevre`, `Title : Rapport ACME 2025`, `Subject : public`, et champ `Keywords` contenant le flag **`ACME{pdf_metadata_auteur}`**.
   * Contenu : extrait public mentionnant un chiffre d'affaires en hausse, un nouveau site e-commerce en préparation et l'adresse `communication@acme-be.example`.
3. **`equipe-2024.jpg`** (`exiftool equipe-2024.jpg`) :
   * Métadonnées : `Image Description : Reunion equipe IT - migration VPN`, `Make : Apple`, `Camera Model Name : iPhone 13`, `Software : ACME PhotoCam 2.0`, `Artist : s.maes`, `Date/Time Original : 2024:11:28 16:05:41`.
4. **Personne non listée sur la vitrine principale** :
   * **M. Vandenberghe** (administrateur système, mentionné dans `/interne-old/`) et les initiales **`MV`** dans `files/notes.txt` n'apparaissent pas sur `equipe.html`.

![Métadonnées EXIF de siege.jpg](Captures/13.png)
![Coordonnées GPS de siege.jpg](Captures/14.png)
![Localisation des coordonnées GPS sur Google Maps](Captures/15.png)
![Métadonnées de rapport-2025.pdf et flag ACME{pdf_metadata_auteur}](Captures/16.png)
![Contenu de rapport-2025.pdf](Captures/17.png)
![Fichier notes.txt sur localhost:8080/files/notes.txt](Captures/18.png)
![Métadonnées EXIF de equipe-2024.jpg](Captures/21.png)

### Réponses aux questions de la Mission 2
* **Pourquoi une photo de téléphone embarque-t-elle une position ?** Les smartphones dotés d'un GPS enregistrent par défaut la latitude et la longitude dans les balises EXIF au moment de la prise de vue afin de faciliter le classement géographique des photos par l'utilisateur ou la galerie.
* **Qu'est-ce qu'un fraudeur peut faire d'un nom de compte Windows ?** Un nom d'utilisateur ou identifiant de compte (comme `j.lefevre`, `s.maes` ou un login Windows) permet de déduire le format des comptes internes, d'orienter des campagnes de phishing ciblé, de tester des mots de passe connus ou par défaut sur des services exposés, ou d'affiner des attaques par force brute / *password spraying* en laboratoire autorisé.

---

## 4. Mission 3 - Les fichiers qui mentent (QR code, Base64 et archive cachée)

### Manipulations et résultats
1. **QR code (`qr.png`)** :
   * `binwalk qr.png` confirme qu'il s'agit d'une image PNG (`246 x 246`) sans archive imbriquée.
   * La commande `zbarimg qr.png` décode le contenu `WIFI:S:ACME-Guest;T:WPA;P:ACME{qr_code_scanne};;` et révèle le flag **`ACME{qr_code_scanne}`**.
2. **Chaîne Base64 (`files/notes.txt`)** :
   * La commande `echo "QUNNRXtiYXNlNjRfZmFjaWxlX2FfbGlyZX0=" | base64 -d` décode la chaîne en clair : **`ACME{base64_facile_a_lire}`**.
3. **Fichier imbriqué dans `logo.png`** :
   * `binwalk logo.png` détecte après l'image PNG (`200 x 120`) un certificat DER x509 v3 (`0x6B4`), des données Zlib (`0x16B3`) et une archive ZIP (`0x1B4D`) contenant `secret.txt`.
   * L'extraction via `binwalk -e logo.png` crée le dossier `_logo.png.extracted` ; `cat secret.txt` affiche le flag **`ACME{binwalk_zip_planque}`**.
   * `binwalk siege.jpg` et `binwalk equipe-2024.jpg` ne montrent pas de fichier compressé/archive imbriqué caché au-delà de l'en-tête JPEG/TIFF/EXIF.

![Décodage du QR code qr.png avec zbarimg](Captures/19.png)
![Décodage Base64 avec base64 -d](Captures/20.png)
![Analyse de siege.jpg avec binwalk](Captures/24.png)
![Analyse de equipe-2024.jpg avec binwalk](Captures/25.png)
![Analyse de qr.png avec binwalk](Captures/26.png)
![Détection d'une archive ZIP dans logo.png avec binwalk](Captures/27.png)
![Extraction avec binwalk -e logo.png](Captures/28.png)
![Lecture de secret.txt et flag ACME{binwalk_zip_planque}](Captures/29.png)

### Réponses aux questions de la Mission 3
* **Quelle différence entre encoder et chiffrer ?**
  * *Encoder* transforme des données selon un format réversible public (ex. Base64, QR code) pour faciliter le transport ou l'affichage, **sans clé secrète** : n'importe qui peut décoder.
  * *Chiffrer* transforme des données à l'aide d'un algorithme cryptographique et d'une **clé** (symétrique ou asymétrique) afin que seules les personnes autorisées possédant la clé puissent retrouver le texte clair.
* **Pourquoi ne jamais se fier à l'extension d'un fichier ?** L'extension (`.png`, `.jpg`, `.pdf`) est une simple convention de nommage modifiable à volonté et ne garantit pas la nature réelle du contenu ni l'absence de données ou d'archives concaténées à la suite du fichier ; il faut vérifier la signature/structure réelle du fichier (ex. `file`, `binwalk`).

---

## 5. Mission 4 - L'entreprise vue des sources publiques en ligne (`ephec.be`)

*Rappel éthique* : toutes les recherches sur `ephec.be` ont été effectuées en **reconnaissance passive** (lecture de sources publiques uniquement, sans scan ni interaction intrusive avec les serveurs de l'EPHEC, et sans ficher d'employés réels).

### 4A. Nom de domaine, WHOIS et DNS (`whois`, `dig`)
* `whois ephec.be` indique le registrar **BELNET** (`https://domains.belnet.be`), les serveurs de noms `ns1.belnet.be`, `ns2.belnet.be`, `ns3.belnet.be` et le verrouillage de transfert `clientTransferProhibited`.
* `dig ephec.be MX +short` retourne `0 ephec-be.mail.protection.outlook.com.`, ce qui indique une messagerie orientée **Microsoft 365 / Exchange Online Protection**.
* `dig ephec.be TXT +short` montre l'enregistrement SPF (`v=spf1 ... include:spf.protection.outlook.com ... -all`) ainsi que des enregistrements de vérification/indices de services tiers.
* **Infrastructure de messagerie et utilité pour un fraudeur** : la présence d'Outlook Protection et d'un SPF strict (`-all`) renseigne sur la passerelle/suite mail utilisée et sur les expéditeurs légitimes autorisés ; un fraudeur peut adapter le thème de connexion d'un leurre (ex. style Microsoft) ou étudier les domaines/sous-domaines associés pour calibrer son prétexte.

### 4B. Sous-domaines via Certificate Transparency (`crt.sh`)
* La recherche sur `crt.sh/?q=EPHEC` liste de nombreux certificats TLS publics révélant des noms de sous-domaines (par exemple `oui.ephec.be`, `toto.ephec.be`, `testephec.ephec.be`, `rds.ephec.be`, `ravada.ephec.be`, `moodleadmin.ephec.be`, `dev.ephec.be`, `ws100.ephec.be`, `wiki.ephec.be`, `ticket.ephec.be`, `projet-accrochage.ephec.be`).
* **Sous-domaines intéressants pour un attaquant** : des noms évoquant l'accès distant ou l'administration (`rds`, `moodleadmin`, `ticket`, `wiki`), des environnements de test ou développement (`dev`, `testephec`, `toto`) ou des applications internes/projets, car ils peuvent exposer des interfaces d'authentification, des versions moins surveillées ou des services de démonstration.

### 4C. Archives historiques (`Wayback Machine`)
* La *Wayback Machine* recense des milliers de captures d'`ephec.be` sur de nombreuses années (ex. capture du 5 février 2015 montrant la composition du conseil d'administration et l'adresse du siège social à Woluwe-Saint-Lambert).
* **Pourquoi une information retirée reste trouvable** : les robots d'archivage (comme ceux d'Internet Archive) copient et conservent des instantanés de pages publiques au fil du temps ; supprimer une page du site actuel n'efface pas rétroactivement les archives déjà enregistrées.

### 4D. Google Dorks et Google Hacking Database
* `site:ephec.be filetype:pdf` permet de repérer des documents PDF publics indexés sur le domaine.
* `site:ephec.be "@ephec.be"` permet d'identifier des adresses e-mail et portails publics (ex. `inscriptions-he@ephec.be`, `https://portail.ephec.be`).
* **Dork le plus rentable / recoupement avec `crt.sh`** : les dorks ciblant les fichiers sensibles/documents (`filetype:pdf`, `filetype:xls`, etc.), répertoires ouverts (`intitle:"index of"`) ou portails d'authentification (`inurl:login` / `inurl:webmail`) sont particulièrement informatifs ; le dork `site:*.ephec.be` (ou la recherche de sous-domaines indexés) recoupe partiellement `crt.sh`, bien que `crt.sh` s'appuie sur les journaux de certificats TLS plutôt que sur l'indexation des pages web. Sur la *Google Hacking Database* (GHDB), les catégories liées aux fichiers exposés, répertoires ouverts et portails de connexion sont à examiner en priorité pour repérer des expositions accidentelles.

### 4E. Reconnaissance passive automatisée (`SpiderFoot`)
* *SpiderFoot v4.0.0* a été lancé en local (`http://127.0.0.1:5001`) avec le scan `EPHEC-Passive` sur `ephec.be` en mode **Passive** uniquement, afin de regrouper passivement des données (domaines/IP/IPv6 affiliés, sites co-hébergés, enregistrements DNS SPF/TXT, etc.) sans sonder directement la cible.

![Requêtes whois et dig sur ephec.be](Captures/31.png)
![Recherche de certificats sur crt.sh](Captures/32.png)
![Archive Wayback Machine de www.ephec.be (2015)](Captures/33.png)
![Calendrier Wayback Machine pour ephec.be](Captures/34.png)
![Google Dork site:ephec.be filetype:pdf](Captures/35.png)
![Google Dork site:ephec.be "@ephec.be"](Captures/36.png)
![Interface SpiderFoot sur 127.0.0.1:5001](Captures/37.png)
![Configuration d'un scan SpiderFoot en mode Passive](Captures/38.png)
![Résultats passifs dans SpiderFoot](Captures/39.png)

---

## 6. Mission 5 - Le profil de la cible

| Question du fraudeur | Réponse | Source |
| :--- | :--- | :--- |
| **Qui dois-je convaincre de faire un virement ?** | La personne du service comptabilité ou finances chargée d'effectuer les virements. | Organigramme et informations de la vitrine ACME (Mission 1) |
| **Au nom de qui vais-je écrire ?** | Jean Lefevre, CEO d'ACME. | Informations de la vitrine ACME (Mission 1) |
| **Quelle adresse e-mail vais-je imiter ? (déduite, pas publiée)** | `j.lefevre@acme-be.example` (déduite du format `p.nom@acme-be.example`). | Mission 1 (`equipe.html` et métadonnées `rapport-2025.pdf`) |
| **Quand frapper ?** | Pendant l'absence professionnelle annoncée du CEO, du **17 au 20 novembre** (salon *EuroElec 2026* à Munich, joignable uniquement par e-mail). | Mission 1 (`blog.html`) |
| **Quels détails internes rendront mon message crédible ? (au moins 2)** | Noms et fonctions de l'équipe (Jean Lefevre, Sophie Maes, Karim Haddad, M. Vandenberghe), déplacement du CEO à Munich, projet de migration VPN, siège à Louvain-la-Neuve (`siege.jpg`) et contexte d'activité (`rapport-2025.pdf`). | Missions 1 et 2 (`equipe.html`, `blog.html`, `siege.jpg`, `rapport-2025.pdf`, `/interne-old/`) |
| **Par quel portail l'employé se connecte-t-il ?** | Le **Webmail** et le **VPN** (partageant les identifiants de session Windows selon la note de `/interne-old/`). | Mission 1 (`blog.html` et `/interne-old/`) |

* **Maillon le plus facile à casser par ACME** : instaurer une **procédure de vérification indépendante hors bande** (appel téléphonique vers un numéro vérifié) et une **double validation** (deux personnes distinctes) pour toute demande de virement ou de modification bancaire, même si le message semble venir du CEO en déplacement.

---

## 7. Mission 6 - Le phishing kit : SET en labo isolé

*Cadre strict* : test effectué uniquement dans la VM locale sur `http://localhost:8080/webmail.html` avec écoute locale `127.0.0.1` et identifiants fictifs (`test` / `test123`), sans envoi de lien ni ciblage d'un service réel.

### Déroulement et observations
* Lancement de *SET* (`setoolkit`), choix de *Social-Engineering Attacks* -> *Website Attack Vectors* -> *Credential Harvester Attack Method* -> *Site Cloner*, avec IP d'écoute `127.0.0.1` et URL clonée `http://localhost:8080/webmail.html`.
* L'inspection via `curl http://127.0.0.1/` et l'affichage côte à côte avec `http://localhost:8080/webmail.html` montrent une page visuellement identique (formulaire e-mail/mot de passe, mise en page, commentaire HTML interne présent dans la source).

![Configuration du Site Cloner dans SET sur 127.0.0.1](Captures/40.png)
![Réponse HTML servie par SET sur 127.0.0.1 avec curl](Captures/41.png)
![Comparaison côte à côte entre le portail original et le clone SET](Captures/42.png)

### Réponses aux questions de la Mission 6
* **(a) Quel seul détail dans le navigateur trahissait la fausse page ?** L'URL affichée dans la barre d'adresse (`http://127.0.0.1/` au lieu de l'adresse légitime `http://localhost:8080/webmail.html`), alors que l'apparence visuelle de la page est identique.
* **(b) Pourquoi la double authentification (MFA) réduit-elle fortement l'intérêt de cette attaque ?** Parce que la capture du mot de passe seul ne suffit plus à ouvrir la session : l'attaquant a besoin d'un second facteur (application TOTP, clé FIDO2/WebAuthn résistante au phishing, validation push) pour se connecter.
* **(c) Pourquoi un gestionnaire de mots de passe vous protège-t-il presque automatiquement ?** Parce qu'il associe les identifiants à l'origine/domaine exact du site légitime et ne propose pas l'auto-remplissage sur un domaine ou une adresse différente.
* **Réflexion personnelle** : la facilité avec laquelle une fausse page peut reproduire l'apparence d'un portail légitime montre qu'il ne faut jamais se fier uniquement à l'aspect visuel ni à l'urgence d'un message, et qu'il faut toujours contrôler l'adresse exacte et utiliser MFA + gestionnaire de mots de passe.

---

## 8. Mission 7 - Se défendre (recommandations et action personnelle)

### 3 recommandations concrètes pour ACME (dont une anti-phishing)
1. **Hygiène de publication, métadonnées et exposition web (fuites de fichiers / `robots.txt` / EXIF)** : supprimer les sauvegardes ou fichiers internes exposés (`/interne-old/`, notes de travail, identifiants/mots de passe Wi-Fi ou jetons dans les fichiers publics), désactiver l'auto-indexation des répertoires inutiles, et nettoyer systématiquement les métadonnées (GPS, auteur, logiciels) des documents et photos avant publication (ex. avec `mat2` et une politique de publication).
2. **Séparation des identifiants et renforcement des accès (comptes / mots de passe partagés)** : mettre fin au partage de mots de passe administrateur et éviter la réutilisation du même mot de passe entre session Windows, webmail et VPN, tout en généralisant l'authentification forte.
3. **Lutte anti-phishing et fraude au CEO (MFA résistant au phishing + double validation financière)** : déployer le MFA sur l'ensemble des comptes (webmail, VPN, messagerie) et imposer une double validation avec vérification hors bande (téléphone) pour toute demande de virement, particulièrement lors des absences de direction.

### Une action pour moi
* Vérifier et activer le **MFA** sur mes comptes importants, ranger mes identifiants dans un **gestionnaire de mots de passe** afin d'éviter la réutilisation de mots de passe ou de pseudos sensibles, et faire le ménage dans mes anciens comptes/profils publics.
