# TP1 - Fiche de renseignement ACME-BE (Baptiste Schraepen)

## Trouvailles

| # | Information | Source (page / fichier) | Méthode (outil, commande) | Fuite volontaire ? |
|---|---|---|---|---|
| 1 | Équipe et rôles : Jean Lefevre (CEO), Sophie Maes (Responsable IT, `s.maes@acme-be.example`), Karim Haddad (Développeur, `k.haddad@acme-be.example`) et format d'adresse `p.nom@acme-be.example` | `http://localhost:8080/equipe.html` | Navigateur web (inspection de la vitrine) | Oui |
| 2 | Déplacement du CEO Jean Lefevre à Munich (salon *EuroElec 2026*) du 17 au 20 novembre, joignable uniquement par e-mail ; migration VPN par l'équipe IT | `http://localhost:8080/blog.html` | Navigateur web (lecture du blog) | Oui |
| 3 | Directive `Disallow: /interne-old/` et rappel que `robots.txt` n'est pas une protection | `http://localhost:8080/robots.txt` | Navigateur web | Oui (fichier public, mais révèle un chemin sensible) |
| 4 | Ancienne sauvegarde `/interne-old/` : webmail et VPN partagent les identifiants de la session Windows ; mention de M. Vandenberghe (admin système, mot de passe admin partagé) | `http://localhost:8080/interne-old/` | Navigateur web | Non (fuite / oubli d'exposition) |
| 5 | Post-it visible sur la photo indiquant `WiFi invités`, SSID `ACME-Guest` et mot de passe / flag `ACME{zoom_sur_le_post_it}` | `http://localhost:8080/files/equipe-2024.jpg` | Inspection visuelle de l'image | Non (fuite visuelle sur photo) |
| 6 | Coordonnées GPS du siège (`50°40'09.8"N 4°36'51.8"E` -> Ottignies-Louvain-la-Neuve), appareil/logiciel (`Apple iPhone 13`, `16.3.1`, modifié le `2025:03:12 08:47:00`), auteur `Sophie Maes` | `siege.jpg` (`http://localhost:8080/files/siege.jpg`) | `exiftool siege.jpg` + Google Maps | Non (métadonnées embarquées) |
| 7 | Auteur `j.lefevre`, producteur `Microsoft Word 2019`, titre `Rapport ACME 2025`, flag dans `Keywords`, plus infos publiques (CA en hausse, projet e-commerce, `communication@acme-be.example`) | `rapport-2025.pdf` (`http://localhost:8080/files/rapport-2025.pdf`) | `exiftool rapport-2025.pdf` + lecture PDF | Non pour les métadonnées / Oui pour le texte public |
| 8 | Description `Reunion equipe IT - migration VPN`, auteur `s.maes`, logiciel `ACME PhotoCam 2.0`, date `2024:11:28 16:05:41` | `equipe-2024.jpg` (`http://localhost:8080/files/equipe-2024.jpg`) | `exiftool equipe-2024.jpg` | Non (métadonnées embarquées) |
| 9 | Pense-bête interne (`TODO (MV) : desactiver l'autoindex de /files/...`) et chaîne base64 étiquetée `jeton de demo (base64)` | `http://localhost:8080/files/notes.txt` | Navigateur web | Non (fuite de note interne) |
| 10 | Contenu du QR code Wi-Fi (`WIFI:S:ACME-Guest;T:WPA;P:ACME{qr_code_scanne};;`) | `qr.png` (`http://localhost:8080/files/qr.png`) | `zbarimg qr.png` et `binwalk qr.png` | Non (exposition du mot de passe Wi-Fi via QR code) |
| 11 | Archive ZIP cachée (`secret.txt`) et certificat DER / données Zlib imbriqués après l'image PNG | `logo.png` (`http://localhost:8080/files/logo.png`) | `binwalk logo.png`, `binwalk -e logo.png`, `cat secret.txt` | Non (fichier imbriqué dans l'image) |
| 12 | Domaine `ephec.be` géré chez BELNET (`ns1/ns2/ns3.belnet.be`), messagerie via `ephec-be.mail.protection.outlook.com` et SPF (`v=spf1 ... -all`) | `ephec.be` (DNS / WHOIS publics) | `whois ephec.be`, `dig ephec.be MX +short`, `dig ephec.be TXT +short` | Oui (données DNS/WHOIS publiques) |
| 13 | Sous-domaines issus des certificats TLS publics (ex. `rds.ephec.be`, `moodleadmin.ephec.be`, `dev.ephec.be`, `wiki.ephec.be`, `ticket.ephec.be`, etc.) et archives anciennes (`web.archive.org`) | `crt.sh` et `web.archive.org` (`ephec.be`) | `crt.sh/?q=EPHEC`, Wayback Machine, Google dorks, SpiderFoot (mode Passive) | Oui (journaux CT et archives publiques) |

## Flags

| # | Flag | Où | Comment |
|---|---|---|---|
| 1 | `ACME{robots_cache_le_backup}` | `http://localhost:8080/interne-old/` (référencé dans `robots.txt`) | Lecture de `robots.txt` puis ouverture de `/interne-old/` dans le navigateur |
| 2 | `ACME{zoom_sur_le_post_it}` | Post-it sur `http://localhost:8080/files/equipe-2024.jpg` | Observation détaillée de l'image `equipe-2024.jpg` |
| 3 | `ACME{pdf_metadata_auteur}` | Champ `Keywords` des métadonnées de `rapport-2025.pdf` | Extraction des métadonnées avec `exiftool rapport-2025.pdf` |
| 4 | `ACME{qr_code_scanne}` | QR code dans `qr.png` | Décodage avec `zbarimg qr.png` |
| 5 | `ACME{base64_facile_a_lire}` | Chaîne base64 dans `http://localhost:8080/files/notes.txt` | Décodage en ligne de commande avec `echo "..." \| base64 -d` |
| 6 | `ACME{binwalk_zip_planque}` | Fichier `secret.txt` dans une archive ZIP cachée au sein de `logo.png` | Analyse et extraction avec `binwalk logo.png` et `binwalk -e logo.png` |

## Le profil de la cible

* **Qui viser** : la personne du service comptabilité ou finances chargée d'exécuter les virements.
* **Au nom de qui** : Jean Lefevre, CEO d'ACME-BE.
* **Quelle adresse imiter** : `j.lefevre@acme-be.example`, déduite du format `p.nom@acme-be.example`.
* **Quand frapper** : du **17 au 20 novembre**, période où le CEO est au salon *EuroElec 2026* à Munich et joignable uniquement par e-mail.
* **Quels détails internes rendent le message crédible** : noms et fonctions de l'équipe (`Jean Lefevre`, `Sophie Maes` en IT, `Karim Haddad` en développement, `M. Vandenberghe` en admin système), déplacement à Munich, migration VPN en cours, siège à Ottignies-Louvain-la-Neuve (`50°40'09.8"N 4°36'51.8"E`) et contexte d'activité (`rapport-2025.pdf`).
* **Par quel portail l'employé se connecte-t-il** : le **Webmail** et le **VPN**, qui partagent les identifiants/mots de passe de session Windows selon la note interne.
* **Maillon le plus facile à casser** : instaurer une double validation et une vérification hors bande (téléphone) pour toute demande de virement reçue par e-mail.

## Le phishing kit (mission 6)

* **Ce qui trahissait le faux portail** : visuellement, le clone généré par SET sur `http://127.0.0.1/` est identique à l'original (`http://localhost:8080/webmail.html`), mais **l'adresse dans la barre d'adresse** (`127.0.0.1` au lieu du domaine/portail légitime) trahit la copie.
* **Pourquoi le MFA protège** : il ajoute un second facteur de vérification au-delà du mot de passe ; un identifiant volé seul ne suffit pas à ouvrir la session sans le second facteur.
* **Pourquoi le gestionnaire de mots de passe protège** : il lie les identifiants à l'origine exacte du site légitime et ne remplit pas automatiquement les champs sur un domaine ou une adresse différente.

## Recommandations pour ACME (3, dont une anti-phishing)

1. **Suppression des fuites et nettoyage des fichiers/métadonnées** : retirer `/interne-old/`, les pense-bêtes et mots de passe/jetons exposés, désactiver l'auto-indexation inutile, et nettoyer les métadonnées (GPS, auteur, logiciel) des documents et images avant mise en ligne (ex. `mat2`).
2. **Fin des mots de passe partagés et cloisonnement des comptes** : supprimer les mots de passe administrateur partagés, éviter la réutilisation des identifiants entre session Windows, webmail et VPN, et appliquer le principe de moindre privilège.
3. **Mesures anti-phishing et anti-fraude au CEO** : déployer le MFA sur l'ensemble des accès (webmail, VPN, messagerie) et imposer une double validation avec contre-appel téléphonique sur un numéro vérifié avant tout virement.

## Une action pour moi

* Activer le MFA sur mes comptes principaux, centraliser mes mots de passe dans un gestionnaire de mots de passe (sans réutilisation) et nettoyer mes anciens comptes/pseudos inutilisés.
