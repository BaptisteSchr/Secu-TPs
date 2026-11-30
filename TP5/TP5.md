# TP5 - Sécurité web : quand l'application vous croit sur parole

## Informations générales

* **Cible :** OWASP Juice Shop (`bkimminich/juice-shop:v20.3.0`), exécuté en local sur `http://127.0.0.1:3001` (`127.0.0.1:3001`)
* **Poste de travail :** VM Kali Linux (`kali-linux-2026.2-vmware-amd64`) sous VMware Workstation, navigateur Firefox, Burp Suite Community Edition, `ffuf`, et `https://htmledit.squarefree.com`
* **Contexte et incidents de séance :**
  * Instabilité de la VM / rechargement en boucle observé en cours de route, ayant nécessité un redémarrage de la VM et une réinitialisation de session/base de données (recréation du compte `test@gmail.com` et réinitialisation de l'affichage du Score Board en cours de route).
  * Arrêt et suppression propres du conteneur Juice Shop (`768231b5e9e5`) en fin de TP via `docker stop` et `docker rm`.

---

## Mission 1 - Regarder le panier d'un autre client (IDOR - A01)

* **Objectif :** Accéder au panier d'un autre utilisateur en modifiant l'identifiant de panier (`bid`) côté client, illustrant une faille **IDOR** (*Insecure Direct Object Reference*, catégorie **A01 Broken Access Control**).
* **Démarche et preuves :**
  1. Connexion sur `http://127.0.0.1:3001`, ajout de produits au panier (`/#/basket`) et inspection du **Stockage de session** dans les DevTools du navigateur (`bid = 5`, `itemTotal = 54.93000000000001`, résolution de **View Basket** avec le flag `aac58cc7ac1d092f7d1a08dcd826b64554e6ad5b`).
  2. Modification de `bid` à `6` dans le stockage de session, affichant un autre panier (`itemTotal = 2.88`, *Apple Juice (1000ml)* à `1.99¤` et *Apple Pomace* à `0.89¤`).
* **Ce qui manquait côté serveur :** Le serveur s'est fié à un identifiant envoyé par le client (`bid`) sans vérifier à chaque requête que ce panier appartenait bien à l'utilisateur authentifié.

![Mission 1 - IDOR panier bid 5](captures/1.png)
![Mission 1 - IDOR panier bid 6](captures/2.png)

---

## Mission 2 - Se connecter en administrateur (Mot de passe faible & absence de rate limiting - A07)

* **Objectif :** Compromettre le compte administrateur sans injection, en exploitant un mot de passe faible et l'absence de limitation des tentatives (**A07 Authentication Failures**).
* **Démarche et preuves :**
  1. Repérage de l'adresse e-mail de l'administrateur (`admin@juice-sh.op`) dans les avis produits sur `http://127.0.0.1:3001/#/search`.
  2. Création d'une wordlist `/tmp/mini_rockyou.txt` (`123456`, `password`, `admin`, `admin123`, `juice123`) et exécution de `ffuf` en `POST` sur `http://127.0.0.1:3001/rest/user/login` (`-H "Content-Type: application/json"`, `-d '{"email":"admin@juice-sh.op","password":"FUZZ"}'`, `-fc 401`) depuis `/home/kali/secu_tp/TP5-web-owasp-2-controle-acces/ressources`. Le mot de passe `admin123` retourne `[Status: 200, Size: 784]` sans blocage ni ralentissement.
  3. Connexion effective avec `admin@juice-sh.op` vérifiée dans le menu latéral.

![Mission 2 - Email admin dans les avis](captures/3.png)
![Mission 2 - Brute force ffuf](captures/4.png)
![Mission 2 - Connexion admin](captures/5.png)

---

## Mission 2b - Rester admin avec son propre compte (Mass Assignment)

* **Objectif :** Obtenir un compte administrateur personnel afin de conserver l'accès même si le mot de passe du compte admin d'origine est changé (*Mass Assignment*, rapproché de **T1136 Create Account** / **T1078 Valid Accounts**).
* **Démarche et preuves :**
  1. Interception / rejeu dans Burp Suite Repeater de la requête d'inscription pour `test@gmail.com` en ajoutant `"role": "admin"` dans le corps JSON.
  2. Validation de la création et de la connexion du compte `test@gmail.com` avec privilèges administrateur (bannière **User Registration** - *Register as a user with administrator privileges.*).
* **Ce qui manquait côté serveur :** Le serveur a accepté et recopié un champ sensible (`role`) fourni par le client au lieu de le fixer côté serveur via une liste blanche stricte des champs autorisés à l'inscription.

![Mission 2b - Mass Assignment Burp](captures/6.png)
![Mission 2b - Compte admin créé](captures/7.png)

---

## Rappel (TP4) - La page d'administration (`/#/administration`)

* **Point clé retenu :** Cacher une interface côté client (retirer un lien du menu ou filtrer uniquement via un guard Angular lisant le rôle dans le jeton) relève de la *security by obscurity* et non d'un contrôle d'accès. L'autorisation doit être vérifiée côté serveur sur chaque requête/ressource selon le principe du *deny by default*.

---

## Mission 3 - Passer une commande qui vous enrichit (Logique métier - A06)

* **Objectif :** Exploiter une faille de logique métier / conception (**A06 Insecure Design**) en envoyant une quantité négative pour obtenir un total négatif.
* **Démarche et preuves :**
  1. Interception dans Burp Proxy de la requête `PUT http://127.0.0.1:3001/api/BasketItems/11` et modification de `"quantity"` à `-100`.
  2. Affichage du panier sur `/#/basket` avec une quantité de `-100` et un *Total Price* de `-199¤`, ainsi que la bannière **Error Handling** (*Provoke an error that is neither very gracefully nor consistently handled.*) avec le flag `abed883e2227334bd2ffb97dd313551752944d04`.
  3. Passage de la commande jusqu'à `/#/order-completion/1aed-58374f861a7f9910` avec un total de `-199.00¤` pour *Apple Juice (1000ml)* (`1.99¤` × `-100`), validant **Payback Time** (*Place an order that makes you rich.*) avec le flag `17890691e2a262d4cd3a11fac3481ff4d7ac104`.

![Mission 3 - Quantité négative Burp](captures/8.png)
![Mission 3 - Panier total négatif](captures/9.png)
![Mission 3 - Commande validée Payback Time](captures/10.png)

---

## Compétition - Déposer un produit dans le panier d'un autre (HTTP Parameter Pollution - HPP)

* **Objectif :** Contourner le contrôle d'appartenance du panier lors d'un ajout (`POST /api/BasketItems`) en dupliquant le paramètre `BasketId` (*HTTP Parameter Pollution*).
* **Démarche et preuves :**
  1. Requête `POST` vers `/api/BasketItems` dans Burp Repeater avec `"ProductId": 1`, `"BasketId": "1"`, `"quantity": 1`.
  2. Rejeu vers un identifiant de panier non autorisé refusé par le serveur avec `HTTP/1.1 401 Unauthorized` et `{'error' : 'Invalid BasketId'}`.
  3. Duplication du paramètre `BasketId` dans le corps JSON (`"BasketId": "6"` suivi de `"BasketId": "2"`).
  4. Réponse `HTTP/1.1 200 OK` avec `"status":"success"`, `"id":13, "ProductId":1, "BasketId":"2", "quantity":1`, validant le défi **Manipulate Basket** (*Put an additional product into another user's shopping basket.*) avec le flag `8866dec7beeab18cfb8d750c538536bee7c6d770`.

![Compétition HPP - Requête initiale](captures/11.png)
![Compétition HPP - Refus 401 Invalid BasketId](captures/12.png)
![Compétition HPP - Duplication BasketId](captures/13.png)
![Compétition HPP - Réponse 200 OK](captures/14.png)
![Compétition HPP - Défi Manipulate Basket validé](captures/15.png)

---

## Compétition - Changer le nom d'un autre utilisateur (CSRF sur `/profile`)

* **Objectif :** Déclencher une modification de `username` sur `http://127.0.0.1:3001/profile` depuis une origine externe (`https://htmledit.squarefree.com`) sans jeton anti-CSRF.
* **Démarche et preuves :**
  1. Profil initial (`test@gmail.com`, `role: customer`) affiché avec `baptiste_test` sur `http://127.0.0.1:3001/profile`.
  2. Préparation du formulaire HTML `POST` vers `http://127.0.0.1:3001/profile` avec `target="_blank"` et `<input type="hidden" name="username" value="baptiste_csrf_ok" />` sur `https://htmledit.squarefree.com`.
  3. Soumission et rechargement (`F5`) de `http://127.0.0.1:3001/profile`, confirmant la mise à jour du nom d'utilisateur en `baptiste_csrf_ok`.
  4. **Remarques techniques :** La contrainte `SameSite=Lax` sur les cookies de session et le blocage d'encadrement (`iframe`) de `127.0.0.1` dans l'aperçu ont nécessité de vérifier l'état de session et d'ouvrir la soumission via `target="_blank"`. La défense principale reste un jeton anti-CSRF imprévisible lié à la session, complété par `SameSite` et la vérification de l'origine.

![Compétition CSRF - Profil initial](captures/16.png)
![Compétition CSRF - Formulaire htmledit](captures/17.png)
![Compétition CSRF - Profil modifié baptiste_csrf_ok](captures/18.png)

---

## Démonstration (Waw) - Forger votre identité dans le jeton (JWT)

* **Principe :** Un jeton **JWT** est encodé en Base64URL (pas chiffré) et envoyé à chaque requête. Si l'application accepte `alg:none` ou ne vérifie pas la signature côté serveur, l'identité (ex. l'e-mail) peut être modifiée.
* **Points clés retenus :**
  * La signature d'un jeton de session doit être générée et **vérifiée côté serveur**.
  * Un jeton `alg:none` (sans signature valide) **doit être rejeté**.
  * **Aucun secret** ne doit être placé dans un JWT, car il est lisible par tous.

---

## Deux catégories de plus à nommer (A10 et A02)

* **A10 - Mishandling of Exceptional Conditions (`http://127.0.0.1:3001/rest/qwertz`) :** L'accès à la route inexistante `/rest/qwertz` renvoie une erreur `500 Error: Unexpected path: /rest/qwertz` exposant `OWASP Juice Shop (Express ^4.22.1)`, les chemins internes (`/juice-shop/build/...`) et la *stack trace* complète. En production, les détails techniques internes ne doivent pas être exposés au client.
* **A02 - Security Misconfiguration (`http://127.0.0.1:3001/metrics`) :** L'endpoint `/metrics` expose directement des métriques internes au format Prometheus (`juiceshop_llm_*`, `file_uploads_count`, `http_requests_count` avec `5XX`/`2XX`/`3XX`/`4XX`, `juiceshop_startup_duration_seconds`, `process_cpu_*`) sans contrôle d'accès. Un endpoint de supervision interne doit être protégé et restreint.

![A10 - Erreur 500 stack trace /rest/qwertz](captures/19.png)
![A02 - Endpoint /metrics exposé](captures/20.png)
