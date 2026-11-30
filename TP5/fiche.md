# Fiche de révision - Contrôle d'accès, logique métier, sessions & OWASP Top 10 2025

## 1. Authentification vs Autorisation

* **Authentification :** Prouver **qui** l'on est (ex. connexion via identifiant/mot de passe ou jeton de session).
* **Autorisation :** Déterminer **ce que l'on a le droit de faire ou de voir** une fois authentifié (vérification des droits et de l'appartenance de la ressource côté serveur, à chaque requête, selon le principe du *deny by default*).
* **Règle d'or :** Ne jamais faire confiance à une donnée venant du client (identifiant `bid`/`BasketId`, champ `role`, quantité/prix, jeton non vérifié) ni se contenter de cacher une page côté client (`/#/administration`).

---

## 2. Synthèse des failles et défenses (TP5)

| Scénario / Défi | Catégorie / Notion | Ce qui l'a permise | Défense côté serveur / application | Captures |
| :--- | :--- | :--- | :--- | :--- |
| **Panier d'un autre client** (`bid`) | **IDOR** - **A01 Broken Access Control** | Identifiant `bid` modifiable côté client sans contrôle d'appartenance du panier à chaque requête. | Vérifier systématiquement côté serveur que la ressource appartient à l'utilisateur connecté. | `1.png`, `2.png` |
| **Connexion admin** (`ffuf` + `rockyou`) | **A07 Authentication Failures** | Mot de passe faible (`admin123`) et aucune limitation/ralentissement des tentatives (`rate limiting`). | Politique de mot de passe robuste, *rate limiting* / verrouillage progressif, MFA, hachage lent et salé (*bcrypt* / *Argon2*), pas de compte par défaut. | `3.png`, `4.png`, `5.png` |
| **Compte admin fabriqué** (`POST /api/Users`) | **Mass Assignment** (ATT&CK `T1136` / `T1078`) | Le serveur accepte et recopie le champ `"role": "admin"` envoyé dans le corps JSON. | Fixer les champs sensibles (`role`) côté serveur et n'accepter que les champs explicitement autorisés (liste blanche). | `6.png`, `7.png` |
| **Commande à total négatif** (`quantity: -100`) | **A06 Insecure Design** (logique métier) | Quantité négative acceptée produisant un montant négatif (`-199.00¤`). | Valider les règles métier côté serveur (ex. `quantité > 0`, `total >= 0`), pas seulement le type numérique. | `8.png`, `9.png`, `10.png` |
| **Ajout dans le panier d'un autre** (`BasketId` dupliqué) | **HPP** (*HTTP Parameter Pollution*) | Deux paramètres `BasketId` traités différemment entre contrôle et enregistrement. | Rejeter les paramètres dupliqués et vérifier l'autorisation sur l'objet/session côté serveur. | `11.png`–`15.png` |
| **Changement de nom via site tiers** (`/profile`) | **CSRF** (*Cross-Site Request Forgery*) | Requête `POST` inter-origine acceptée sans jeton anti-CSRF (avec contrainte `SameSite=Lax` et `target="_blank"` lors du test). | Exiger un jeton anti-CSRF imprévisible lié à la session pour les actions sensibles ; compléter par `SameSite` et contrôle d'origine. | `16.png`, `17.png`, `18.png` |
| **Erreur `/rest/qwertz`** | **A10 Mishandling of Exceptional Conditions** | Message d'erreur `500` exposant Express `^4.22.1`, chemins internes et *stack trace*. | Désactiver l'exposition des *stack traces* en production, renvoyer un message générique et journaliser côté serveur. | `19.png` |
| **Endpoint `/metrics`** | **A02 Security Misconfiguration** | Métriques internes Prometheus exposées sans authentification ni restriction réseau. | Protéger l'accès aux endpoints de supervision (authentification, réseau/port restreint, exposition minimale). | `20.png` |

---

## 3. Points essentiels sur les JWT (Examen)

* **Base64 ≠ chiffrement :** un JWT est encodé en Base64URL et lisible par tous ; **ne jamais y stocker de secret**.
* **Signature obligatoire :** le jeton doit être signé et **sa signature vérifiée côté serveur** à chaque requête.
* **Rejet de `alg:none` :** tout jeton sans signature valide ou utilisant `alg:none` **doit être rejeté**.
