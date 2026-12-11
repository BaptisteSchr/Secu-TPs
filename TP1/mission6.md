MISSION 6 - PHISHING : CLONAGE D'UNE PAGE WEBMAIL

1. Comparaison des deux pages

La page originale ACME Webmail et la page clonée par SET présentent la même apparence visuelle. Les champs de connexion, le titre et la mise en page sont identiques.

2. Quel détail du navigateur trahit la fausse page ?

La barre d'adresse du navigateur permet de repérer la différence. La page originale utilise l'adresse http://localhost:8080/webmail.html, tandis que la copie est accessible via http://127.0.0.1/.

Même si les deux pages se ressemblent, elles ne proviennent pas de la même adresse. C'est un indice permettant de repérer une tentative de phishing.

3. Pourquoi le MFA réduit-il l'intérêt du phishing ?

Le MFA (authentification multifacteur) ajoute une deuxième étape de vérification. Un attaquant qui connaît uniquement le mot de passe ne peut donc normalement pas accéder au compte. Il lui faudrait également obtenir ou contourner le deuxième facteur.

4. Pourquoi un gestionnaire de mots de passe protège-t-il presque automatiquement ?

Un gestionnaire de mots de passe vérifie généralement le domaine du site avant de proposer les identifiants enregistrés. Si l'adresse du site est différente de celle du véritable service, il ne propose normalement pas de remplir automatiquement les identifiants.

5. Réflexion personnelle

Ce qui m'a le plus surpris est la facilité avec laquelle une fausse page de connexion peut reproduire l'apparence du véritable site. Un utilisateur peut facilement se laisser tromper s'il ne vérifie pas l'adresse dans la barre du navigateur. Cet exercice montre qu'il faut toujours vérifier le domaine avant de saisir ses identifiants.