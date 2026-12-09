# Consommations de la maison

Chaque matin, GitHub récupère automatiquement les consommations de la veille et les ajoute à l'historique :

- **électricité** (compteur Linky, via [Conso API](https://conso.boris.sh)) ;
- **gaz** (compteur Gazpar, via le site de GRDF) ;
- **eau** (télérelève Iléo, via l'espace client mel-ileo.fr).

La page `index.html` les affiche jour par jour, avec les comparaisons (veille, 7 jours, mois, 12 mois).
Pour l'électricité, chaque barre est partagée entre **heures pleines et heures creuses**, d'après les index
HP/HC qu'Enedis relève chaque jour (calendrier du fournisseur) ; le relevé vérifie que HP + HC retombe sur le
total du jour. Les prix HP et HC saisis sur la page donnent le coût estimé.

Le dépôt est public, mais **les consommations ne sont lisibles qu'avec ton mot de passe**. Elles sont enregistrées
chiffrées dans `donnees.enc` (AES-256-GCM). Les identifiants Enedis, GRDF et Iléo sont rangés dans les « secrets »
du dépôt, que personne ne peut lire, pas même toi une fois enregistrés.

## Contenu

| Fichier | Rôle |
|---|---|
| `index.html` | la page de suivi |
| `.github/workflows/releve.yml` | le déclenchement automatique chaque matin |
| `releve/releve.py` | le programme qui récupère et chiffre les consommations |
| `releve/requirements.txt` | les bibliothèques dont il a besoin |
| `releve/ileo/` | le client Iléo, repris de [ha-ileo](https://github.com/guikbsx/ha-ileo) (licence MIT) |
| `donnees.enc` | créé au premier relevé : l'historique chiffré |

## Installation

### 1. Créer le dépôt

Sur GitHub : **New repository**, nom par exemple `conso`, **Public** (obligatoire pour GitHub Pages en compte gratuit),
puis **Create repository**.

### 2. Envoyer les fichiers

Dans le dépôt : **Add file → Upload files**, glisse **tout le contenu** du dossier décompressé
(`index.html`, `README.md`, les dossiers `releve` et `.github`), puis **Commit changes**.

Vérifie ensuite que le fichier `.github/workflows/releve.yml` apparaît bien dans le dépôt. S'il manque (certains
systèmes masquent les dossiers qui commencent par un point) : **Add file → Create new file**, tape le nom
`.github/workflows/releve.yml` (les `/` créent les dossiers), colle le contenu du fichier, puis **Commit changes**.

### 3. Préparer les accès

- **Électricité** : va sur [conso.boris.sh](https://conso.boris.sh), donne ton accord (connexion à ton compte Enedis),
  puis copie le **jeton** affiché à la fin (une longue suite de caractères avec deux points).
- **Gaz** : l'adresse e-mail et le mot de passe de ton compte [GRDF](https://monespace.grdf.fr). Vérifie d'abord
  qu'ils fonctionnent en te connectant sur le site.
- **Eau** : l'adresse e-mail et le mot de passe de ton espace client [Iléo](https://www.mel-ileo.fr).
- **Mot de passe des données** : invente-le. C'est lui que tu taperas pour ouvrir la page. Le fichier chiffré est
  public : choisis un mot de passe **long** (par exemple quatre mots sans rapport entre eux, plus de 16 caractères)
  et différent de tes autres mots de passe.

### 4. Enregistrer les secrets

Dans le dépôt : **Settings → Secrets and variables → Actions → New repository secret**. Crée un secret par ligne
(le nom exactement comme écrit, la valeur sans espace avant ni après) :

| Nom du secret | Valeur | |
|---|---|---|
| `MOT_DE_PASSE_DONNEES` | le mot de passe des données | obligatoire |
| `CONSO_API_TOKEN` | le jeton de Conso API | électricité |
| `GRDF_IDENTIFIANT` | l'e-mail du compte GRDF | gaz |
| `GRDF_MOT_DE_PASSE` | le mot de passe GRDF | gaz |
| `ILEO_EMAIL` | l'e-mail du compte Iléo | eau |
| `ILEO_MOT_DE_PASSE` | le mot de passe Iléo | eau |
| `LINKY_PRM` | numéro du compteur Linky | facultatif |
| `GRDF_PCE` | numéro du compteur de gaz | facultatif (si le compte en a plusieurs) |
| `ILEO_CONTRAT` | numéro de contrat Iléo | facultatif (si le compte en a plusieurs) |

Une énergie dont les secrets manquent est simplement ignorée : tu peux commencer avec une seule.

### 5. Lancer le premier relevé

Onglet **Actions** du dépôt. Si GitHub le demande, clique sur le bouton qui active les workflows. Choisis
**Relevé des consommations** à gauche, puis **Run workflow → Run workflow**. Au bout d'une à deux minutes, ouvre
l'exécution, puis l'étape **Récupérer les consommations** : chaque énergie affiche `OK – … jours reçus` ou un
message d'échec qui explique quoi corriger.

Le premier relevé remonte jusqu'à 12 mois en arrière (6 mois pour l'eau, la limite d'Iléo). Ensuite, le relevé se
fait seul chaque matin vers 8 h 15 (9 h 15 en été).

### 6. Publier la page

**Settings → Pages**, Source **Deploy from a branch**, branche **main**, dossier **/ (root)**, **Save**. Quelques
minutes plus tard, la page est à l'adresse `https://ton-pseudo.github.io/conso/`. Tape le mot de passe des données ;
coche « Se souvenir sur cet appareil » pour ne plus avoir à le taper (à éviter sur un appareil partagé).

## En cas de problème

- **GitHub envoie un e-mail « Run failed »** : une des énergies a échoué ce matin-là. Les autres ont quand même été
  enregistrées, et la page affiche le message d'erreur en rouge. Un site en panne un jour est rattrapé le lendemain :
  chaque relevé redemande les 2 à 3 dernières semaines.
- **« Conso API refuse le jeton »** : refais l'autorisation sur conso.boris.sh et remplace le secret `CONSO_API_TOKEN`.
- **« GRDF a refusé l'identification »** ou **« Iléo a refusé l'identification »** : vérifie l'identifiant et le mot de
  passe sur le site concerné, puis mets à jour le secret.
- **Le relevé ne tourne plus** (la page signale plus de 36 h sans relevé) : onglet **Actions**, vérifie que le
  workflow n'est pas désactivé (GitHub désactive les tâches planifiées d'un dépôt resté inactif 60 jours).
- **Changer le mot de passe des données** : il faut repartir de zéro. Supprime `donnees.enc` du dépôt, change le
  secret, puis relance un relevé (l'historique est redemandé sur 12 mois, 6 pour l'eau).

## Confidentialité

- Le journal des exécutions (onglet Actions) est public. Le programme n'y écrit ni consommation, ni identifiant, ni
  numéro de compteur, seulement le nombre de jours reçus.
- Les secrets ne sont transmis qu'au programme du relevé. GitHub les masque s'ils apparaissaient dans le journal.
- Sur la page, le mot de passe ne quitte pas ton navigateur : le déchiffrement se fait sur ton appareil.

## Crédits

- Électricité : [Conso API](https://github.com/bokub/conso-api) de bokub (service gratuit : un seul passage
  par jour, entre 6 h et 10 h, comme recommandé).
- Gaz : [pygazpar](https://github.com/ssenart/pygazpar) de Stéphane Senart (licence MIT).
- Eau : client Iléo de [ha-ileo](https://github.com/guikbsx/ha-ileo) (licence MIT, fichiers repris sans
  modification dans `releve/ileo/`).
