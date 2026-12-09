#!/usr/bin/env python3
"""Relevé quotidien des consommations de la maison : électricité (Linky), gaz (Gazpar) et eau (Iléo).

Lancé chaque matin par GitHub Actions (voir .github/workflows/releve.yml). Les identifiants viennent
des « secrets » du dépôt, transmis en variables d'environnement :

    MOT_DE_PASSE_DONNEES   obligatoire : mot de passe qui chiffre le fichier des consommations
    CONSO_API_TOKEN        électricité : jeton obtenu sur https://conso.boris.sh
    LINKY_PRM              électricité, facultatif : numéro du compteur (lu dans le jeton sinon)
    GRDF_IDENTIFIANT       gaz : adresse e-mail du compte GRDF
    GRDF_MOT_DE_PASSE      gaz : mot de passe du compte GRDF
    GRDF_PCE               gaz, facultatif : numéro du compteur (si le compte n'en a qu'un, inutile)
    ILEO_EMAIL             eau : adresse e-mail du compte Iléo
    ILEO_MOT_DE_PASSE      eau : mot de passe du compte Iléo
    ILEO_CONTRAT           eau, facultatif : numéro de contrat (si le compte en a plusieurs)

Une source sans ses identifiants est simplement ignorée. Les consommations sont ajoutées à l'historique,
puis chiffrées (AES-256-GCM, clé dérivée du mot de passe par PBKDF2-SHA256) dans donnees.enc : le dépôt
est public, mais ce fichier est illisible sans le mot de passe. Le journal de GitHub Actions est public
lui aussi : ce script n'y écrit ni consommation, ni identifiant, ni numéro de compteur.

Code de sortie : 0 si tout va bien, 1 si une source configurée a échoué (GitHub envoie alors un e-mail),
2 ou 3 si rien n'a pu être enregistré.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json
import logging
import os
import re
import sys
import time
import urllib.parse
from pathlib import Path

import requests
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DOSSIER = Path(__file__).resolve().parent
FICHIER = Path(os.environ.get("FICHIER_DONNEES") or DOSSIER.parent / "donnees.enc")
ITERATIONS = 600_000
AGENT = "conso-maison/1.0 (releve quotidien personnel via GitHub Actions)"

# Profondeur de la première récupération, puis des suivantes (les jours déjà connus sont redemandés :
# un jour manqué, par exemple quand un site était en panne, est ainsi rattrapé).
PREMIERE_FOIS_JOURS = {"electricite": 365, "gaz": 365, "eau": 180}
ENSUITE_JOURS = {"electricite": 14, "gaz": 21, "eau": 21}

CONSO_API = "https://conso.boris.sh/api/consommation_quotidienne"


class ErreurSource(Exception):
    """Erreur expliquée, sans donnée personnelle, affichable dans le journal public."""


def env(nom: str) -> str | None:
    valeur = os.environ.get(nom, "").strip()
    return valeur or None


def masquer(texte: str) -> str:
    """Retire d'un message les numéros longs (PRM, PCE, contrat) et le raccourcit."""
    texte = re.sub(r"\d{7,}", "…", str(texte))
    texte = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "…@…", texte)
    return " ".join(texte.split())[:300]


# ---------------------------------------------------------------- chiffrement
def _cle(mot_de_passe: str, sel: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sel, iterations=iterations)
    return kdf.derive(mot_de_passe.encode("utf-8"))


def chiffrer(donnees: dict, mot_de_passe: str) -> dict:
    sel, iv = os.urandom(16), os.urandom(12)
    clair = json.dumps(donnees, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    chiffre = AESGCM(_cle(mot_de_passe, sel, ITERATIONS)).encrypt(iv, clair, None)
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return {"format": "conso-maison", "version": 1, "kdf": "PBKDF2-SHA256", "iterations": ITERATIONS,
            "chiffrement": "AES-256-GCM", "sel": b64(sel), "iv": b64(iv), "donnees": b64(chiffre)}


def dechiffrer(enveloppe: dict, mot_de_passe: str) -> dict:
    sel, iv = base64.b64decode(enveloppe["sel"]), base64.b64decode(enveloppe["iv"])
    cle = _cle(mot_de_passe, sel, int(enveloppe.get("iterations", ITERATIONS)))
    clair = AESGCM(cle).decrypt(iv, base64.b64decode(enveloppe["donnees"]), None)
    return json.loads(clair.decode("utf-8"))


def donnees_vides() -> dict:
    return {
        "version": 1,
        "maj": None,
        "sources": {
            "electricite": {"unite": "kWh", "jours": {}},
            "gaz": {"unite": "kWh", "jours": {}, "m3": {}},
            "eau": {"unite": "L", "jours": {}, "index": {}},
        },
        "etat": {},
    }


def charger(mot_de_passe: str) -> dict:
    if not FICHIER.exists():
        return donnees_vides()
    try:
        donnees = dechiffrer(json.loads(FICHIER.read_text("utf-8")), mot_de_passe)
    except InvalidTag:
        raise SystemExit(
            "ERREUR : le mot de passe MOT_DE_PASSE_DONNEES ne correspond pas au fichier donnees.enc existant. "
            "Remets l'ancien mot de passe dans les secrets, ou supprime donnees.enc pour repartir de zéro. "
            "Rien n'a été modifié.") from None
    modele = donnees_vides()
    for nom, source in modele["sources"].items():  # sources ajoutées dans une version plus récente
        donnees["sources"].setdefault(nom, source)
        for cle, valeur in source.items():
            donnees["sources"][nom].setdefault(cle, valeur)
    donnees.setdefault("etat", {})
    return donnees


def enregistrer(donnees: dict, mot_de_passe: str) -> None:
    temporaire = FICHIER.with_suffix(".tmp")
    temporaire.write_text(json.dumps(chiffrer(donnees, mot_de_passe), separators=(",", ":")) + "\n", "utf-8")
    temporaire.replace(FICHIER)


# ---------------------------------------------------------------- électricité (Conso API)
def prm_du_jeton(jeton: str) -> str:
    """Le jeton Conso API est un JWT dont le champ « sub » donne les compteurs autorisés."""
    try:
        charge = jeton.split(".")[1]
        charge += "=" * (-len(charge) % 4)
        sub = json.loads(base64.urlsafe_b64decode(charge))["sub"]
    except Exception:
        raise ErreurSource("le jeton Conso API est illisible : recopie-le en entier dans le secret CONSO_API_TOKEN")
    prms = sub if isinstance(sub, list) else [sub]
    if len(prms) != 1:
        raise ErreurSource("le jeton donne accès à plusieurs compteurs : indique le bon dans le secret LINKY_PRM")
    return str(prms[0])


def _appel_conso_api(jeton: str, prm: str, debut: dt.date, fin: dt.date) -> dict:
    url = CONSO_API + "?" + urllib.parse.urlencode(
        {"pointId": prm, "dateDebut": debut.isoformat(), "dateFin": fin.isoformat()})
    entetes = {"Authorization": f"Bearer {jeton}", "Accept": "application/json", "User-Agent": AGENT}
    try:
        reponse = requests.get(url, headers=entetes, timeout=90)
    except requests.RequestException as err:
        raise ErreurSource(f"Conso API injoignable ({type(err).__name__})")
    if reponse.status_code == 401:
        raise ErreurSource("Conso API refuse le jeton (401) : il a peut-être expiré, refais l'autorisation sur conso.boris.sh")
    if reponse.status_code >= 400:
        raise ErreurSource(f"Conso API a répondu {reponse.status_code} : {masquer(reponse.text)}")
    try:
        return reponse.json()
    except ValueError:
        raise ErreurSource("réponse illisible de Conso API")


def lire_conso_api(reponse: dict) -> dict[str, float]:
    """Réponse Conso API (format 2026) -> {jour: kWh}."""
    grandeurs = reponse.get("grandeur") or []
    grandeur = next((g for g in grandeurs if g.get("grandeurMetier") == "CONS"), grandeurs[0] if grandeurs else None)
    if grandeur is None:
        return {}
    facteur = {"wh": 0.001, "kwh": 1.0}.get(str(grandeur.get("unite", "Wh")).lower())
    if facteur is None:
        raise ErreurSource(f"unité inattendue dans la réponse Conso API : {grandeur.get('unite')}")
    jours = {}
    for point in grandeur.get("points") or []:
        if point.get("v") in (None, "") or not point.get("d"):
            continue
        jours[str(point["d"])[:10]] = round(float(point["v"]) * facteur, 3)
    return jours


def releve_electricite(nb_jours: int) -> dict:
    jeton = env("CONSO_API_TOKEN")
    prm = env("LINKY_PRM") or prm_du_jeton(jeton)
    fin = dt.date.today()  # exclue : les données s'arrêtent à la veille
    debut = fin - dt.timedelta(days=nb_jours)
    try:
        return {"jours": lire_conso_api(_appel_conso_api(jeton, prm, debut, fin))}
    except ErreurSource as err:
        if nb_jours <= 31 or " 400 " not in f" {err} ":
            raise
    # Période refusée (trop longue ?) : on redemande par tranches de 30 jours, une seule fois.
    jours, morceau = {}, debut
    while morceau < fin:
        suivant = min(morceau + dt.timedelta(days=30), fin)
        jours.update(lire_conso_api(_appel_conso_api(jeton, prm, morceau, suivant)))
        morceau = suivant
        time.sleep(1)
    return {"jours": jours}


# ---------------------------------------------------------------- gaz (GRDF, avec pygazpar)
def releve_gaz(nb_jours: int) -> dict:
    import pygazpar

    identifiant, mot_de_passe, pce = env("GRDF_IDENTIFIANT"), env("GRDF_MOT_DE_PASSE"), env("GRDF_PCE")
    types = [None, pygazpar.ConsumptionType.PUBLISHED]  # « informative » par défaut, puis « publiée » si vide
    try:
        for type_conso in types:
            options = {"username": identifiant, "password": mot_de_passe}
            if type_conso is not None:
                options["consumption_type"] = type_conso
            with pygazpar.Client(pygazpar.JsonWebDataSource(**options)) as client:
                if not pce:
                    compteurs = client.get_pce_identifiers()
                    if len(compteurs) != 1:
                        raise ErreurSource(f"le compte GRDF a {len(compteurs)} compteurs : indique le bon dans le secret GRDF_PCE")
                    pce = compteurs[0]
                lectures = client.load_readings_since(
                    pce_identifier=pce, last_n_days=nb_jours, frequencies=[pygazpar.Frequency.DAILY])
            jours, m3 = {}, {}
            for lecture in lectures.get(pygazpar.Frequency.DAILY) or []:
                jour = lecture.start_date.isoformat()
                if lecture.energy_kwh is not None:
                    jours[jour] = round(float(lecture.energy_kwh), 3)
                if lecture.volume_m3 is not None:
                    m3[jour] = round(float(lecture.volume_m3), 3)
            if jours or m3:
                return {"jours": jours, "m3": m3}
        return {"jours": {}, "m3": {}}
    except pygazpar.LoginError:
        raise ErreurSource("GRDF a refusé l'identification : vérifie GRDF_IDENTIFIANT et GRDF_MOT_DE_PASSE "
                           "(connexion à tester sur monespace.grdf.fr)")
    except pygazpar.RateLimitError:
        raise ErreurSource("GRDF limite les appels pour le moment (erreur 429) : nouvel essai demain")
    except pygazpar.UnknownPceError:
        raise ErreurSource("numéro de compteur GRDF inconnu : vérifie le secret GRDF_PCE")
    except pygazpar.PyGazparError as err:
        raise ErreurSource(f"erreur GRDF : {masquer(err)}")


# ---------------------------------------------------------------- eau (Iléo)
# Le portail Iléo est lent : on lui demande des tranches d'un mois plutôt que six mois d'un coup, et on
# réessaie après une pause quand il répond « serveur indisponible » (erreur 5xx ou délai dépassé).
# Un refus d'identification, lui, n'est jamais réessayé (pour ne pas risquer un blocage du compte).
ILEO_TRANCHE_JOURS = 31
ILEO_PAUSES = (20, 60)  # secondes d'attente avant le 2e puis le 3e essai


async def _ileo_avec_essais(appel):
    from ileo.models import IleoConnectionError

    for pause in (*ILEO_PAUSES, None):
        try:
            return await appel()
        except IleoConnectionError:
            if pause is None:
                raise
            await asyncio.sleep(pause)


async def _lire_ileo(email: str, mot_de_passe: str, contrat: str | None, debut: dt.date, fin: dt.date,
                     etape: dict):
    import aiohttp
    from ileo.api import IleoClient

    async with aiohttp.ClientSession() as session:
        client = IleoClient(session, email, mot_de_passe, contract=contrat)
        etape["nom"] = "à la connexion"
        await _ileo_avec_essais(client.async_login)
        lectures = []
        tranche = debut
        while tranche <= fin:
            fin_tranche = min(tranche + dt.timedelta(days=ILEO_TRANCHE_JOURS - 1), fin)
            etape["nom"] = f"pendant l'export du {tranche:%d/%m/%Y} au {fin_tranche:%d/%m/%Y}"
            lectures += await _ileo_avec_essais(
                lambda a=tranche, b=fin_tranche: client.async_get_readings(a, b))
            tranche = fin_tranche + dt.timedelta(days=1)
        return lectures


def releve_eau(nb_jours: int) -> dict:
    sys.path.insert(0, str(DOSSIER))
    from ileo.models import IleoAuthError, IleoConnectionError, IleoContractError, IleoError

    fin = dt.date.today()
    debut = fin - dt.timedelta(days=nb_jours)
    etape = {"nom": ""}
    try:
        lectures = asyncio.run(_lire_ileo(env("ILEO_EMAIL"), env("ILEO_MOT_DE_PASSE"), env("ILEO_CONTRAT"),
                                          debut, fin, etape))
    except IleoAuthError:
        raise ErreurSource("Iléo a refusé l'identification : vérifie ILEO_EMAIL et ILEO_MOT_DE_PASSE")
    except IleoContractError:
        raise ErreurSource("ce contrat n'est pas sur le compte Iléo : vérifie le secret ILEO_CONTRAT")
    except IleoConnectionError as err:
        essais = len(ILEO_PAUSES) + 1
        raise ErreurSource(f"portail Iléo injoignable {etape['nom']}, {essais} essais : {masquer(err)}")
    except IleoError as err:
        raise ErreurSource(f"réponse inattendue du portail Iléo {etape['nom']} : {masquer(err)}")
    jours, index = {}, {}
    for lecture in lectures:
        jour = lecture.day.isoformat()
        if lecture.consumption is not None:
            jours[jour] = round(lecture.consumption)
        if lecture.index is not None:
            index[jour] = round(lecture.index)
    # Jour sans consommation mais avec index : différence avec l'index de la veille.
    for jour, valeur in index.items():
        veille = (dt.date.fromisoformat(jour) - dt.timedelta(days=1)).isoformat()
        if jour not in jours and veille in index and valeur >= index[veille]:
            jours[jour] = round(valeur - index[veille])
    return {"jours": jours, "index": index}


# ---------------------------------------------------------------- programme principal
SOURCES = [
    ("electricite", "Électricité (Linky)", ["CONSO_API_TOKEN"], releve_electricite),
    ("gaz", "Gaz (GRDF)", ["GRDF_IDENTIFIANT", "GRDF_MOT_DE_PASSE"], releve_gaz),
    ("eau", "Eau (Iléo)", ["ILEO_EMAIL", "ILEO_MOT_DE_PASSE"], releve_eau),
]


def main() -> int:
    # Les bibliothèques ne doivent rien écrire dans le journal public (adresses, numéros de compteur...).
    logging.basicConfig(level=logging.CRITICAL)
    mot_de_passe = env("MOT_DE_PASSE_DONNEES")
    if not mot_de_passe:
        print("ERREUR : le secret MOT_DE_PASSE_DONNEES est vide : rien n'est enregistré.")
        return 2
    try:
        donnees = charger(mot_de_passe)
    except SystemExit as arret:
        print(arret)
        return 3

    maintenant = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    echecs = 0
    for cle, nom, requis, fonction in SOURCES:
        etat = donnees["etat"].setdefault(cle, {})
        source = donnees["sources"][cle]
        if not all(env(v) for v in requis):
            etat.update(statut="non configuré", date=maintenant, message="identifiants absents des secrets")
            print(f"{nom} : non configuré, ignoré.")
            continue
        nb_jours = ENSUITE_JOURS[cle] if source["jours"] else PREMIERE_FOIS_JOURS[cle]
        try:
            recu = fonction(nb_jours)
        except ErreurSource as err:
            echecs += 1
            etat.update(statut="erreur", date=maintenant, message=str(err))
            print(f"{nom} : ÉCHEC – {err}")
            continue
        except Exception as err:  # erreur imprévue : on garde les autres sources
            echecs += 1
            message = f"erreur imprévue ({type(err).__name__}) : {masquer(err)}"
            etat.update(statut="erreur", date=maintenant, message=message)
            print(f"{nom} : ÉCHEC – {message}")
            continue
        nouveaux = sum(1 for j in recu["jours"] if j not in source["jours"])
        for champ, valeurs in recu.items():
            source.setdefault(champ, {}).update(valeurs)
        dernier = max(source["jours"]) if source["jours"] else None
        etat.update(statut="ok", date=maintenant, message="", dernier_jour=dernier, recus=len(recu["jours"]))
        if dernier:
            etat["dernier_succes"] = maintenant
        print(f"{nom} : OK – {len(recu['jours'])} jours reçus dont {nouveaux} nouveaux ; "
              f"{len(source['jours'])} jours au total.")

    donnees["maj"] = maintenant
    enregistrer(donnees, mot_de_passe)
    print(f"Fichier chiffré enregistré ({FICHIER.name}).")
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
