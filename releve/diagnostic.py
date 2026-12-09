#!/usr/bin/env python3
"""Essai ponctuel : quelles données détaillées d'électricité Conso API renvoie pour ce compteur ?

Interroge une fois les index quotidiens et la courbe de charge, et écrit dans le journal (public)
uniquement la STRUCTURE des réponses : noms des champs, libellés, nombre de points. Aucune valeur de
consommation, aucun numéro de compteur n'est écrit.
"""
from __future__ import annotations

import datetime as dt
import re
import sys
import urllib.parse

import requests

from releve import AGENT, ErreurSource, env, masquer, prm_du_jeton

BASE = "https://conso.boris.sh/api/"
NOMBRE = re.compile(r"^-?\d+([.,]\d+)?$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ][\d:.]+)?([+-]\d{2}:?\d{2}|Z)?$")


def apercu_texte(valeur: str) -> str:
    if NOMBRE.match(valeur):
        return "<nombre>"
    if DATE.match(valeur):
        return "<date:" + re.sub(r"\d", "n", valeur) + ">"
    return masquer(valeur)[:40]


def structure(obj, retrait: str = "") -> list[str]:
    """Décrit la forme d'une réponse JSON sans en montrer les valeurs numériques."""
    lignes = []
    if isinstance(obj, dict):
        for cle, val in obj.items():
            if isinstance(val, (dict, list)):
                taille = f" ({len(val)} éléments)" if isinstance(val, list) else ""
                lignes.append(f"{retrait}{cle}:{taille}")
                lignes += structure(val, retrait + "  ")
            elif isinstance(val, str):
                lignes.append(f"{retrait}{cle}: {apercu_texte(val)}")
            else:
                lignes.append(f"{retrait}{cle}: <{type(val).__name__}>")
    elif isinstance(obj, list) and obj:
        # Libellés distincts rencontrés dans la liste (par exemple HP / HC), puis forme du 1er élément.
        if all(isinstance(e, dict) for e in obj):
            distincts: dict[str, set] = {}
            for e in obj:
                for cle, val in e.items():
                    if isinstance(val, str) and not NOMBRE.match(val) and not DATE.match(val):
                        distincts.setdefault(cle, set()).add(apercu_texte(val))
            for cle, valeurs in distincts.items():
                if len(valeurs) > 1:
                    lignes.append(f"{retrait}[valeurs distinctes de « {cle} » : {', '.join(sorted(valeurs)[:8])}]")
        lignes.append(f"{retrait}[1er élément]")
        lignes += structure(obj[0], retrait + "  ")
    return lignes


def essai(type_api: str, jeton: str, prm: str, debut: dt.date, fin: dt.date) -> None:
    print(f"\n=== {type_api} du {debut} au {fin} (fin exclue)")
    url = BASE + type_api + "?" + urllib.parse.urlencode(
        {"pointId": prm, "dateDebut": debut.isoformat(), "dateFin": fin.isoformat()})
    entetes = {"Authorization": f"Bearer {jeton}", "Accept": "application/json", "User-Agent": AGENT}
    try:
        reponse = requests.get(url, headers=entetes, timeout=90)
    except requests.RequestException as err:
        print(f"injoignable ({type(err).__name__})")
        return
    print(f"HTTP {reponse.status_code}")
    if reponse.status_code >= 400:
        print("message :", masquer(reponse.text))
        return
    try:
        donnees = reponse.json()
    except ValueError:
        print("réponse non JSON")
        return
    print("\n".join(structure(donnees)[:80]))


def main() -> int:
    jeton = env("CONSO_API_TOKEN")
    if not jeton:
        print("Secret CONSO_API_TOKEN absent.")
        return 2
    try:
        prm = env("LINKY_PRM") or prm_du_jeton(jeton)
    except ErreurSource as err:
        print(err)
        return 2
    aujourd_hui = dt.date.today()
    essai("index_consommation", jeton, prm, aujourd_hui - dt.timedelta(days=10), aujourd_hui)
    essai("courbe_de_charge_consommation", jeton, prm, aujourd_hui - dt.timedelta(days=3), aujourd_hui)
    return 0


if __name__ == "__main__":
    sys.exit(main())
