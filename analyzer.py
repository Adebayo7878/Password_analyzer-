"""
analyzer.py — Moteur d'analyse de mots de passe
Calcule : entropie, score, critères, temps de craquage estimé
"""

import re
import math
import os


# ─── Mots de passe les plus courants ──────────────────────────────────────────
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "azerty", "abc123",
    "monkey", "1234567", "letmein", "trustno1", "dragon", "baseball",
    "iloveyou", "master", "sunshine", "ashley", "bailey", "passw0rd",
    "shadow", "123123", "654321", "superman", "michael", "football",
    "admin", "welcome", "hello", "charlie", "donald", "password1",
    "qwerty123", "000000", "111111", "password123", "1q2w3e4r",
}

# ─── Patterns faibles détectables ─────────────────────────────────────────────
KEYBOARD_WALKS = ["qwerty", "azerty", "qwertz", "asdf", "zxcv", "1234", "abcd"]
REPEATED_PATTERN = re.compile(r"(.)\1{2,}")       # 3+ caractères identiques
SEQUENCE_PATTERN = re.compile(r"(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)", re.I)


def calculate_charset_size(password: str) -> int:
    """Calcule la taille du jeu de caractères utilisé."""
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"[0-9]", password): pool += 10
    if re.search(r"[^a-zA-Z0-9]", password): pool += 32
    return pool


def calculate_entropy(password: str) -> float:
    """
    Entropie Shannon : H = L × log2(N)
    L = longueur, N = taille du jeu de caractères
    """
    pool = calculate_charset_size(password)
    if pool == 0 or len(password) == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def estimate_crack_time(entropy: float) -> dict:
    """
    Estime le temps de craquage par brute-force.
    Hypothèse : attaquant avec GPU haut de gamme = 10^10 tentatives/sec.
    """
    guesses_per_sec = 1e10
    combinations = 2 ** entropy
    seconds = combinations / guesses_per_sec / 2  # moyenne statistique

    if seconds < 0.001:
        human = "instantané"
        level = "critical"
    elif seconds < 60:
        human = f"{seconds:.1f} secondes"
        level = "critical"
    elif seconds < 3600:
        human = f"{seconds/60:.1f} minutes"
        level = "weak"
    elif seconds < 86400:
        human = f"{seconds/3600:.1f} heures"
        level = "weak"
    elif seconds < 2592000:
        human = f"{seconds/86400:.0f} jours"
        level = "medium"
    elif seconds < 31536000:
        human = f"{seconds/2592000:.0f} mois"
        level = "medium"
    elif seconds < 3.156e9:
        human = f"{seconds/31536000:.0f} ans"
        level = "strong"
    else:
        human = f"{seconds/3.156e9:.0f} siècles"
        level = "very_strong"

    return {"human": human, "seconds": seconds, "level": level}


def check_criteria(password: str) -> dict:
    """Vérifie tous les critères de sécurité."""
    return {
        "length_8":      len(password) >= 8,
        "length_12":     len(password) >= 12,
        "length_16":     len(password) >= 16,
        "has_lowercase": bool(re.search(r"[a-z]", password)),
        "has_uppercase": bool(re.search(r"[A-Z]", password)),
        "has_digit":     bool(re.search(r"[0-9]", password)),
        "has_special":   bool(re.search(r"[^a-zA-Z0-9]", password)),
        "no_repeat":     not bool(REPEATED_PATTERN.search(password)),
        "no_sequence":   not bool(SEQUENCE_PATTERN.search(password)),
        "not_common":    password.lower() not in COMMON_PASSWORDS,
    }


def detect_weaknesses(password: str, criteria: dict) -> list:
    """Détecte les faiblesses spécifiques du mot de passe."""
    issues = []

    if not criteria["not_common"]:
        issues.append(("CRITIQUE", "Mot de passe dans la liste des plus courants (sera craqué en < 1 sec)"))
    if not criteria["length_8"]:
        issues.append(("ERREUR", "Trop court — minimum 8 caractères requis"))
    if not criteria["has_uppercase"]:
        issues.append(("AVERTISSEMENT", "Aucune majuscule détectée"))
    if not criteria["has_lowercase"]:
        issues.append(("AVERTISSEMENT", "Aucune minuscule détectée"))
    if not criteria["has_digit"]:
        issues.append(("AVERTISSEMENT", "Aucun chiffre détecté"))
    if not criteria["has_special"]:
        issues.append(("CONSEIL", "Ajoutez un caractère spécial (!, @, #, $, %, ...)"))
    if not criteria["no_repeat"]:
        issues.append(("AVERTISSEMENT", "Caractères répétés détectés (ex: aaa, 111)"))
    if not criteria["no_sequence"]:
        issues.append(("AVERTISSEMENT", "Séquence prévisible détectée (ex: 1234, abcd)"))
    if criteria["length_8"] and not criteria["length_12"]:
        issues.append(("CONSEIL", "Augmentez à 12+ caractères pour une meilleure sécurité"))

    for walk in KEYBOARD_WALKS:
        if walk in password.lower():
            issues.append(("AVERTISSEMENT", f"Pattern clavier détecté : '{walk}'"))
            break

    return issues


def calculate_score(password: str, criteria: dict, entropy: float) -> tuple:
    """
    Calcule un score de 0 à 100 et un niveau de sécurité.
    Retourne (score_int, niveau_str, couleur_str)
    """
    if not criteria["not_common"]:
        return 0, "Compromis", "red"

    score = 0

    # Longueur (max 35 pts)
    l = len(password)
    if l >= 16: score += 35
    elif l >= 12: score += 25
    elif l >= 8:  score += 15
    else:         score += 0

    # Diversité des caractères (max 40 pts)
    if criteria["has_lowercase"]:  score += 10
    if criteria["has_uppercase"]:  score += 10
    if criteria["has_digit"]:      score += 10
    if criteria["has_special"]:    score += 10

    # Qualité (max 25 pts)
    if criteria["no_repeat"]:   score += 10
    if criteria["no_sequence"]: score += 15

    score = min(100, score)

    if score >= 80:
        return score, "Très fort", "green"
    elif score >= 60:
        return score, "Fort", "cyan"
    elif score >= 40:
        return score, "Moyen", "yellow"
    elif score >= 20:
        return score, "Faible", "red"
    else:
        return score, "Très faible", "red"


def generate_suggestions(password: str) -> list:
    """Génère un mot de passe suggéré plus fort basé sur le mot de passe saisi."""
    import random
    import string

    suggestions = []

    # Suggestion 1 : version améliorée du mot de passe existant
    enhanced = password
    if not re.search(r"[A-Z]", enhanced):
        enhanced = enhanced[0].upper() + enhanced[1:]
    if not re.search(r"[0-9]", enhanced):
        enhanced += str(random.randint(10, 99))
    if not re.search(r"[^a-zA-Z0-9]", enhanced):
        enhanced += random.choice("!@#$%^&*")
    if len(enhanced) < 12:
        enhanced += random.choice(string.ascii_lowercase) + random.choice(string.digits)
    suggestions.append(("Version renforcée", enhanced))

    # Suggestion 2 : passphrase aléatoire
    words = ["Soleil", "Tigre", "Montagne", "Étoile", "Rivière", "Dragon", "Faucon", "Tempête"]
    phrase = random.choice(words) + str(random.randint(10, 99)) + random.choice(words) + random.choice("!@#$")
    suggestions.append(("Passphrase", phrase))

    return suggestions


def analyze(password: str) -> dict:
    """Point d'entrée principal — analyse complète d'un mot de passe."""
    if not password:
        return {"error": "Mot de passe vide"}

    criteria = check_criteria(password)
    entropy = calculate_entropy(password)
    crack = estimate_crack_time(entropy)
    score, level, color = calculate_score(password, criteria, entropy)
    weaknesses = detect_weaknesses(password, criteria)
    suggestions = generate_suggestions(password)

    return {
        "password_length": len(password),
        "charset_size": calculate_charset_size(password),
        "entropy_bits": entropy,
        "crack_time": crack,
        "score": score,
        "level": level,
        "color": color,
        "criteria": criteria,
        "weaknesses": weaknesses,
        "suggestions": suggestions,
    }
