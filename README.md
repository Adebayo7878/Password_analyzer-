# 🔐 Password Strength Analyzer

> Projet universitaire — Sécurité Offensive | Licence  
> Outil d'analyse de robustesse de mots de passe en Python

---

## 📌 Description

**Password Strength Analyzer** est un outil Python en ligne de commande qui évalue la robustesse d'un mot de passe selon plusieurs critères de sécurité. Il calcule l'entropie, estime le temps de craquage par brute-force, détecte les faiblesses et propose des améliorations.

### Fonctionnalités

| Fonctionnalité | Description |
|---|---|
| Score 0–100 | Évaluation globale pondérée |
| Entropie Shannon | Calcul en bits (H = L × log₂N) |
| Temps de craquage | Estimation brute-force GPU (10¹⁰ tentatives/sec) |
| 10 critères de sécurité | Longueur, diversité, répétitions, séquences... |
| Détection de faiblesses | Patterns clavier, mots courants, séquences |
| Suggestions | Génération de mots de passe renforcés |
| Mode batch | Analyse d'un fichier entier de mots de passe |
| Export JSON | Sortie structurée pour intégration |
| Tests unitaires | 20 tests couvrant tous les modules |

---

## ⚙️ Installation

```bash
# Python 3.7+ requis — aucune dépendance externe !
git clone https://github.com/votre-username/password-analyzer.git
cd password-analyzer
python3 main.py
```

Aucun `pip install` nécessaire — le projet utilise uniquement la bibliothèque standard Python.

---

## 🚀 Utilisation

### Mode interactif (recommandé)
```bash
python3 main.py
```

### Analyser un mot de passe directement
```bash
python3 main.py -p "MonMotDePasse@2024"
```

### Sortie JSON
```bash
python3 main.py -p "MonMotDePasse@2024" --json
python3 main.py -p "MonMotDePasse@2024" -o resultat.json
```

### Analyse en lot (fichier)
```bash
python3 main.py -b sample_passwords.txt
```

### Lancer les tests unitaires
```bash
python3 tests.py
```

---

## 📂 Structure du projet

```
password_analyzer/
├── main.py                  # Interface CLI (modes interactif, direct, batch)
├── analyzer.py              # Moteur d'analyse (entropie, score, critères)
├── tests.py                 # Tests unitaires (20 tests)
├── sample_passwords.txt     # Fichier exemple pour le mode batch
└── README.md
```

---

## 🔬 Concepts théoriques implémentés

### Entropie de Shannon
```
H = L × log₂(N)
```
- `L` = longueur du mot de passe
- `N` = taille du jeu de caractères utilisé (26 à 94 symboles)

### Estimation du temps de craquage
```
T = (2^H / 2) / R
```
- `H` = entropie en bits
- `R` = vitesse de l'attaquant (10¹⁰ tentatives/sec = GPU haut de gamme)

### Système de score (0–100)
| Critère | Points |
|---|---|
| Longueur ≥ 16 | 35 pts |
| Longueur ≥ 12 | 25 pts |
| Longueur ≥ 8  | 15 pts |
| Minuscules    | 10 pts |
| Majuscules    | 10 pts |
| Chiffres      | 10 pts |
| Caractères spéciaux | 10 pts |
| Pas de répétition   | 10 pts |
| Pas de séquence     | 15 pts |

---

## 📊 Exemple de sortie

```
  Score de sécurité
  [████████████████░░░░░░░░░░░░░░] 53%
  Niveau : Moyen (53/100)

  Analyse technique :
    Longueur          : 10 caractères
    Jeu de caractères : 62 symboles possibles
    Entropie          : 59.54 bits
    Temps de craquage : 12.3 jours  (brute-force GPU, 10¹⁰ tentatives/sec)

  Critères de sécurité :
    ✓  Au moins 8 caractères
    ✗  Au moins 12 caractères
    ✓  Contient des majuscules (A-Z)
    ...
```

---

## 🎓 Rapport universitaire — Plan suggéré

1. **Introduction** — Importance des mots de passe en sécurité informatique
2. **État de l'art** — Attaques par dictionnaire, brute-force, rainbow tables
3. **Concepts théoriques** — Entropie de Shannon, complexité algorithmique
4. **Conception** — Architecture modulaire, diagramme UML
5. **Implémentation** — Détail des modules Python
6. **Tests & Validation** — Résultats des tests unitaires
7. **Conclusion** — Limites et perspectives (intégration API, interface web)

---

## 👨‍💻 Auteur
Anewar ADJIBADE
Fahardine TAYEWO
Amen Gogan
