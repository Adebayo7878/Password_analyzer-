#!/usr/bin/env python3
"""
main.py — Interface CLI du Password Strength Analyzer
Projet universitaire — Sécurité Offensive (Licence)
"""

import sys
import argparse
import getpass
import json
from analyzer import analyze

# ─── Codes couleur ANSI ───────────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    BLUE    = "\033[94m"
    GRAY    = "\033[90m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"

BANNER = f"""
{C.CYAN}{C.BOLD}
 ██████╗  █████╗ ███████╗███████╗██╗    ██╗ ██████╗ ██████╗ ██████╗
 ██╔══██╗██╔══██╗██╔════╝██╔════╝██║    ██║██╔═══██╗██╔══██╗██╔══██╗
 ██████╔╝███████║███████╗███████╗██║ █╗ ██║██║   ██║██████╔╝██║  ██║
 ██╔═══╝ ██╔══██║╚════██║╚════██║██║███╗██║██║   ██║██╔══██╗██║  ██║
 ██║     ██║  ██║███████║███████║╚███╔███╔╝╚██████╔╝██║  ██║██████╔╝
 ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝ ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝
{C.RESET}{C.GRAY}
  ███████╗████████╗██████╗ ███████╗███╗   ██╗ ██████╗ ████████╗██╗  ██╗
  ██╔════╝╚══██╔══╝██╔══██╗██╔════╝████╗  ██║██╔════╝ ╚══██╔══╝██║  ██║
  ███████╗   ██║   ██████╔╝█████╗  ██╔██╗ ██║██║  ███╗   ██║   ███████║
  ╚════██║   ██║   ██╔══██╗██╔══╝  ██║╚██╗██║██║   ██║   ██║   ██╔══██║
  ███████║   ██║   ██║  ██║███████╗██║ ╚████║╚██████╔╝   ██║   ██║  ██║
  ╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝ ╚═════╝    ╚═╝   ╚═╝  ╚═╝
{C.RESET}{C.GRAY}
            █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗██████╗
          ██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝██╔══██╗
          ███████║██╔██╗ ██║███████║██║   ╚████╔╝   ███╔╝ █████╗  ██████╔╝
          ██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝  ██╔══██╗
          ██║  ██║██║ ╚████║██║  ██║███████╗██║   ███████╗███████╗██║  ██║
          ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝
{C.RESET}
  {C.BLUE}[*]{C.RESET} Password Strength Analyzer — Projet Universitaire
  {C.BLUE}[*]{C.RESET} Version 1.0 | Sécurité Offensive | Licence
"""


def color_score(score: int, level: str) -> str:
    if score >= 80: return f"{C.GREEN}{C.BOLD}{level} ({score}/100){C.RESET}"
    if score >= 60: return f"{C.CYAN}{C.BOLD}{level} ({score}/100){C.RESET}"
    if score >= 40: return f"{C.YELLOW}{C.BOLD}{level} ({score}/100){C.RESET}"
    return f"{C.RED}{C.BOLD}{level} ({score}/100){C.RESET}"


def progress_bar(score: int, width: int = 30) -> str:
    filled = int(score / 100 * width)
    empty = width - filled
    if score >= 80:   clr = C.GREEN
    elif score >= 60: clr = C.CYAN
    elif score >= 40: clr = C.YELLOW
    else:             clr = C.RED
    bar = clr + "█" * filled + C.GRAY + "░" * empty + C.RESET
    return f"[{bar}] {score}%"


def print_criteria(criteria: dict):
    labels = {
        "length_8":      "Au moins 8 caractères",
        "length_12":     "Au moins 12 caractères",
        "length_16":     "Au moins 16 caractères",
        "has_lowercase": "Contient des minuscules (a-z)",
        "has_uppercase": "Contient des majuscules (A-Z)",
        "has_digit":     "Contient des chiffres (0-9)",
        "has_special":   "Contient des caractères spéciaux",
        "no_repeat":     "Pas de répétition (aaa, 111...)",
        "no_sequence":   "Pas de séquence (1234, abcd...)",
        "not_common":    "Pas dans les mots de passe courants",
    }
    print(f"\n  {C.BOLD}Critères de sécurité :{C.RESET}")
    for key, label in labels.items():
        passed = criteria.get(key, False)
        icon = f"{C.GREEN}✓{C.RESET}" if passed else f"{C.RED}✗{C.RESET}"
        print(f"    {icon}  {label}")


def print_weaknesses(weaknesses: list):
    if not weaknesses:
        print(f"\n  {C.GREEN}✓ Aucune faiblesse détectée !{C.RESET}")
        return
    print(f"\n  {C.BOLD}Faiblesses détectées :{C.RESET}")
    colors = {"CRITIQUE": C.RED, "ERREUR": C.RED, "AVERTISSEMENT": C.YELLOW, "CONSEIL": C.CYAN}
    for severity, message in weaknesses:
        clr = colors.get(severity, C.GRAY)
        print(f"    {clr}[{severity}]{C.RESET}  {message}")


def print_suggestions(suggestions: list):
    print(f"\n  {C.BOLD}Suggestions de mots de passe plus forts :{C.RESET}")
    for label, pwd in suggestions:
        print(f"    {C.CYAN}{label:<20}{C.RESET}  {C.GRAY}{pwd}{C.RESET}")
    print(f"  {C.GRAY}(Ces suggestions sont générées localement — ne les utilisez pas telles quelles){C.RESET}")


def display_result(result: dict, password: str = None):
    print(f"\n  {'─'*56}")

    # Score principal
    print(f"  {C.BOLD}Score de sécurité{C.RESET}")
    print(f"  {progress_bar(result['score'])}")
    print(f"  Niveau : {color_score(result['score'], result['level'])}")

    # Infos techniques
    print(f"\n  {C.BOLD}Analyse technique :{C.RESET}")
    print(f"    Longueur          : {result['password_length']} caractères")
    print(f"    Jeu de caractères : {result['charset_size']} symboles possibles")
    print(f"    Entropie          : {C.CYAN}{result['entropy_bits']} bits{C.RESET}")

    ct = result["crack_time"]
    ct_colors = {"critical": C.RED, "weak": C.YELLOW, "medium": C.YELLOW, "strong": C.CYAN, "very_strong": C.GREEN}
    ct_clr = ct_colors.get(ct["level"], C.GRAY)
    print(f"    Temps de craquage : {ct_clr}{C.BOLD}{ct['human']}{C.RESET}  {C.GRAY}(brute-force GPU, 10¹⁰ tentatives/sec){C.RESET}")

    print_criteria(result["criteria"])
    print_weaknesses(result["weaknesses"])
    print_suggestions(result["suggestions"])
    print(f"\n  {'─'*56}\n")


def interactive_mode():
    """Mode interactif : analyse en boucle."""
    print(BANNER)
    print(f"  {C.GRAY}Tapez 'exit' ou 'quit' pour quitter.{C.RESET}\n")

    while True:
        try:
            password = getpass.getpass(f"  {C.BLUE}Entrez un mot de passe à analyser : {C.RESET}")
        except (KeyboardInterrupt, EOFError):
            print(f"\n\n  {C.GRAY}Au revoir !{C.RESET}\n")
            break

        if password.lower() in ("exit", "quit", "q"):
            print(f"\n  {C.GRAY}Au revoir !{C.RESET}\n")
            break

        if not password.strip():
            print(f"  {C.RED}Veuillez entrer un mot de passe.{C.RESET}\n")
            continue

        result = analyze(password)
        display_result(result, password)

        again = input(f"  {C.GRAY}Analyser un autre mot de passe ? (o/n) : {C.RESET}").strip().lower()
        if again not in ("o", "oui", "y", "yes", ""):
            print(f"\n  {C.GRAY}Au revoir !{C.RESET}\n")
            break
        print()


def single_mode(password: str, output_json: bool = False, output_file: str = None):
    """Mode analyse unique (passé en argument)."""
    result = analyze(password)

    if output_json:
        out = json.dumps(result, indent=2, ensure_ascii=False, default=str)
        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(out)
            print(f"{C.GREEN}[+] Résultats sauvegardés dans : {output_file}{C.RESET}")
        else:
            print(out)
    else:
        print(BANNER)
        display_result(result, password)
        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, ensure_ascii=False, default=str)
            print(f"{C.GREEN}[+] Résultats sauvegardés dans : {output_file}{C.RESET}\n")


def batch_mode(file_path: str):
    """Analyse un fichier de mots de passe ligne par ligne."""
    print(BANNER)
    if not __import__("os").path.exists(file_path):
        print(f"{C.RED}[-] Fichier introuvable : {file_path}{C.RESET}")
        sys.exit(1)

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        passwords = [line.strip() for line in f if line.strip()]

    print(f"  {C.BLUE}[*]{C.RESET} Analyse de {len(passwords)} mots de passe...\n")
    print(f"  {'─'*72}")
    print(f"  {'Mot de passe':<25} {'Score':>6} {'Niveau':<15} {'Entropie':>10} {'Temps craquage':<20}")
    print(f"  {'─'*72}")

    for pwd in passwords:
        r = analyze(pwd)
        masked = pwd[:3] + "*" * max(0, len(pwd) - 3)
        score_clr = C.GREEN if r["score"] >= 60 else C.YELLOW if r["score"] >= 40 else C.RED
        print(f"  {masked:<25} {score_clr}{r['score']:>5}%{C.RESET}  {r['level']:<15} {r['entropy_bits']:>8} bits  {r['crack_time']['human']}")

    print(f"  {'─'*72}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Password Strength Analyzer — Analyseur de robustesse de mots de passe",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=f"""Exemples :
  python3 main.py                          # Mode interactif
  python3 main.py -p MonMotDePasse         # Analyse directe
  python3 main.py -p MonMDP --json         # Sortie JSON
  python3 main.py -b passwords.txt         # Analyse en lot
  python3 main.py -p MonMDP -o result.json # Sauvegarde JSON
        """
    )
    parser.add_argument("-p", "--password",  help="Mot de passe à analyser directement")
    parser.add_argument("-b", "--batch",     help="Fichier texte contenant des mots de passe (1 par ligne)")
    parser.add_argument("--json",            action="store_true", help="Afficher le résultat en JSON")
    parser.add_argument("-o", "--output",    help="Sauvegarder les résultats dans un fichier JSON")

    args = parser.parse_args()

    if args.batch:
        batch_mode(args.batch)
    elif args.password:
        single_mode(args.password, output_json=args.json, output_file=args.output)
    else:
        interactive_mode()


if __name__ == "__main__":
    main()
