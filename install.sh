#!/usr/bin/env bash
# Installe l'applet « Processus fantômes » dans Cinnamon.
# Réutilisable tel quel sur les autres postes Linux Mint.
set -euo pipefail

UUID="ghost-processes@alexandre"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$UUID"
DEST="$HOME/.local/share/cinnamon/applets/$UUID"

if [[ ! -d "$SRC" ]]; then
    echo "Source introuvable : $SRC" >&2
    exit 1
fi

echo "Vérification des prérequis…"
missing=()
python3 -c "import psutil" 2>/dev/null || missing+=("python3-psutil")
command -v wmctrl >/dev/null 2>&1 || missing+=("wmctrl")

if (( ${#missing[@]} )); then
    echo "  Paquets manquants : ${missing[*]}"
    echo "  Installez-les avec :  sudo apt install ${missing[*]}"
    echo
    read -r -p "Continuer quand même ? [o/N] " answer
    [[ "$answer" =~ ^[oOyY]$ ]] || exit 1
else
    echo "  python3-psutil et wmctrl sont présents."
fi

# Sauvegarde d'une installation précédente plutôt qu'un écrasement direct.
if [[ -d "$DEST" ]]; then
    backup="$DEST.bak.$(date +%Y%m%d-%H%M%S)"
    echo "Version existante sauvegardée dans $backup"
    mv "$DEST" "$backup"
fi

echo "Installation dans $DEST"
mkdir -p "$(dirname "$DEST")"
cp -r "$SRC" "$DEST"
chmod +x "$DEST/ghostscan.py"

echo "Vérification du helper…"
if "$DEST/ghostscan.py" --json >/dev/null 2>&1; then
    echo "  Le helper répond correctement."
else
    echo "  ATTENTION : le helper n'a pas répondu. Testez :  $DEST/ghostscan.py --explain" >&2
fi

cat <<'EOF'

Installation terminée.

Pour activer l'applet :
  1. Clic droit sur le panneau  ->  « Applets »
  2. Onglet « Applets installés »  ->  « Processus fantômes »  ->  « + »

Si l'applet n'apparaît pas, rechargez Cinnamon :
  Alt+F2, tapez « r », Entrée.

En ligne de commande, sans passer par l'applet :
  ~/.local/share/cinnamon/applets/ghost-processes@alexandre/ghostscan.py --explain
EOF
