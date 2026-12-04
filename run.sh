#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Run cyletter from this checkout inside a private virtualenv, against a
# throwaway clone of python-manatools on its main branch (YHtmlView and
# context menus).
# Nothing is installed system-wide and the real manatools checkout is
# only read from, never switched or modified.
#
#   ./run.sh                 start the GUI on your profile (same as: ./run.sh gui);
#                            the first time, creates the profile (cyletter init)
#   ./run.sh demo            build a demo profile in /tmp/cyletter-demo and open it
#   ./run.sh test [args]     run pytest (e.g. ./run.sh test tests/test_store.py -q)
#   ./run.sh update          pull new manatools commits into the throwaway clone
#   ./run.sh clean           remove the virtualenv and the throwaway clone
#   ./run.sh <anything>      passed to "python -m cyletter" (sync, list, show ...)
#
# Overrides (environment):
#   MANATOOLS_SRC     repo to clone from  (default ~/Workspace/python-manatools)
#   MANATOOLS_BRANCH  branch to use       (default main)
#   MANATOOLS_DIR     where the clone goes (default ${TMPDIR:-/tmp}/cyletter-manatools-$USER)
#   CYLETTER_VENV       virtualenv dir      (default ./.venv, git-ignored)
#   MUI_BACKEND       qt, gtk, ncurses or web

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANATOOLS_SRC="${MANATOOLS_SRC:-$HOME/Workspace/python-manatools}"
MANATOOLS_BRANCH="${MANATOOLS_BRANCH:-main}"
MANATOOLS_DIR="${MANATOOLS_DIR:-${TMPDIR:-/tmp}/cyletter-manatools-$USER}"
VENV="${CYLETTER_VENV:-$REPO/.venv}"

say() { printf 'run.sh: %s\n' "$*" >&2; }
die() { say "$*"; exit 1; }

ensure_manatools() {
    if [ ! -d "$MANATOOLS_DIR/.git" ]; then
        [ -d "$MANATOOLS_SRC/.git" ] || die "no git repo at $MANATOOLS_SRC (set MANATOOLS_SRC)"
        say "cloning $MANATOOLS_SRC ($MANATOOLS_BRANCH) into $MANATOOLS_DIR"
        git clone -q --branch "$MANATOOLS_BRANCH" "$MANATOOLS_SRC" "$MANATOOLS_DIR"
    fi
    # A clone left on another branch (the default used to be htmlview, which
    # has no context menus) follows MANATOOLS_BRANCH; it is ours to move.
    local cur
    cur="$(git -C "$MANATOOLS_DIR" symbolic-ref -q --short HEAD || true)"
    if [ "$cur" != "$MANATOOLS_BRANCH" ]; then
        say "switching $MANATOOLS_DIR from ${cur:-a detached HEAD} to $MANATOOLS_BRANCH"
        git -C "$MANATOOLS_DIR" fetch -q origin "$MANATOOLS_BRANCH" \
            || die "no branch $MANATOOLS_BRANCH in $MANATOOLS_SRC"
        git -C "$MANATOOLS_DIR" checkout -q -B "$MANATOOLS_BRANCH" FETCH_HEAD \
            || die "cannot switch $MANATOOLS_DIR; run ./run.sh clean to start over"
    fi
    [ -f "$MANATOOLS_DIR/manatools/aui/yui_html.py" ] \
        || die "$MANATOOLS_DIR has no YHtmlView: is it on $MANATOOLS_BRANCH?"
}

update_manatools() {
    ensure_manatools
    git -C "$MANATOOLS_DIR" pull -q --ff-only origin "$MANATOOLS_BRANCH" \
        || die "cannot fast-forward $MANATOOLS_DIR; run ./run.sh clean to start over"
    say "manatools at $(git -C "$MANATOOLS_DIR" log -1 --format='%h %s')"
}

# The venv sees the distribution's compiled bindings (PySide6, PyGObject,
# sqlcipher3, dbus) read-only; anything missing is pip-installed into the venv.
ensure_venv() {
    if [ ! -x "$VENV/bin/python" ]; then
        say "creating virtualenv $VENV"
        python3 -m venv --system-site-packages "$VENV"
    fi
    local missing=()
    local mod pkg
    for pair in sqlcipher3:sqlcipher3 argon2:argon2-cffi keyring:keyring \
                yaml:PyYAML pytest:pytest; do
        mod="${pair%%:*}" pkg="${pair#*:}"
        "$VENV/bin/python" -c "import $mod" 2>/dev/null || missing+=("$pkg")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        say "installing into the virtualenv: ${missing[*]}"
        "$VENV/bin/python" -m pip install -q "${missing[@]}"
    fi
}

setup() {
    ensure_manatools
    ensure_venv
    # PYTHONPATH wins over the packaged python3-manatools in system site-packages.
    export PYTHONPATH="$MANATOOLS_DIR:$REPO${PYTHONPATH:+:$PYTHONPATH}"
    export CYLETTER_MANATOOLS_PATH="$MANATOOLS_DIR"
    cd "$REPO"
}

cmd="${1:-gui}"
[ $# -gt 0 ] && shift

case "$cmd" in
    clean)
        say "removing $VENV and $MANATOOLS_DIR"
        rm -rf -- "$VENV" "$MANATOOLS_DIR"
        ;;
    update)
        update_manatools
        ;;
    test)
        setup
        exec "$VENV/bin/python" -m pytest "$@"
        ;;
    demo)
        setup
        export CYLETTER_HOME="${CYLETTER_HOME:-/tmp/cyletter-demo}"
        export CYLETTER_PASSPHRASE="${CYLETTER_PASSPHRASE:-demo}"
        [ -f "$CYLETTER_HOME/profile.cyletter" ] || "$VENV/bin/python" tools/make_demo_profile.py
        exec "$VENV/bin/python" -m cyletter gui "$@"
        ;;
    gui)
        setup
        archive="$("$VENV/bin/python" -c \
            'from cyletter.app.config import Paths; print(Paths.default().archive)')"
        if [ ! -f "$archive" ]; then
            say "no profile yet at $archive: creating it (choose the archive passphrase)"
            "$VENV/bin/python" -m cyletter init
            say "then add your mail account in the GUI: File > Add account..."
        fi
        exec "$VENV/bin/python" -m cyletter gui "$@"
        ;;
    *)
        setup
        exec "$VENV/bin/python" -m cyletter "$cmd" "$@"
        ;;
esac
