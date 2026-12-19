#!/bin/sh
# OURCOMPUTE installer — the people's GPU network.
#   curl -fsSL https://ourcompute.org/install.sh | sh
# Downloads the right package for your machine, puts `ourcompute` on your PATH,
# and hands you off to the setup walkthrough.
set -eu

CDN="https://ourcompute.org/download"
ROOT="$HOME/.ourcompute"
BIN="$ROOT/app"

say() { printf '\033[1;32mOURCOMPUTE\033[0m %s\n' "$*"; }

# ---- 1. platform + package ----
OS=$(uname -s | tr 'A-Z' 'a-z'); ARCH=$(uname -m)
case "$OS/$ARCH" in
  linux/x86_64|linux/amd64)    PKG="ourcompute-linux.tar.gz";    LAYOUT="linux" ;;
  darwin/arm64|darwin/aarch64) PKG="ourcompute-mac.zip";         LAYOUT="mac" ;;
  darwin/x86_64|darwin/amd64)  PKG="ourcompute-mac-intel.zip";   LAYOUT="mac" ;;
  *) say "no packaged build for $OS/$ARCH — installing the bare binary (Ollama only, no bundled runtime)"; PKG=""; LAYOUT="bin" ;;
esac

# migrate an install from the old ~/.freeai home
if [ ! -d "$ROOT" ] && [ -d "$HOME/.freeai" ]; then mv "$HOME/.freeai" "$ROOT"; fi
mkdir -p "$ROOT" "$HOME/.local/bin"
cd "$ROOT"
if [ -n "$PKG" ]; then
  say "downloading $PKG ..."
  curl -fsSL -o "$ROOT/$PKG" "$CDN/$PKG"
  rm -rf "$BIN"; mkdir -p "$BIN"
  case "$PKG" in
    *.zip)    unzip -q "$ROOT/$PKG" -d "$BIN" ;;
    *.tar.gz) tar xzf "$ROOT/$PKG" -C "$BIN" ;;
  esac
  NODE="$BIN/OURCOMPUTE/bin/ourcompute-node"
  chmod +x "$NODE"
else
  say "downloading the binary for $ARCH ..."
  curl -fsSL -o "$ROOT/ourcompute-node" "$CDN/ourcompute-node-linux-$([ "$ARCH" = "aarch64" ] && echo arm64 || echo amd64)"
  NODE="$ROOT/ourcompute-node"; chmod +x "$NODE"
fi
ln -sf "$NODE" "$HOME/.local/bin/ourcompute"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) say "note: put $HOME/.local/bin on your PATH (then open a new shell)" ;; esac

# ---- 2. the walkthrough (TUI) ----
say "welcome to the people's GPU network."
exec "$NODE" setup
