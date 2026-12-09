#!/bin/sh
# Rebuilds ../ui/style.css from Vanilla Framework (https://vanillaframework.io).
# Fonts are served from ../ui/fonts so the page works offline and under a
# self-only Content-Security-Policy.
set -eu
cd "$(dirname "$0")"
npm ci --ignore-scripts --no-audit --no-fund
npm run --silent build
echo "wrote $(wc -c < ../ui/style.css) bytes to internal/web/ui/style.css"
