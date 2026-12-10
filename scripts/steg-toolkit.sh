#!/usr/bin/env bash
# steg-toolkit.sh - run the dominicbreuker/stego-toolkit container over the current
# directory, the same one-command way an analyst does it by hand. The image bundles
# steghide, zsteg, stegsolve, outguess, stegdetect, exiftool, binwalk, foremost,
# sonic-visualiser, zbar, and more - so you do not have to install each tool.
#
#   steg-toolkit.sh                 # drop into a shell in /data (== $PWD)
#   steg-toolkit.sh zsteg image.png # run one tool
#   steg-toolkit.sh check_jpg.sh secret.jpg
#
# Starts Docker Desktop if it is not already running (macOS).
set -euo pipefail

if ! docker info >/dev/null 2>&1; then
  echo "steg-toolkit: Docker is not running, starting it..." >&2
  open --background -a Docker 2>/dev/null || true
  for _ in $(seq 1 60); do
    docker info >/dev/null 2>&1 && break
    sleep 2; echo "steg-toolkit: waiting for Docker..." >&2
  done
fi

exec docker run --platform=linux/amd64 -it --rm -v "$PWD":/data \
  dominicbreuker/stego-toolkit "$@"
