#!/bin/bash
# Publish the site to lta-api-1, where Caddy serves it as www.ltaeng.com.
# Caddy runs as user caddy and reads the files through group caddy: deploying with
# any other group makes every page a 403.
set -euo pipefail

HOST="${LTA_WEB_HOST:-ec2-user@18.116.129.193}"
SRC="$(cd "$(dirname "$0")" && pwd)/"

rsync -rlt --delete --chmod=D2750,F640 --chown=:caddy \
    --exclude .git --exclude deploy.sh --exclude contact \
    "$SRC" "$HOST:/srv/www/ltaeng.com/"
