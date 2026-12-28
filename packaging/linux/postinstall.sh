#!/bin/sh
set -eu
getent group lastgasp >/dev/null || groupadd --system lastgasp
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl try-restart lastgasp.service
fi
