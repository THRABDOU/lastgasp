#!/bin/sh
set -eu
case "${1:-}" in
    remove|0)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now lastgasp.service lastgasp.socket
        fi
        ;;
esac
