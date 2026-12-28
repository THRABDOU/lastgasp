#!/bin/sh
set -eu
: "${LASTGASP_VERSION:?set LASTGASP_VERSION to a release version}"
mkdir -p dist
go -C desktop build -trimpath -tags production,webkit2_41 -o ../dist/lastgasp-desktop .
for format in deb rpm; do
    nfpm package --config packaging/linux/nfpm.yaml --packager "$format" --target dist/
done
