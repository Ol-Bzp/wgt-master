#!/bin/sh
# Збирає dist/WGT-Master.zip / Builds dist/WGT-Master.zip. Потрібен Go 1.24+.
set -e
cd "$(dirname "$0")"
go vet ./...
go test ./...
rm -rf dist
mkdir -p dist/WGT-Master
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o dist/WGT-Master/WGT-Master.exe .
cp README.txt README-EN.txt LICENSE THIRD-PARTY.txt dist/WGT-Master/
(cd dist && zip -9qr WGT-Master.zip WGT-Master)
