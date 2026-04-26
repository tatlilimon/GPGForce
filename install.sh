#!/bin/bash
set -euo pipefail

echo "Building gpgforce..."
go build -o gpgforce

echo "Installing gpgforce to /usr/local/bin..."
sudo cp gpgforce /usr/local/bin/

rm -f ./gpgforce

echo "Installation successful! You can now use 'gpgforce' command."
