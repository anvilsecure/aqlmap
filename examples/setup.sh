#!/usr/bin/env bash
set -e

printf "Creating Python venv for vulnerable app...\n"
python -m venv aql-injectable-app/venv
source aql-injectable-app/venv/bin/activate

printf "\nInstalling dependencies for vulnerable app...\n"
pip install -r aql-injectable-app/requirements.txt

printf "\nPulling ArangoDB image from Docker...\n"
docker pull arangodb

printf "\nRunning ArangoDB Docker instance...\n"
docker run -e ARANGO_ROOT_PASSWORD=arangodb -p 8529:8529 --name arango -d arangodb