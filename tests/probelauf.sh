#!/bin/sh
# Startet das fertige Image abgesichert wie in compose.yml und ruft die Seiten ab: sh tests/probelauf.sh IMAGE
set -eu
id=$(docker run -d --init --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges "$1")
trap 'docker rm -fv "$id" >/dev/null' EXIT

ask() { docker exec "$id" wget -qO- "http://127.0.0.1:8080$1"; }

n=0
until ask /gesund >/dev/null 2>&1; do
  n=$((n + 1))
  if [ "$n" -ge 20 ]; then docker logs "$id"; echo "Webserver antwortet nicht"; exit 1; fi
  sleep 1
done
ask / | grep -q "noch keinen Bericht"
# ohne Zugangsdaten gestartet: muss trotzdem laufen und sagen, was fehlt
ask /angaben | grep -q "Arcane ist nicht eingerichtet"
docker exec "$id" git --version
docker exec "$id" sh -c 'touch /daten/probe && rm /daten/probe'
echo "Probelauf erfolgreich"
