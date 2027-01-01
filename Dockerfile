FROM python:3.14-alpine
RUN apk add --no-cache git && adduser -D -u 1000 app && install -d -o app -g app -m 700 /daten
COPY cveabgleich /app/cveabgleich
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
USER app
# Zuordnung, Inventar, Bericht und CVE-Daten liegen hier; die Befehle suchen ihre Dateien im aktuellen Ordner
WORKDIR /daten
VOLUME /daten
EXPOSE 8080
HEALTHCHECK --interval=1m --timeout=5s CMD wget -qO /dev/null http://127.0.0.1:8080/gesund
ENTRYPOINT ["python", "-m", "cveabgleich", "--daten", "/daten/cve"]
CMD ["web", "--host", "0.0.0.0"]
