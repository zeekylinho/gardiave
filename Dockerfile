# Build en deux etapes : le front est compile dans l'image (dist n'est pas dans git).

# --- 1. UI : Node compile le React ---
FROM node:22-alpine AS ui

WORKDIR /ui
COPY ui/package.json ui/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY ui/ ./
RUN npm run build

# --- 2. Application Python ---
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir -r requirements.txt -c requirements.lock

COPY app ./app
# le build React vient de l'etage precedent, jamais du disque local
COPY --from=ui /ui/dist ./ui/dist

# Compte sans privileges. Le point d'entree rend /app/data a ce compte (un volume
# cree par une ancienne version appartient a root), puis abandonne root.
RUN useradd --system --uid 10001 gardiave && mkdir -p /app/data
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

EXPOSE 8080

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["python", "-m", "app.cli", "serve"]
