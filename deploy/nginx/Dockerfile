# Build context: repository root (see deploy/docker-compose.yml).

FROM node:24-alpine AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM nginx:stable-alpine
RUN apk add --no-cache openssl \
    && rm -f /etc/nginx/conf.d/default.conf \
    && mkdir -p /etc/nginx/tls
COPY deploy/nginx/nginx.conf /etc/nginx/nginx.conf
COPY deploy/nginx/conf.d/ /etc/nginx/conf.d/
COPY --chmod=755 deploy/nginx/40-dev-selfsigned-cert.sh /docker-entrypoint.d/40-dev-selfsigned-cert.sh
COPY --from=frontend /src/dist /usr/share/nginx/html
