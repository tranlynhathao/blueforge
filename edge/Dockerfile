# syntax=docker/dockerfile:1.7
# OWASP CRS official nginx image (CRS 4.31.0, nginx 1.30.8), pinned by digest.
FROM owasp/modsecurity-crs:nginx-alpine@sha256:1c939a520bdcbd39c1f4ea3f2ef2b7c17963131a5725c252ec09bacaab995c92
# Apply Alpine security updates published after the upstream image was built
# (FND-001: busybox and OpenSSL fixes). Only base OS packages change; the
# nginx and ModSecurity builds come from the pinned image.
USER root
RUN apk upgrade --no-cache && rm -rf /var/cache/apk/*
COPY nginx/default.conf.template /etc/nginx/templates/conf.d/default.conf.template
COPY nginx/logging.conf.template /etc/nginx/templates/conf.d/logging.conf.template
COPY nginx/bf-proxy.inc /etc/nginx/conf.d/bf-proxy.inc
COPY waf/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf /opt/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
USER nginx
