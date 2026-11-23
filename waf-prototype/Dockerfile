# NGINX + libmodsecurity v3 (ModSecurity-nginx connector, in-process) from distro packages, so the
# connector is built against the SAME nginx it loads into. BASE is tried in order by
# run_prototype.py: debian:bookworm-slim, then ubuntu:22.04 (both ship libnginx-mod-http-modsecurity).
# Fallback if neither builds: FROM owasp/modsecurity-crs:nginx (pin a tag/digest) and mount these
# configs over its templates. Tags are pinned by name, not digest (digest pinning is a later step).
ARG BASE=debian:bookworm-slim
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx libnginx-mod-http-modsecurity ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && test -f /usr/lib/nginx/modules/ngx_http_modsecurity_module.so
COPY nginx.conf /etc/nginx/nginx.conf
COPY modsec/ /etc/nginx/modsec/
RUN mkdir -p /etc/nginx/modsec/skynet && nginx -v
EXPOSE 8080 8090
CMD ["nginx", "-g", "daemon off;"]
