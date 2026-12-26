FROM python:3.12-slim

ENV ZT_BIND_HOST=0.0.0.0 \
    ZT_REQUIRE_ADMISSION_KEY=1 \
    ZT_PORT=8088 \
    ZT_STORAGE_DIR=/var/lib/zerotrust-relay

RUN groupadd --gid 10001 relay \
    && useradd --uid 10001 --gid relay --no-log-init --no-create-home \
       --home-dir "$ZT_STORAGE_DIR" --shell /usr/sbin/nologin relay \
    && install -d -o relay -g relay -m 0700 "$ZT_STORAGE_DIR"

WORKDIR /opt/zerotrust-relay
COPY tokyo_sync_relay.py ./
VOLUME ["/var/lib/zerotrust-relay"]
USER relay:relay
EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-I", "-B", "-c", "import http.client,json,sys; c=http.client.HTTPConnection('127.0.0.1',8088,timeout=3); c.request('GET','/api/sync/health'); r=c.getresponse(); sys.exit(0 if r.status==200 and json.load(r).get('status')=='healthy' else 1)"]
CMD ["python", "-I", "-B", "-u", "tokyo_sync_relay.py"]
