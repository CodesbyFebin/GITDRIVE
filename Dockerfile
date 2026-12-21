FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8080 DRIVE_DATA=/data
ARG ENABLE_S3=0
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/* && groupadd -g 10001 drive && useradd -u 10001 -g drive -m drive && mkdir /app /data && chown drive:drive /app /data
WORKDIR /app
COPY requirements-s3.txt /app/
RUN if [ "$ENABLE_S3" = "1" ]; then pip install --no-cache-dir -r requirements-s3.txt; fi
COPY --chown=drive:drive server.py hashutil.py ultimate.py v6.py v7.py registry.py ipc_transport.py sync_client.py proof.py restore_backup.py gitdrive_cli.py mcp_stdio.py /app/
COPY --chown=drive:drive public /app/public
USER drive
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"
CMD ["python","server.py"]
