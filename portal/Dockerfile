# Baak Net Management portal (FastAPI + Jinja2). Build context is the repo root.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv
COPY portal/requirements.txt /srv/requirements.txt
RUN pip install --upgrade pip && pip install -r /srv/requirements.txt

COPY portal/app /srv/app
# The agent files are served to target hosts during enrollment
COPY agent /srv/agent
# The bulk installer, downloaded from Hosts -> Bulk enrollment (3.58.0)
COPY tools/ruddho-bulk-agent /srv/bulk-tool

RUN useradd --system --uid 10001 --home /srv baaknet && chown -R baaknet /srv
USER baaknet

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
