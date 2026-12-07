# ---------------------------------------------------------------
# DNS Preview image
#
# Build (from inside the project folder):
#     docker build -t dns-preview .
# Build from anywhere (the last argument is the folder that holds
# this Dockerfile, requirements.txt and the app/ directory):
#     docker build -t dns-preview /path/to/dns-preview
#
# Run:
#     docker run -d --name dns-preview --restart unless-stopped -p 8000:8000 dns-preview
# ---------------------------------------------------------------
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

# 1) Install dependencies first. Docker caches this layer, so
#    rebuilds are fast unless requirements.txt changes.
COPY requirements.txt .
RUN pip install -r requirements.txt

# 2) Copy the application code from the build context.
COPY app ./app

# 3) Do not run as root inside the container.
RUN useradd --system --uid 10001 --no-create-home appuser
USER appuser

# Defaults (override with `docker run -e NAME=value`)
ENV BASE_DOMAIN=localhost \
    ALLOW_PRIVATE_IPS=false

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips=*", \
     "--no-server-header", "--no-date-header"]
