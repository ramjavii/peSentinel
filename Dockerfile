# peSentinel — web dashboard + CLI in one image
#   docker build -t pesentinel .
#   docker run --rm -p 8000:8000 pesentinel            # dashboard on :8000
#   docker run --rm -v "$PWD:/scan" pesentinel pesentinel scan -f /scan/x.exe --offline
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY data/policy.yaml ./data/policy.yaml
COPY data/rules ./data/rules
RUN pip install -e . \
    && useradd --create-home --uid 10001 sentinel \
    && chown -R sentinel /app/data

USER sentinel
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/api/health')"
# Set PESENTINEL_OFFLINE=1 to disable the hash-reputation network lookup.
CMD ["sh", "-c", "pesentinel serve --host 0.0.0.0 --port ${PORT} $([ \"$PESENTINEL_OFFLINE\" = 1 ] && echo --offline)"]
