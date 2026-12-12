# ---- build stage: install dependencies into a virtual env ----
FROM python:3.12-slim AS build
WORKDIR /app
COPY requirements.txt .
# optional build secret "pip_ca" lets the build run behind a TLS-inspecting proxy
RUN --mount=type=secret,id=pip_ca,required=false \
    if [ -f /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi; \
    python -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt

# ---- runtime stage: small image, non-root user ----
FROM python:3.12-slim
RUN useradd --create-home --uid 10001 zta
WORKDIR /app
COPY --from=build /venv /venv
COPY app ./app
COPY scripts ./scripts
ENV PATH="/venv/bin:$PATH" PYTHONUNBUFFERED=1 ZTA_DB_PATH=/data/zta.db
RUN mkdir /data && chown zta /data
USER zta
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "app.asgi:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
