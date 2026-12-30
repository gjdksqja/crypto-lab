FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
# build_extra_ca: 백신이 HTTPS 를 검사하는 PC 에서만 내용이 있다 (설명은 app/Dockerfile)
RUN --mount=type=secret,id=build_extra_ca \
    cat /etc/ssl/certs/ca-certificates.crt /run/secrets/build_extra_ca > /tmp/ca.pem && \
    PIP_CERT=/tmp/ca.pem pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore -q -r requirements.txt && rm /tmp/ca.pem
COPY eam.py ./
RUN useradd --system --uid 10001 app
USER app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
ENTRYPOINT ["uvicorn", "eam:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log", "--no-server-header"]
