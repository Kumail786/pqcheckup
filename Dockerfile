# Post-Quantum Checkup web app (IMPLEMENTATION_PLAN.md §8.6).
# Build:  docker build -t pqcheckup .
# Run:    docker run --rm -p 8080:8080 -e PQCHECKUP_ENV=development pqcheckup
# The container starts as root only long enough for docker-entrypoint.sh to chown the /data
# volume (Fly volumes mount owned by root), then drops to uid/gid 10001 with setpriv.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --uid 10001 --user-group --create-home --no-log-init --shell /usr/sbin/nologin app \
    && mkdir -p /data \
    && chown app:app /data

WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY pqcheckup/ ./pqcheckup/
RUN pip install ".[web]" \
    && rm -rf /src

COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

WORKDIR /home/app
ENV PQCHECKUP_DB_PATH=/data/pqcheckup.db
EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["pqcheckup-web", "--host", "0.0.0.0", "--port", "8080"]
