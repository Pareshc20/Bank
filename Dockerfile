# bccm evidence-collection image for the in-tenancy ECS Fargate task (deploy/aws/compliance-account.yaml).
# The scheduled task overrides the entrypoint with deploy/aws/entrypoint.py; `docker run <image> --help`
# runs the bccm CLI directly.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp

WORKDIR /app

# Pinned dependencies first, for layer caching.
COPY deploy/aws/requirements.txt /app/deploy/aws/requirements.txt
RUN pip install --no-deps -r /app/deploy/aws/requirements.txt

# The package and the content it reads at run time (the loader resolves schemas/ relative to the source
# tree, so the package is installed in editable mode from /app).
COPY pyproject.toml README.md /app/
COPY src /app/src
COPY schemas /app/schemas
COPY registers /app/registers
COPY controls /app/controls
COPY overlays /app/overlays
COPY mappings /app/mappings
COPY checks /app/checks
COPY deploy/aws/entrypoint.py /app/deploy/aws/entrypoint.py
RUN pip install --no-deps --no-build-isolation -e /app \
    && useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin bccm \
    && bccm --repo /app validate

USER 10001:10001

ENTRYPOINT ["bccm"]
CMD ["--help"]
