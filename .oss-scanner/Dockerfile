# Build SAPMAP for Anthropic's OSS Scanner.
#
# The scanner uses the repository root as the build context and audits /src offline, so every
# dependency the test suite needs is installed here, while the network is still available. SAPMAP is
# pure Python; its only hard runtime floor is Python 3.12, because the pure-Python RFC backend
# (saprfclib) requires it (see requirements.txt). We therefore build on the project's minimum
# supported interpreter.
FROM python:3.12-slim-bookworm

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

# System packages: ca-certificates + git for pip's VCS fallback, and a minimal C toolchain so that any
# dependency without a cp312 manylinux wheel can still build from an sdist. SAPMAP's declared deps all
# ship wheels for 3.12, so this toolchain is defensive rather than required.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates git build-essential pkg-config libffi-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Scanner contract: the checkout lives inside the image, at /src.
COPY . /src
WORKDIR /src

# Install the runtime dependencies exactly as a SAPMAP operator does. requirements.txt pins the
# pure-Python RFC backend at `saprfclib >= 0.2.5 ; python_version >= "3.12"`; if PyPI has not yet
# published that wheel, the project's documented remedy is the immutable git tag (same code), so we
# fall back to it and re-run the file install. The optional extras SAPMAP lists but leaves commented
# out (pyjks, hdbcli, python-pam, platform GUI toolkits, and the native SAP NW RFC SDK) are NOT
# installed: SAPMAP degrades gracefully without them, and the unit suite does not need them.
RUN pip install --no-cache-dir -r requirements.txt \
    || { echo "requirements install failed; retrying saprfclib from its immutable git tag" \
         && pip install --no-cache-dir \
              'saprfclib @ git+https://github.com/randomstr1ng/saprfclib@v0.2.5' \
         && pip install --no-cache-dir -r requirements.txt ; }

# The test runner. SAPMAP uses pytest; tests/conftest.py registers modules/** on sys.path so the flat
# imports (`from sapmap_models import ...`) that the codebase relies on resolve during collection.
RUN pip install --no-cache-dir pytest

# The network is gone after this point. Nothing SAPMAP's unit tests touch reaches out: the
# unauthenticated probes, wire parsers and the GUI server are all exercised against in-process fakes,
# synthetic byte strings and localhost, never a live SAP system.

# Smoke-run a fast, representative slice so the image is known to work; a failing test must not abort
# the build (the scanner needs the image, not a green suite). The full suite is `pytest tests/`
# (~6000 tests, several minutes); run any subset offline with `pytest tests/<file>.py`.
RUN pytest tests/test_models.py tests/test_config.py tests/test_port_scheme_249.py \
        -q -p no:cacheprovider \
    || echo "WARNING: pytest smoke slice reported failures"
