FROM python@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
# Pinned real WSGI server; the app is mounted at runtime.
RUN pip install --no-cache-dir gunicorn==23.0.0
WORKDIR /app
