# nimbus-support — our capstone's AI-integrated bank support assistant.
# Stdlib-only, same convention as the course's labs/vuln-llm image.
#
# Build:  docker build -t nimbus-support:local .     (run from THIS folder --
#          "app" as the context was wrong: COPY below needs app/ as a SIBLING
#          of this Dockerfile, not the context root itself. Caught during the
#          peer-handoff review, 2026-12-07.)
# Run  :  docker run --rm -p 8010:8010 nimbus-support:local
#
# On mac/win, host.docker.internal reaches a local Ollama automatically. On
# Linux, add:  --add-host=host.docker.internal:host-gateway
FROM python:3.12-slim

# No pip install: the app imports only the standard library -- zero
# third-party dependency-confusion surface (week 8 lesson, applied here).
WORKDIR /app
COPY app/support_bot_app.py /app/support_bot_app.py

# Non-root, same as the course's own lab targets.
RUN useradd --create-home --uid 10001 appuser
USER appuser

ENV PORT=8010 HOST=0.0.0.0
EXPOSE 8010
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8010/health', timeout=2)" || exit 1

CMD ["python", "/app/support_bot_app.py"]
