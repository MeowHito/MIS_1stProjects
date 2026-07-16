# Backend image. BUILD CONTEXT MUST BE THE REPO ROOT (not backend/), because
# the FastAPI app imports the `security_audit` package that lives at the root:
#   docker build -f backend/Dockerfile -t sec-audit-backend .
# docker-compose.yml already sets `context: .` for this reason.

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# Install deps first for layer caching: scanner core + web backend.
COPY requirements.txt ./requirements.txt
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install -r requirements.txt -r backend/requirements.txt

# App code: the shared scanner package and the web backend.
COPY security_audit ./security_audit
COPY backend ./backend

EXPOSE 8000

# One worker on purpose: job + progress state is held in-process memory (there
# is no database, by design), so a second worker could not see another's jobs.
# Scans run on a threadpool inside this single process. Scale via the roadmap
# item "job persistence", not by adding workers here.
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
