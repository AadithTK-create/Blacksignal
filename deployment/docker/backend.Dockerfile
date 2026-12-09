FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend /app/backend
COPY scripts/create_admin.py /app/create_admin.py
COPY scripts/create_tenant.py /app/create_tenant.py
COPY scripts/migrate_to_tenants.py /app/migrate_to_tenants.py
RUN useradd --system --uid 10001 --create-home appuser
USER appuser

EXPOSE 8000
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
