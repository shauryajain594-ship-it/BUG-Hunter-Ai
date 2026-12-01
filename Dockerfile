FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip && \
    python -m pip install --no-cache-dir -r requirements.txt && \
    python -m playwright install --with-deps chromium
COPY backend ./backend
COPY frontend ./frontend
ENV DEPLOYMENT_ENV=production BUGHUNTER_DATA_DIR=/var/data
EXPOSE 10000
CMD ["sh", "-c", "python -m uvicorn backend.app:app --host 0.0.0.0 --port ${PORT:-10000}"]
