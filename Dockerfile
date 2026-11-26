FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

# Render injects $PORT; default to 8080 for local runs
ENV PORT=8080
EXPOSE 8080

CMD ["sh", "-c", "gunicorn app:app --workers 2 --threads 4 --timeout 30 --bind 0.0.0.0:${PORT}"]
