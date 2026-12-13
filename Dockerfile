FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY . .
RUN useradd -m sentinel && chown -R sentinel /app
USER sentinel
# Dashboard/API + honeypot sensors (see docker-compose.yml for host mapping)
EXPOSE 8000 2323 2222 8088 18830
ENV API_HOST=0.0.0.0 HONEYPOT_HOST=0.0.0.0
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/api/health')"
CMD ["python", "-m", "uvicorn", "app.main:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8000"]
