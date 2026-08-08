# Backend image: mock_api + gateway + detection engine, started by serve.py.
# The dashboard is not in here — it deploys separately to Vercel as a static SPA.
FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Dependencies first so code edits don't invalidate the (slow) scikit-learn layer.
COPY requirements-deploy.txt .
RUN pip install --no-cache-dir -r requirements-deploy.txt

COPY . .

# Overridden by the platform's injected $PORT; serve.py reads it.
ENV PORT=8080
EXPOSE 8080

CMD ["python", "serve.py"]
