# Image dasar yang kecil
FROM python:3.12-slim
WORKDIR /app
# Dependency disalin lebih dulu agar cache build terpakai
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# User biasa tanpa hak root; hanya folder data yang boleh ditulis
RUN useradd --system --uid 10001 appuser && mkdir /app/data && chown appuser /app/data
COPY app.py .
COPY templates ./templates
USER appuser
EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "app:app"]
