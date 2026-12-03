FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
    && pip install --no-cache-dir -r requirements.txt
RUN pip install --no-cache-dir --no-deps --force-reinstall torchvision \
        --index-url https://download.pytorch.org/whl/cpu \
    && pip check \
    && python -c 'from sentence_transformers import SentenceTransformer, CrossEncoder; from docling.document_converter import DocumentConverter'
COPY requirements-auth.txt .
RUN pip install --no-cache-dir -r requirements-auth.txt
COPY hub hub
COPY migrations migrations
COPY alembic.ini .
COPY fixtures fixtures
