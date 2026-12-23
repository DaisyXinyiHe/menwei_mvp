# syntax=docker/dockerfile:1
# Menwei server, CPU-only, for a laptop. Tested on one Apple Silicon Mac: see INSTALL.md "Known gaps".
FROM python:3.11-slim

# CPU wheels are much smaller than the default CUDA ones. If the build cannot find a torch wheel for
# your CPU (some arm64 setups), build with:  --build-arg TORCH_INDEX=https://pypi.org/simple
ARG TORCH_INDEX=https://download.pytorch.org/whl/cpu

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/models/hf \
    MENWEI_CONFIG=/app/configs/laptop-cpu.toml \
    MENWEI_HOST=0.0.0.0 \
    MENWEI_DB=/data/menwei.db

# Run as a normal user. The directories exist and are owned by it BEFORE volumes mount, so the
# named volumes inherit that ownership and the model cache and database are writable.
RUN useradd --create-home --uid 1000 app && mkdir -p /models/hf /data && chown -R app:app /models /data

WORKDIR /app
# Heavy, rarely changing layers first so a code edit does not re-download torch.
RUN pip install torch --index-url ${TORCH_INDEX}
RUN pip install "transformers>=4.48"

COPY pyproject.toml ./
COPY menwei ./menwei
RUN pip install .
COPY configs ./configs
COPY examples ./examples

USER app
EXPOSE 8080
# start-period is long: the first start downloads and loads the classifier.
HEALTHCHECK --interval=30s --timeout=5s --start-period=240s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4)"

CMD ["menwei", "serve"]
