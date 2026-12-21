FROM python:3.12-slim

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin cowriex

COPY pyproject.toml README.md ./
COPY src ./src
COPY configs ./configs

RUN pip install --no-cache-dir . && mkdir -p /app/var/lib/cowrie-x/downloads /app/var/log/cowrie-x/tty && chown -R cowriex:cowriex /app/var

USER cowriex
EXPOSE 2222

ENTRYPOINT ["cowrie-x", "run", "-c", "configs/cowrie-x.yaml"]
