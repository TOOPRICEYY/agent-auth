FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .
ENV RELAY_HOST=0.0.0.0 RELAY_PORT=8787
EXPOSE 8787
USER nobody
CMD ["agent-auth-relay"]
