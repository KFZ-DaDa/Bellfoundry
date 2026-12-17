FROM python:3.12-slim
WORKDIR /srv/exposure
ENV PORT=8080 EXPOSURE_BIND=0.0.0.0 EXPOSURE_DB=/state/exposure.sqlite3 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN mkdir /state && chown 65532:65532 /state
COPY domain.py history.py versions.py planner.py solver.py replay.py server.py storage.py dashboard.html ./
USER 65532:65532
EXPOSE 8080
CMD ["python", "-B", "server.py"]
