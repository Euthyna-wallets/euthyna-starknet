# The transaction prover, built for any x86-64-v3 CPU (AVX2), under a supervisor that restarts it
# when it is idle and still holds memory (each proof then starts fresh).
ARG BASE=euthyna-tx-prover:v3
FROM ${BASE}
COPY deploy/fly/prover-supervise.sh /app/supervise.sh
ENTRYPOINT ["tini", "--", "sh", "/app/supervise.sh"]
