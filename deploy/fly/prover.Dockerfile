# The transaction prover (StarkWare's sequencer at 91dd392c5 with prover-dynamic-size.patch: the
# small prover first, the large one when a transaction does not fit), built for any x86-64-v3 CPU (AVX2), under a supervisor that restarts it
# when it is idle and still holds memory (each proof then starts fresh).
ARG BASE=euthyna-tx-prover:v4
FROM ${BASE}
COPY deploy/fly/prover-supervise.sh /app/supervise.sh
ENTRYPOINT ["tini", "--", "sh", "/app/supervise.sh"]
