# The transaction prover (StarkWare's sequencer at 1e9fb7a3c, branch main-v0.14.4, with prover-dynamic-size.patch: the
# small prover, and a clear error when a run does not fit; LARGE_PROVER=1 tries the large one), built for any x86-64-v3 CPU (AVX2), under a supervisor that restarts it
# when it is idle and still holds memory (each proof then starts fresh).
# The network verifies one circuit at a time: when StarkWare changes it (privacy-prove in the
# sequencer's Cargo.toml), older provers' proofs are refused ("The proof field in the invoke v3
# transaction is invalid"): rebuild from the current main-v0.14.x with the patch.
ARG BASE=euthyna-tx-prover:v6
FROM ${BASE}
COPY deploy/fly/prover-supervise.sh /app/supervise.sh
ENTRYPOINT ["tini", "--", "sh", "/app/supervise.sh"]
