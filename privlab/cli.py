"""Command line: read one request from standard input, decide with the shipped fixtures, print the decision.

    python -m privlab decide < request.json

Labels and policy come only from the shipped fixtures; there is no option for a path, destination or provider.
The output is the enumerated decision, reason and minted event id. It never contains the request text or id.
Each run uses a fresh temporary ledger; nothing is kept.
"""
import json
import sys

from .lab import Lab

MAX_STDIN = 8193


def main(argv=None, stdin=None, stdout=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    stdin = stdin if stdin is not None else sys.stdin.buffer
    stdout = stdout if stdout is not None else sys.stdout
    if argv != ["decide"]:
        stdout.write("usage: python -m privlab decide < request.json\n")
        return 2
    raw = stdin.read(MAX_STDIN)
    with Lab(seed=None) as lab:      # random event ids: a fixed seed would repeat ids across runs
        res = lab.boundary.process(raw)
        out = res.public()
        out["sink_calls"] = lab.sink.calls
    stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0
