# Evidence provenance

- All requests, labels, policies, markers and texts are synthetic. The canary string used in scans is synthetic.
- The local adapter and the sink are in-process fakes written for this lab. No real model, provider or service is called.
- No code, configuration, data, workflow names, identifiers or topology from the author's personal automation system are included.
- Design ideas (local processing of sensitive material, classification before any transfer, a minimal typed bridge, content-free audit, retention) are informed by that system's architecture. No historical case study is included in this candidate: no bounded historical evidence has been reviewed for it.
- Results in `demo/results/` come from running `demo/run_demos.py` on synthetic inputs with a fixed seed and a fake clock.
