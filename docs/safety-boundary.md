# Safety boundary

The lab can:
- read one request from bytes (or standard input in the CLI) up to a fixed size;
- read the shipped fixtures (labels, default policy) from its own `fixtures/` directory;
- create and delete a temporary directory with one SQLite file;
- call methods of two in-process fakes: the local adapter and the recording sink.

The lab cannot, and contains no code to:
- open a network connection, start a process, run a shell, evaluate code or load plug-ins;
- accept a file path, URL, destination, provider, prompt template or route from a request or the CLI;
- call a real model or a real external service;
- send anything other than the four-field projection, and only for `derive_status` with PUBLIC or INTERNAL.

Guards in tests and demonstrations count and refuse any socket or subprocess creation; every run reports zero attempts, and a positive control proves the guard trips. These guards are Python-level tripwires, not an operating-system sandbox; an unprivileged run in an empty network namespace is part of the author's verification, not of the package.
