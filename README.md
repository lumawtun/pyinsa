# Pyinsa

A declarative language for network measurement specification. CS152 Programming Paradigms project, Lu Maw Tun.

Pyinsa lets you describe a measurement instead of programming one. You name the targets, the probes to run against them, and a policy for sampling and retries, and the runner handles the timing. A static type checker catches nonsense, like an HTTP status check on a DNS step, before anything touches the network.

```
target api = host("example.org")
policy default { samples 3, interval 2s, retries 1 }

probe reachability on api {
  tcp connect port 443 timeout 5s
  tls handshake expect sni "example.org"
  http get path "/" expect status 200 expect latency 2s
}
```

The pipeline goes lexer, then a hand-written recursive descent parser, then a typed AST (frozen dataclasses), then the type checker, then lowering to a flat execution plan, then one of two concurrent backends. The channel backend is CSP style on asyncio queues. The actor backend gives every probe its own actor with a mailbox, and a slot actor hands out the worker budget. Both read the same plan and use the same `supervise()` function, so a result means the same thing on either one.

Every attempt ends as one of four outcomes. Passed means the step finished and every check was true. Failed means it finished but a check was false (NXDOMAIN, wrong status, connection refused). Timed out means the step ran past its timeout. Hung means some bytes came back and then nothing for longer than the stall limit, and the attempt gets cancelled.

## Install

Python 3.11 or newer. The language itself only uses the standard library.

```
pip install -e .
pip install pytest      # only needed for the tests
```

## Commands

```
pyinsa check examples/bad_layer.pyn                                  # layer mismatch, exit 1
pyinsa parse examples/basic.pyn                                      # pretty-printed AST
pyinsa plan examples/basic.pyn                                       # lowered plan as JSON
pyinsa run examples/demo.pyn --fault-server 8099                     # channel backend
pyinsa run examples/demo.pyn --fault-server 8099 --backend actor     # actor backend
```

`run` also takes `--workers N` (default 4) and `--once` (one sample per probe). `pyinsa faultserver --port 8099` runs the local misbehaving HTTP server by itself.

If the HTTPS probes fail with "unable to get local issuer certificate" on Windows, point Python at certifi's bundle first:

```
set SSL_CERT_FILE=<path to certifi>\cacert.pem
```


## Tests and benchmarks

```
python -m pytest                 # 42 tests, runner tests run on both backends
python bench/compare.py          # channel vs actor, writes docs/comparison.txt
python bench/evaluate.py         # 13 faults x both backends, writes docs/evaluation.txt
```

Both benchmarks only talk to local servers, so they don't need internet.

## Results

From `docs/comparison.txt`, both backends gave the same outcomes on 10 out of 10 runs and both caught the hang in about 0.31s. On the mixed fault workload the channel backend finished in 0.94s and the actor backend in 1.87s. That's because an actor runs its own probe's samples one at a time, while the channel backend puts every sample in one queue so they overlap. On 100 passing jobs they were the same (about 0.08s).

From `docs/evaluation.txt`, 12 of the 13 fault cases gave the expected outcome every time, and the two backends agreed on all 13.

## Limitations

- Stalls inside a TLS handshake or a DNS reply show up as timed out, not hung, because bytes aren't counted there. That's the one miss in the evaluation.
- No HTTP keep-alive. Every request sends `Connection: close`.
- Timing was only measured on one machine against local servers.
- Results only go to the terminal, nothing is stored.

## Layout

```
pyinsa/     lexer, parser, ast, checker, plan, probes, runner, faultserver, cli
tests/      parser, checker and runner tests
bench/      compare.py, evaluate.py, localfaults.py
examples/   .pyn programs used in the demo and tests
docs/       captured outputs, benchmark results, abstract
```
