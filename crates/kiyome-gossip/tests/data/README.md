# Test data

Copied from the unsu repository (Apache-2.0) at commit `ab08a40`, recorded by unsu's
protocol team with hand-built probes against a private Consul 2.1.1 cluster.

- `consul-2.1.1/`: `*.hex`, `udp-frames.txt` and `PROVENANCE` of
  `fixtures/wire/gossip/consul-2.1.1-wire/` (image digest, capture date, what each file holds).
  The decoding is in unsu `docs/protocol/gossip.md` §8.1, §8.2, §10.10 and §15.3.

Gossip was not encrypted; the files hold node names, addresses and random node ids only.
