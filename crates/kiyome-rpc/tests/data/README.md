# Test data

Copied from the unsu repository (Apache-2.0) at commit `ff0c389`, recorded by unsu's
protocol team from a Consul 2.1.1 reference cluster.

- `rpc-port/`: the 9 connections of `fixtures/wire/rpc-port/consul-2.1.1/` (`plain/` and
  `tls/`, `*.c2s` and `*.s2c`) and its `PROVENANCE` (image digest, capture date). The
  connection list and frame counts are in unsu `docs/protocol/rpc.md` §8.5.
- `m3/`: `conns/000` and `conns/001` of `fixtures/wire/rpc/consul-2.1.1/`: a client agent's
  yamux session (22 requests) and one snapshot connection.

The TLS connections are ciphertext. Their keys were generated at run time by
`consul tls` and deleted; no key material is in this directory.
