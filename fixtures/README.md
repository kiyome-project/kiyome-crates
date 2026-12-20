# Fixtures

Recorded black-box behaviour of the reference Nomad 2.0.7 and Consul 2.1.1 binaries. These are facts
captured by the protocol teams under clean-room rules; they contain no Nomad or Consul source code.

| Path | Contents |
|---|---|
| `wire/consul-rpc/consul-2.1.1/` | The same for Consul 2.1.1: `conns/000` (type `0x04`, yamux), `conns/001` (type `0x05`, snapshot save), `snapshot.snap`, workload log, `PROVENANCE`. Kept apart from `wire/rpc` so `wire::corpus()` stays Nomad-only; read with `kiyome_testkit::wire::consul_connection` or `corpus_in`. |
| `wire/rpc/nomad-2.0.7/` | Raw client-server RPC recording (`conns/NNN.c2s`, `.s2c`), a snapshot and the workload log. Used by the `kiyome-codec` corpus test and `kiyome_testkit::wire`. |

The capture was recorded against a Nomad 2.0.7 reference agent with ronin's
`spikes/codec-msgpack/capture/capture.sh`; the protocol notes live in ronin's
`docs/protocol/rpc.md` and `snapshot.md`.

`wire/consul-rpc/consul-2.1.1/` is a copy of the unsu repository's `fixtures/wire/rpc/consul-2.1.1/`
(black-box facts, captured by unsu's `fixtures/wire/capture.sh`; see its `PROVENANCE`). The protocol
notes live in unsu's `docs/protocol/rpc.md` and `snapshot.md`.
