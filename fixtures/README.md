# Fixtures

Recorded black-box behaviour of the reference Nomad 2.0.7 binary. These are facts captured by the
protocol team under clean-room rules; they contain no Nomad source code.

| Path | Contents |
|---|---|
| `wire/rpc/nomad-2.0.7/` | Raw client-server RPC recording (`conns/NNN.c2s`, `.s2c`), a snapshot and the workload log. Used by the `kiyome-codec` corpus test and `kiyome_testkit::wire`. |

The capture was recorded against a Nomad 2.0.7 reference agent with ronin's
`spikes/codec-msgpack/capture/capture.sh`; the protocol notes live in ronin's
`docs/protocol/rpc.md` and `snapshot.md`.
