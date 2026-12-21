# Test data

`snapshot.snap` and `inspect.json` are copied from the unsu repository
(`fixtures/snapshot/consul-2.1.1/`, Apache-2.0), recorded by unsu's protocol
team from a Consul 2.1.1 reference cluster (Raft index 55, 84 records in
`state.bin`). `inspect.json` is the output of `consul snapshot inspect
-format=json` on that snapshot.

`snapshot.snap` contains the throwaway Connect CA private key of that cluster
(record type 14). The cluster was destroyed after recording; the key protects
nothing. Secret scanners may flag it.
