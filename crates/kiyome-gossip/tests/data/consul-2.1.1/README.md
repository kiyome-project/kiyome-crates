# Test data: Consul 2.1.1 captures

Copied unchanged from the unsu repository (Apache-2.0), directory
`fixtures/wire/gossip/consul-2.1.1-wire/`, recorded by unsu's protocol team with hand-built
probes against private Consul 2.1.1 clusters. Every file but `PROVENANCE` is byte-identical to
the unsu file of the same name (the `serf-` files to their `serf-run1/` file, see below); the
sha256 list below identifies the copy. `PROVENANCE` is the excerpt of that directory's file for
the copied runs (the first capture, M4b task 1 and M4b task 2): image
digest, capture dates, what each file holds and what varies per run. The decoding is in unsu `docs/protocol/gossip.md` §8.1–§8.6,
§10.3, §10.10, §12 and §15.3; the field values the tests assert are those of the capture's
`gossip-summary.txt`, `serf-summary.txt` and `*-cases.txt`.

- First capture (gossip not encrypted): `ping-ack.hex`, `udp-frames.txt`, `pushpull-request.hex`,
  `pushpull-response.hex`, `pushpull-response.plain.hex`.
- M4b task 1, run 1:
  - `gossip-datagrams.jsonl`: every datagram and stream the pool member "probe" received and
    sent, raw hex;
  - `pushpull-join-{request,response,response.plain}.hex`: the `Join` true exchange;
  - `encrypted-{ping-request,ping-ack,ping-ack.plain}.hex` and
    `encrypted-{pushpull-request,pushpull-response,pushpull-response.plain}.hex`: sealed with
    the test key of unsu `config.md` §9.6 (base64 of `unsu-test-key-not-a-secret-00001`);
  - `enc-target-cases.txt`, `plain-target-cases.txt`: the encryption and label cases and the
    agent's replies.
- M4b task 2, `serf-run1/` (gossip encrypted), copied flat with a `serf-` prefix:
  - `serf-datagrams.jsonl`: every datagram the probe received and sent, sealed and opened hex
    (from `serf-run1/serf-datagrams.jsonl`);
  - `serf-encrypted-pushpull-join-response.plain.hex`: Consul's reply to the sealed `Join` true
    push/pull, opened and decompressed (from
    `serf-run1/encrypted-pushpull-join-response.plain.hex`).

The probe scripts are not copied. Keys and ids are test values; the files hold node names,
addresses and random node ids only, nothing secret.

## sha256

In `sha256sum` form; `tests/replay.rs` checks it against the files here.

```text
783836f5bc0909efab3b035f5def26b3652c3c914271911eab1e66cf662e506d  PROVENANCE
27af6daa9704d8ae6ecef8e2c6c5d6530bf1ade1d4d2eed8a9de9033ac5ecdec  enc-target-cases.txt
e4afc77d8ca5ff41189526477f8adf63fd18156e645758b3028d783468d3864e  encrypted-ping-ack.hex
a4c06ee1cf777c20567fad9e06fbf9e56cf59d662f25ee2041d6d7811446c326  encrypted-ping-ack.plain.hex
31183f4e24f23e18d5547c5bec3e176f98077facff76366ffa892307b01a9263  encrypted-ping-request.hex
13197a1371af8167d6296c2f04f6826410f0b1e25be56be3b104ea7f45c4cdb0  encrypted-pushpull-request.hex
3e711175f6195815ca42740986c0a1cf90832900abce3a7d66f43e71bc1a3273  encrypted-pushpull-response.hex
c40a58b4941441a4bcdb5d9ec28c79771de61872b6cb9646591ba10bf8f7914e  encrypted-pushpull-response.plain.hex
f6b968368b176a228299dec4536181c6fb233c42aeb3a43c3a59d723b1d23713  gossip-datagrams.jsonl
a6215a4d75e33a26f9fa55cbf67d80d2acefc496fdcd506d804279c2721895d5  ping-ack.hex
0032c9b7d29a74ad45a8d0867dbf14a4dd9ce205cc85e3a2e246e0000c2ac756  plain-target-cases.txt
12798d4526e083acd36af8496fb95e0b2001e4301abfd7ba52c0fe5d2ea8e094  pushpull-join-request.hex
ad4a2c3e5f7b721d48a0c6dab582d811679ae820b927ed7473cded7e886e5b00  pushpull-join-response.hex
1758badc769799c5425f4dff11d5ab00193d032e7d33cc9acc70ad724a239bba  pushpull-join-response.plain.hex
4770e48b8d721850155f226f12d6ab763d0cd9a029ffc7c8d80841f1ad175f76  pushpull-request.hex
6b0a294187a94613b63b63291acc62cca5256af232dc3b8cc6a7916e251dcc10  pushpull-response.hex
c9dbe8d246782a2517bf6cd866781480508246d14e3848f7adbfb4088fa70e9d  pushpull-response.plain.hex
c70467e288f2c5de6b5b21bfd2c09b2f5cd8982a04c4fbb952ad94d5a9ba74cc  serf-datagrams.jsonl
c6ce9d85ccdf3772ae3407d124d543fa1f8cb5dcc52a3dff55417db4958ba6ce  serf-encrypted-pushpull-join-response.plain.hex
e02d2009fc8762467684cb0b6dfb76fe0605e54d09e37218b3f5f490bae42662  udp-frames.txt
```
