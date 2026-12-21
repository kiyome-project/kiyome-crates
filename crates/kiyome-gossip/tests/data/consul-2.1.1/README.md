# Test data: Consul 2.1.1 captures

Copied unchanged from the unsu repository (Apache-2.0), `fixtures/wire/gossip/consul-2.1.1-wire/`
at commit `4c1e4f9` (branch `m4b`), recorded by unsu's protocol team with hand-built probes
against private Consul 2.1.1 clusters. `PROVENANCE` is the excerpt of that directory's file for
the copied runs (the first capture and M4b task 1): image digest, capture dates, what each file
holds and what varies per run. The decoding is in unsu `docs/protocol/gossip.md` §8.1–§8.6,
§10.3, §10.10 and §15.3; the field values the tests assert are those of the capture's
`gossip-summary.txt` and `*-cases.txt`.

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

The probe scripts are not copied. Keys and ids are test values; the files hold node names,
addresses and random node ids only, nothing secret.
