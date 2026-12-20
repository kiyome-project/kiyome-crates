"""Writes fixtures/wire/rpc/v1 for the schema test tree (needs the msgpack package)."""
import gzip, io, struct, tarfile, msgpack

def frame(kind, flags, sid, payload=b""):
    return struct.pack(">BBHII", 0, kind, flags, sid, len(payload)) + payload

zero_time = bytes([1]) + bytes(12) + b"\xff\xff"
outer = {"Name": "a", "Count": 0, "Index": 3, "When": zero_time, "Raw": b"\x00\x01", "IP": b"\x0a\x00\x00\x01",
         "MpOnly": 1, "Ratio": 1.5, "Wait": 5, "Sub": None, "ByKey": None, "Ptrs": None, "Any": None, "Opt": None,
         "Ext": None, "Named": None, "Nested": None, "Type": "", "HTTPCheck": "", "AddressIPv6": "", "Nodes2": 0,
         "Bin": None}
request = b"\x01" + msgpack.packb({"Seq": 1, "ServiceMethod": "Thing.Get"}) + msgpack.packb(outer)
response = msgpack.packb({"Error": "", "Seq": 1, "ServiceMethod": "Thing.Get"}) + msgpack.packb({})
open("fixtures/wire/rpc/v1/conns/000.c2s", "wb").write(b"\x06" + frame(0, 1, 1, request) + frame(1, 0, 1))
# The session ping carries SYN on stream 0.
open("fixtures/wire/rpc/v1/conns/000.s2c", "wb").write(frame(0, 2, 1, response) + frame(2, 1, 0))
state = msgpack.packb({}) + b"\x01" + msgpack.packb({"Name": 7}) + b"\x02" + msgpack.packb({}) + b"\x09" + msgpack.packb({})
tar_bytes = io.BytesIO()
with tarfile.open(fileobj=tar_bytes, mode="w") as tar:
    info = tarfile.TarInfo("state.bin"); info.size = len(state)
    tar.addfile(info, io.BytesIO(state))
open("fixtures/wire/rpc/v1/snapshot.snap", "wb").write(gzip.compress(tar_bytes.getvalue(), mtime=0))
