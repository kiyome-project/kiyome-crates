Test tree for `cargo xtask schema-check` and `structs-gen` (xtask/src/schema.rs,
xtask/src/structs_gen.rs). The unit tests and the CLI tests run both commands on a
copy of this tree, so each test binary exercises the same paths. The wire files are
built by `make_wire.py` (run it from this directory).
