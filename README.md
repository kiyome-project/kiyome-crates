# kiyome-crates

Code shared by the kiyome products [ronin](https://github.com/kiyome-project/ronin) and unsu: shared Rust crates, the `xtask` tooling and the Podman dev image.

## Development

The only host prerequisite is Podman. Every tool runs in the pinned dev image through `./dev`:

```sh
./dev cargo nextest run --workspace
./dev shell
./dev --help
```

A run has a low CPU weight, so it gives way when the CPU is busy. `CPUS=4 MEMORY=8g ./dev ...` limits it.

Product-specific values (volume names) come from `devenv/dev.conf`. The image is pinned in `devenv/image.lock`.

## License

Apache-2.0, see [LICENSE](LICENSE).
