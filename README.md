# perpetual-lib (Zig)

Perpetual license keys with an update window, for desktop software sold once. A key names the licensee and the last day
of free updates; it works in every version released up to that day, forever. Keys are Ed25519-signed and checked offline.
Only `std`, no allocator.

The format is [PERPETUAL_SPEC.md](https://github.com/slnknrr-dev/perpetual-lib-in-javascript-for-licensing/blob/main/PERPETUAL_SPEC.md) of the [reference implementation in TypeScript](https://github.com/slnknrr-dev/perpetual-lib-in-javascript-for-licensing). `vectors/` is a copy of its test vectors,
taken at the commit in `SPEC_SOURCE`; `zig build test` runs every one of them.

This is the **zig-0.14** branch, for programs built with Zig 0.14.1 (for example, for old Windows: `-Dtarget=x86-windows.xp`).
The main branch is for Zig 0.17.1; the code differs only where the standard library does.

## Check a key

```sh
zig fetch --save git+https://github.com/slnknrr-dev/perpetual-lib-in-zig-for-licensing#zig-0.14
```

```zig
const perpetual = @import("perpetual"); // b.dependency("perpetual_lib", .{}).module("perpetual")

const keys = [_]perpetual.Key{.{ .kid = 1, .public = public_key_from_the_seller }};
const released = perpetual.dayFromYmd(2027, 3, 1).?; // set at every release

const v = perpetual.Verifier{ .prefix = "myapp1.", .product = "my-app", .keys = &keys };
if (perpetual.verify(pasted, v)) |lic| {
    if (lic.covers(released)) {
        // licensed to lic.name()
    }
} else |err| {
    // perpetual.code(err): malformed, unknown_key, forged, wrong_product, revoked
}
```

## Issue keys

`perpetual.sign(issue, seed, "myapp1.", &buf)` writes the key text into `buf` (`maxKeyLen(prefix)` bytes are enough);
`perpetual.publicKey(seed)` gives the key to build into the program. The seed is 32 bytes; keep it out of every repository.

## Develop

```sh
zig build test
```

To follow a change of the format: copy `vectors/` from the reference implementation whole, write its commit hash into
`SPEC_SOURCE`, run the tests.

## License

MIT
