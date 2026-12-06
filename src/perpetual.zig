//! Perpetual license keys with an update window.
//!
//! A key names the licensee and the last day of free updates; it works in
//! every version released up to that day, forever. Keys are Ed25519-signed
//! and checked offline. The format is PERPETUAL_SPEC.md of the reference
//! implementation (perpetual-lib in TypeScript); `vectors/` is a copy of its
//! test vectors at the commit in `SPEC_SOURCE`.
//!
//! No allocator: `verify` works on fixed buffers sized by the format's limits.

const std = @import("std");
const Ed25519 = std.crypto.sign.Ed25519;

pub const version: u8 = 1;
/// "perpetual license v1" and a zero byte.
pub const context = "perpetual license v1\x00";
pub const sig_len = 64;
pub const min_payload = 17;
pub const max_product = 64;
pub const max_name = 200;
/// Longest accepted key text, in bytes after whitespace is removed.
pub const max_text = 1024;
const max_bytes = max_text * 6 / 8;

/// Days since 1970-01-01 UTC.
pub const Day = u32;

pub const Error = error{
    /// Not a key of this format: a typo, cut off, another product's prefix.
    Malformed,
    /// Signed with a key this program does not know.
    UnknownKey,
    /// The signature does not match.
    Forged,
    /// A real key, for another product.
    WrongProduct,
    /// A real key whose number this release revokes.
    Revoked,
};

/// The error code of the specification.
pub fn code(e: Error) []const u8 {
    return switch (e) {
        error.Malformed => "malformed",
        error.UnknownKey => "unknown_key",
        error.Forged => "forged",
        error.WrongProduct => "wrong_product",
        error.Revoked => "revoked",
    };
}

pub const License = struct {
    kid: u8,
    id: u32,
    issued: Day,
    /// The last release day the key works for.
    updates_until: Day,
    product_buf: [max_product]u8 = undefined,
    product_len: u8 = 0,
    name_buf: [max_name]u8 = undefined,
    name_len: u8 = 0,

    pub fn product(self: *const License) []const u8 {
        return self.product_buf[0..self.product_len];
    }

    /// Who the license is for, UTF-8.
    pub fn name(self: *const License) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    /// The key works in a version released on `released`.
    pub fn covers(self: *const License, released: Day) bool {
        return released <= self.updates_until;
    }
};

pub const Key = struct { kid: u8, public: [32]u8 };

/// What a program checks keys against.
pub const Verifier = struct {
    /// e.g. "fastpro1."
    prefix: []const u8,
    /// The product this program is, e.g. "fast-pro".
    product: []const u8,
    /// Public keys by kid.
    keys: []const Key,
    /// License ids revoked by this release.
    revoked: []const u32 = &.{},
};

fn isProduct(b: []const u8) bool {
    if (b.len < 1 or b.len > max_product) return false;
    for (b) |c| switch (c) {
        'a'...'z', '0'...'9', '.', '_', '-' => {},
        else => return false,
    };
    return true;
}

/// A prefix as the specification allows it: 1–32 of [a-z0-9] and a dot.
pub fn isPrefix(p: []const u8) bool {
    if (p.len < 2 or p.len > 33 or p[p.len - 1] != '.') return false;
    for (p[0 .. p.len - 1]) |c| switch (c) {
        'a'...'z', '0'...'9' => {},
        else => return false,
    };
    return true;
}

// ───────── base64url (PERPETUAL_SPEC §2) ─────────

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64value(c: u8) ?u32 {
    return switch (c) {
        'A'...'Z' => c - 'A',
        'a'...'z' => c - 'a' + 26,
        '0'...'9' => c - '0' + 52,
        '-' => 62,
        '_' => 63,
        else => null,
    };
}

/// Strict: only the alphabet, no '=', length % 4 != 1, unused low bits zero.
pub fn base64urlDecode(s: []const u8, out: []u8) ?[]u8 {
    if (s.len % 4 == 1 or s.len * 6 / 8 > out.len) return null;
    var acc: u32 = 0;
    var bits: u5 = 0;
    var o: usize = 0;
    for (s) |c| {
        acc = acc << 6 | (b64value(c) orelse return null);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o] = @truncate(acc >> bits);
            o += 1;
            acc &= (@as(u32, 1) << bits) - 1;
        }
    }
    return if (acc == 0) out[0..o] else null;
}

pub fn base64urlEncodedLen(n: usize) usize {
    return (n * 8 + 5) / 6;
}

pub fn base64urlEncode(b: []const u8, out: []u8) []u8 {
    var o: usize = 0;
    var i: usize = 0;
    while (i < b.len) : (i += 3) {
        const rest = b.len - i;
        const n: u32 = @as(u32, b[i]) << 16 |
            @as(u32, if (rest > 1) b[i + 1] else 0) << 8 |
            @as(u32, if (rest > 2) b[i + 2] else 0);
        const chars = @min(4, rest + 1);
        for (0..chars) |j| {
            out[o] = alphabet[(n >> @intCast(18 - 6 * j)) & 63];
            o += 1;
        }
    }
    return out[0..o];
}

// ───────── payload (PERPETUAL_SPEC §3) ─────────

fn u32At(p: []const u8, i: usize) u32 {
    return std.mem.readInt(u32, p[i..][0..4], .little);
}

/// Parse a payload; null if it breaks any rule.
pub fn decodePayload(p: []const u8) ?License {
    if (p.len < min_payload or p[0] != version) return null;
    const plen: usize = p[2];
    if (p.len < 3 + plen + 13) return null;
    const prod = p[3 .. 3 + plen];
    if (!isProduct(prod)) return null;
    const o = 3 + plen;
    const nlen: usize = p[o + 12];
    if (nlen > max_name or p.len != o + 13 + nlen) return null;
    const nm = p[o + 13 ..];
    if (!std.unicode.utf8ValidateSlice(nm)) return null;
    var l = License{
        .kid = p[1],
        .id = u32At(p, o),
        .issued = u32At(p, o + 4),
        .updates_until = u32At(p, o + 8),
        .product_len = @intCast(plen),
        .name_len = @intCast(nlen),
    };
    @memcpy(l.product_buf[0..plen], prod);
    @memcpy(l.name_buf[0..nlen], nm);
    return l;
}

// ───────── verify (PERPETUAL_SPEC §6) ─────────

/// Check a key. The steps run in order and the first that fails is the
/// error. Spaces, tabs and line breaks inside the text are ignored, and so
/// is anything before the prefix.
pub fn verify(text: []const u8, v: Verifier) Error!License {
    var compact: [max_text]u8 = undefined;
    var n: usize = 0;
    for (text) |c| switch (c) {
        ' ', '\t', '\r', '\n' => {},
        else => {
            if (n == max_text) return error.Malformed;
            compact[n] = c;
            n += 1;
        },
    };
    if (v.prefix.len == 0) return error.Malformed;
    const at = std.mem.indexOf(u8, compact[0..n], v.prefix) orelse return error.Malformed;
    var buf: [max_bytes]u8 = undefined;
    const bytes = base64urlDecode(compact[at + v.prefix.len .. n], &buf) orelse return error.Malformed;
    if (bytes.len < sig_len + min_payload) return error.Malformed;
    const payload = bytes[0 .. bytes.len - sig_len];
    const license = decodePayload(payload) orelse return error.Malformed;

    const public = for (v.keys) |k| {
        if (k.kid == license.kid) break k.public;
    } else return error.UnknownKey;
    const pk = Ed25519.PublicKey.fromBytes(public) catch return error.Forged;
    const sig = Ed25519.Signature.fromBytes(bytes[bytes.len - sig_len ..][0..sig_len].*);
    var st = sig.verifier(pk) catch return error.Forged;
    st.update(context);
    st.update(payload);
    // 0.14 has no verifyStrict: verify() accepts R − (sB − hA) of small order; see WZRDLOG+limitations
    st.verify() catch return error.Forged;

    if (!std.mem.eql(u8, license.product(), v.product)) return error.WrongProduct;
    for (v.revoked) |r| if (r == license.id) return error.Revoked;
    return license;
}

// ───────── issue (PERPETUAL_SPEC §5) ─────────

pub const IssueError = error{ Prefix, Product, Window, Name, BufferTooSmall, BadSeed };

pub const Issue = struct {
    kid: u8,
    product: []const u8,
    id: u32,
    issued: Day,
    updates_until: Day,
    /// UTF-8; longer than 200 bytes is cut at a character boundary.
    name: []const u8,
};

/// At most `max` bytes, cut at a character boundary. `s` must be valid UTF-8.
pub fn truncateName(s: []const u8, max: usize) []const u8 {
    if (s.len <= max) return s;
    var end = max;
    while (end > 0 and s[end] & 0xc0 == 0x80) end -= 1;
    return s[0..end];
}

/// Longest key text this library can produce for `prefix`.
pub fn maxKeyLen(prefix: []const u8) usize {
    return prefix.len + base64urlEncodedLen(3 + max_product + 13 + max_name + sig_len);
}

/// Write the key text into `out`. `seed`: the 32-byte Ed25519 seed of `kid`.
pub fn sign(l: Issue, seed: [32]u8, prefix: []const u8, out: []u8) IssueError![]u8 {
    if (!isPrefix(prefix)) return error.Prefix;
    if (!isProduct(l.product)) return error.Product;
    if (l.updates_until < l.issued) return error.Window;
    if (!std.unicode.utf8ValidateSlice(l.name)) return error.Name;
    const nm = truncateName(l.name, max_name);

    var all: [3 + max_product + 13 + max_name + sig_len]u8 = undefined;
    var o: usize = 0;
    all[0] = version;
    all[1] = l.kid;
    all[2] = @intCast(l.product.len);
    o = 3;
    @memcpy(all[o..][0..l.product.len], l.product);
    o += l.product.len;
    std.mem.writeInt(u32, all[o..][0..4], l.id, .little);
    std.mem.writeInt(u32, all[o + 4 ..][0..4], l.issued, .little);
    std.mem.writeInt(u32, all[o + 8 ..][0..4], l.updates_until, .little);
    all[o + 12] = @intCast(nm.len);
    o += 13;
    @memcpy(all[o..][0..nm.len], nm);
    o += nm.len;

    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch return error.BadSeed;
    var msg: [context.len + all.len]u8 = undefined;
    @memcpy(msg[0..context.len], context);
    @memcpy(msg[context.len..][0..o], all[0..o]);
    const sig = kp.sign(msg[0 .. context.len + o], null) catch return error.BadSeed;
    all[o..][0..sig_len].* = sig.toBytes();
    o += sig_len;

    if (out.len < prefix.len + base64urlEncodedLen(o)) return error.BufferTooSmall;
    @memcpy(out[0..prefix.len], prefix);
    const body = base64urlEncode(all[0..o], out[prefix.len..]);
    return out[0 .. prefix.len + body.len];
}

/// The public key to build into the program.
pub fn publicKey(seed: [32]u8) ![32]u8 {
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    return kp.public_key.toBytes();
}

// ───────── calendar (PERPETUAL_SPEC §8) ─────────

fn daysIn(y: i64, m: u32) u32 {
    return switch (m) {
        2 => if (@mod(y, 4) == 0 and (@mod(y, 100) != 0 or @mod(y, 400) == 0)) 29 else 28,
        4, 6, 9, 11 => 30,
        else => 31,
    };
}

/// null when there is no such day or the year is outside 1970–9999.
pub fn dayFromYmd(y: i32, m: u32, d: u32) ?Day {
    if (y < 1970 or y > 9999 or m < 1 or m > 12 or d < 1 or d > daysIn(y, m)) return null;
    const yy: i64 = if (m <= 2) y - 1 else y;
    const era = @divFloor(yy, 400);
    const yoe = yy - era * 400;
    const mp: i64 = @mod(@as(i64, m) + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + @as(i64, d) - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return @intCast(era * 146097 + doe - 719468);
}

pub const Ymd = struct { y: i32, m: u32, d: u32 };

pub fn ymdOfDay(day: Day) Ymd {
    const z: i64 = @as(i64, day) + 719468;
    const era = @divFloor(z, 146097);
    const doe = z - era * 146097;
    const yoe = @divFloor(doe - @divFloor(doe, 1460) + @divFloor(doe, 36524) - @divFloor(doe, 146096), 365);
    const doy = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100));
    const mp = @divFloor(5 * doy + 2, 153);
    const d = doy - @divFloor(153 * mp + 2, 5) + 1;
    const m = if (mp < 10) mp + 3 else mp - 9;
    return .{ .y = @intCast(yoe + era * 400 + @as(i64, if (m <= 2) 1 else 0)), .m = @intCast(m), .d = @intCast(d) };
}

/// "YYYY-MM-DD" → day, or null.
pub fn parseDay(s: []const u8) ?Day {
    if (s.len != 10 or s[4] != '-' or s[7] != '-') return null;
    for ([_]usize{ 0, 1, 2, 3, 5, 6, 8, 9 }) |i| if (!std.ascii.isDigit(s[i])) return null;
    const y = std.fmt.parseInt(i32, s[0..4], 10) catch return null;
    const m = std.fmt.parseInt(u32, s[5..7], 10) catch return null;
    const d = std.fmt.parseInt(u32, s[8..10], 10) catch return null;
    return dayFromYmd(y, m, d);
}

/// "YYYY-MM-DD" into `out` (10 bytes).
pub fn formatDay(day: Day, out: *[10]u8) []const u8 {
    const t = ymdOfDay(day);
    return std.fmt.bufPrint(out, "{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(t.y)), t.m, t.d }) catch unreachable;
}

test "base64url: RFC 4648 without padding, strict" {
    const t = [_][2][]const u8{ .{ "", "" }, .{ "f", "Zg" }, .{ "fo", "Zm8" }, .{ "foo", "Zm9v" }, .{ "foob", "Zm9vYg" }, .{ "fooba", "Zm9vYmE" }, .{ "foobar", "Zm9vYmFy" } };
    var buf: [16]u8 = undefined;
    for (t) |c| {
        try std.testing.expectEqualStrings(c[1], base64urlEncode(c[0], &buf));
        try std.testing.expectEqualStrings(c[0], base64urlDecode(c[1], &buf).?);
    }
    for ([_][]const u8{ "Zh", "Zm9=", "Z", "Zm+v", "Zm/v", "Zm9 " }) |bad| try std.testing.expect(base64urlDecode(bad, &buf) == null);
}
