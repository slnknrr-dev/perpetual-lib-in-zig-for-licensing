//! Every vector of vectors/perpetual.json (the reference implementation's, see SPEC_SOURCE).
//! It sits at the package root so that @embedFile reaches vectors/.

const std = @import("std");
const p = @import("src/perpetual.zig");

const json = @embedFile("vectors/perpetual.json");
const testing = std.testing;
const Value = std.json.Value;

fn load() !std.json.Parsed(Value) {
    return std.json.parseFromSlice(Value, testing.allocator, json, .{});
}

fn get(v: Value, k: []const u8) Value {
    return v.object.get(k).?;
}

fn int(v: Value, k: []const u8) i64 {
    return get(v, k).integer;
}

fn str(v: Value, k: []const u8) []const u8 {
    return get(v, k).string;
}

fn hex32(s: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

fn findKey(root: Value, kid: i64, field: []const u8) [32]u8 {
    for (get(root, "keys").array.items) |k| {
        if (int(k, "kid") == kid) return hex32(str(k, field));
    }
    unreachable;
}

fn expectLicense(want: Value, got: p.License) !void {
    try testing.expectEqual(@as(u8, @intCast(int(want, "kid"))), got.kid);
    try testing.expectEqualStrings(str(want, "product"), got.product());
    try testing.expectEqual(@as(u32, @intCast(int(want, "id"))), got.id);
    try testing.expectEqual(@as(u32, @intCast(int(want, "issued"))), got.issued);
    try testing.expectEqual(@as(u32, @intCast(int(want, "updates_until"))), got.updates_until);
    try testing.expectEqualStrings(str(want, "name"), got.name());
}

test "verify vectors" {
    const parsed = try load();
    defer parsed.deinit();
    const root = parsed.value;
    const cases = get(root, "verify").array.items;
    try testing.expect(cases.len >= 40);
    for (cases) |c| {
        var keys: [8]p.Key = undefined;
        var nk: usize = 0;
        for (get(c, "trusted").array.items) |t| {
            keys[nk] = .{ .kid = @intCast(t.integer), .public = findKey(root, t.integer, "public") };
            nk += 1;
        }
        var revoked: [8]u32 = undefined;
        var nr: usize = 0;
        for (get(c, "revoked").array.items) |r| {
            revoked[nr] = @intCast(r.integer);
            nr += 1;
        }
        const v = p.Verifier{ .prefix = str(c, "prefix"), .product = str(c, "product"), .keys = keys[0..nk], .revoked = revoked[0..nr] };
        const want = str(c, "expect");
        if (p.verify(str(c, "text"), v)) |lic| {
            testing.expectEqualStrings(want, "ok") catch |e| {
                std.debug.print("case {s}\n", .{str(c, "case")});
                return e;
            };
            try expectLicense(get(c, "license"), lic);
        } else |err| {
            testing.expectEqualStrings(want, p.code(err)) catch |e| {
                std.debug.print("case {s}\n", .{str(c, "case")});
                return e;
            };
        }
    }
}

test "sign vectors" {
    const parsed = try load();
    defer parsed.deinit();
    const root = parsed.value;
    for (get(root, "keys").array.items) |k| {
        try testing.expectEqual(hex32(str(k, "public")), try p.publicKey(hex32(str(k, "seed"))));
    }
    var buf: [1024]u8 = undefined;
    for (get(root, "sign").array.items) |c| {
        const i = get(c, "input");
        const issue = p.Issue{
            .kid = @intCast(int(i, "kid")),
            .product = str(i, "product"),
            .id = @intCast(int(i, "id")),
            .issued = @intCast(int(i, "issued")),
            .updates_until = @intCast(int(i, "updates_until")),
            .name = str(i, "name"),
        };
        const key = try p.sign(issue, findKey(root, int(i, "kid"), "seed"), str(c, "prefix"), &buf);
        try testing.expectEqualStrings(str(c, "key"), key);
    }
    for (get(root, "sign_errors").array.items) |c| {
        const i = get(c, "input");
        const kid = int(i, "kid");
        const id = int(i, "id");
        if (kid < 0 or kid > 255 or id < 0 or id > std.math.maxInt(u32)) continue; // the types refuse these
        const issue = p.Issue{
            .kid = @intCast(kid),
            .product = str(i, "product"),
            .id = @intCast(id),
            .issued = @intCast(int(i, "issued")),
            .updates_until = @intCast(int(i, "updates_until")),
            .name = str(i, "name"),
        };
        if (p.sign(issue, findKey(root, 1, "seed"), str(c, "prefix"), &buf)) |_| {
            std.debug.print("case {s} was accepted\n", .{str(c, "case")});
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "days and covers" {
    const parsed = try load();
    defer parsed.deinit();
    const root = parsed.value;
    const days = get(root, "days");
    var buf: [10]u8 = undefined;
    for (get(days, "valid").array.items) |d| {
        const day: u32 = @intCast(int(d, "day"));
        try testing.expectEqual(@as(?u32, day), p.parseDay(str(d, "ymd")));
        try testing.expectEqualStrings(str(d, "ymd"), p.formatDay(day, &buf));
    }
    for (get(days, "invalid").array.items) |s| try testing.expectEqual(@as(?u32, null), p.parseDay(s.string));
    const end = p.dayFromYmd(2400, 12, 31).?;
    var n: u32 = 0;
    while (n <= end) : (n += 1) {
        const t = p.ymdOfDay(n);
        try testing.expectEqual(@as(?u32, n), p.dayFromYmd(t.y, t.m, t.d));
    }
    for (get(root, "covers").array.items) |c| {
        const l = p.License{ .kid = 1, .id = 1, .issued = 0, .updates_until = @intCast(int(c, "updates_until")) };
        try testing.expectEqual(get(c, "expect").bool, l.covers(@intCast(int(c, "released"))));
    }
}

test {
    _ = p;
}
