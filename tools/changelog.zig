//! Check the structure of `CHANGELOG.md`: a semantic check, not a formatter.
//!
//! The failure this exists for is the one a formatter cannot see. Markdown does
//! not care whether `### Changed` starts a line, so a scripted edit that glued
//! the heading onto the end of the previous bullet produced a file that was
//! valid Markdown, looked fine in a rendered page, and silently moved a whole
//! section's entries under the section before it. The diff showed only the
//! bullet that was added, and the tests passed, because the library had not
//! changed at all.
//!
//! So this reads the file as text and counts five shapes as failures:
//!
//! - a known section heading that does not own its line,
//! - a `###` heading with no blank line before it,
//! - a `###` heading this file does not use,
//! - the same section twice in one release,
//! - inside Unreleased, a bullet that changes a subject the same block adds
//!   and no earlier release introduced.
//!
//! The last is not structural but a contradiction. Nothing in that block has
//! been released, so nothing in it can have changed: a `Changed` entry for a
//! subject the same block's `Added` entry introduces is two descriptions of
//! one unreleased feature, and a reader has to work out which one is true. A
//! subject an earlier release's `Added` entry names, though, has shipped, and
//! a change to shipped API is a change even when it names a member of a module
//! this block adds: `mem.isShellNameByte` shipped in 0.8.0 and moved to
//! `shell.isNameByte` in a block that adds `shell`, and folding the rename
//! into the module's addition would drop it. So a Changed bullet is a fold
//! only when none of the subjects it names shipped; the released subject
//! counts when it is the changed one or a prefix of it, which is how
//! `dotenv.Entry` is shipped API once a release added `dotenv`. The
//! subject is the dotted path each backticked identifier names, compared at a
//! segment boundary: `dotenv` and `dotenv.Entry` are one subject, because the
//! change is to a member of what the block adds, while `image.resize` and
//! `image.tiff.encode` are two, because neither is a prefix of the other and a
//! new sibling is not a change to the member beside it. A name is cut at its
//! first character that is not part of a path, so `expand(*Doc)` is `expand`.
//! A file name is not an identifier: `build.zig` is where a build is
//! configured, not a subject called `build`, so it names none, and two bullets
//! about different things do not collide through a mention of the same file. A
//! command-line flag and an ABI symbol name none either: `-fno-llvm` and
//! `__udivti3` are not features a release adds, and a rule that read them as
//! subjects asked a writer to take the backticks off correct prose.
//!
//! `just lint` runs `--self-test` first, over the fixtures below, and then the
//! real file. A validator that is itself unvalidated is not a gate: the fixtures
//! are what tell the next person who edits this that a rule they changed stopped
//! working, and the known-good fixture is what keeps the tool from becoming a
//! rule that rejects everything.
//!
//! The headings are Keep a Changelog's, and the release headings are what the
//! release workflow moves bullets out of.

const std = @import("std");
const print = std.debug.print;
const Io = std.Io;
const mem = std.mem;

/// Keep a Changelog's six sections, and the only `###` headings this file may
/// have inside a release.
const sections = [_][]const u8{
    "Added",
    "Changed",
    "Deprecated",
    "Removed",
    "Fixed",
    "Security",
};

/// Room for the messages one check can produce. A file with more problems than
/// this still fails; only the tail of the report is cut.
const log_capacity = 8192;

/// Room for the subjects one section of an Unreleased block can name. A block
/// with more bullets than this stops collecting instead of crashing: the rule
/// is a gate, not a parser, and an unreleased release with 256 added subjects
/// has other problems.
const subject_capacity = 256;

/// Room for the subjects the released blocks' `Added` sections name. The
/// largest changelog in this family names fewer than 300, so this fits every
/// release those files still describe without putting a large table on the
/// stack. A file that overflows stops collecting: the rule is a gate, not a
/// parser.
const shipped_capacity = 1024;

/// Roots that name a type or a language constant rather than a feature, where
/// `added` and `changed` can both be true and neither one is news.
const stoplist = [_][]const u8{
    "std", "true",      "false", "null",  "void", "none",
    "any", "undefined", "u8",    "u16",   "u32",  "u64",
    "i32", "i64",       "usize", "isize", "f32",  "f64",
};

/// The extensions that make a backticked span a file name. A file is not the
/// feature a bullet is about, and its root is not its subject: `build.zig`
/// read as `build` made a Fixed bullet about framework paths collide with an
/// Added bullet about something else that named the same file, so the fix was
/// to take the backticks off the file name instead of teaching the rule what
/// one is. `build.zig.zon` names the same file again.
const file_extensions = [_][]const u8{
    "zig",  "zon", "md", "toml", "json", "jsonc", "yaml", "yml", "txt",
    "lock", "sh",  "py", "rs",   "c",    "h",     "mp4",  "gz",  "br",
    "zst",
};

/// The two lines the Unreleased rule prints: the contradiction, then the one
/// line that says where the change's content belongs. Named and folded so that
/// neither is a statement a reader has to scroll sideways through.
const contradiction_message = "changelog: {d}: '{s}' is {s}, but it was added at line {d}" ++
    " and this block is unreleased\n";
const fold_message = "changelog: a feature this release introduces is described by its Added entry; " ++
    "fold the change into it\n";

const Report = struct {
    failures: u32,
    /// The messages, borrowed from the caller's buffer.
    log: []const u8,
};

/// What one Unreleased block contributes to the report: the failures it counts
/// and the bytes it wrote into the caller's log.
const Finding = struct {
    failures: u32,
    used: usize,
};

/// One subject a bullet names, and where: the line that names it, and the
/// section the bullet sits under, because the report says which kind of change
/// contradicts the addition. An `Added` entry carries its section too, and
/// nothing reads it.
const Subject = struct {
    path: []const u8,
    line: u32,
    section: []const u8,
};

/// The subjects the released blocks' `Added` sections name: what has shipped.
/// A Changed bullet that names one is a change to shipped API, not part of
/// what this block introduces.
const Shipped = struct {
    paths: [shipped_capacity][]const u8 = undefined,
    count: usize = 0,

    /// Record the subjects `bullet` names.
    fn record(self: *Shipped, bullet: []const u8) void {
        var subjects: Subjects = .{ .rest = bullet };
        while (subjects.next()) |path| {
            // Full: stop collecting and keep checking. The rule is a gate, not
            // a parser.
            if (self.count == self.paths.len) return;
            self.paths[self.count] = path;
            self.count += 1;
        }
    }

    /// True when a released `Added` bullet names `path`, or a subject that is
    /// a prefix of it. The direction matters: `dotenv` covers `dotenv.Entry`,
    /// because the member shipped with the module, while a member cannot make
    /// the whole namespace shipped.
    fn introduced(self: *const Shipped, path: []const u8) bool {
        for (self.paths[0..self.count]) |shipped| {
            if (shipped.len > path.len) continue;
            if (sameSubject(shipped, path)) return true;
        }
        return false;
    }
};

/// Walk the backticked identifiers in one bullet, yielding each subject and
/// skipping the spans that name none.
const Subjects = struct {
    rest: []const u8,

    fn next(self: *Subjects) ?[]const u8 {
        while (mem.findScalar(u8, self.rest, '`')) |open| {
            self.rest = self.rest[open + 1 ..];
            const stop = mem.findScalar(u8, self.rest, '`') orelse {
                self.rest = "";
                return null;
            };
            const span = self.rest[0..stop];
            self.rest = self.rest[stop + 1 ..];
            const path = subject(span);
            if (path.len != 0) return path;
        }
        return null;
    }
};

/// The Unreleased block while it is open: the subjects its `Added` bullets
/// name, and the subjects its other five sections name. What earlier releases
/// added is kept in `Shipped`, because it is what says a Changed bullet is
/// about shipped API rather than a feature this block introduces.
const Block = struct {
    /// Set by a `## [Unreleased]` heading, cleared by any other release
    /// heading.
    open: bool = false,
    /// The section the last `###` heading named, or null before the first.
    section: ?usize = null,
    added: [subject_capacity]Subject = undefined,
    added_count: usize = 0,
    changed: [subject_capacity]Subject = undefined,
    changed_count: usize = 0,

    /// Record the subjects `bullet` names under the section it sits in.
    /// `Added` is what a contradiction is measured against; the other five
    /// are what it is measured from.
    fn record(self: *Block, bullet: []const u8, number: u32) void {
        if (!self.open) return;
        const index = self.section orelse return;
        const into = if (index == 0) &self.added else &self.changed;
        const count = if (index == 0) &self.added_count else &self.changed_count;

        var subjects: Subjects = .{ .rest = bullet };
        while (subjects.next()) |path| {
            // Full: stop collecting and keep checking. The rule is a gate, not
            // a parser.
            if (count.* == into.len) return;
            into[count.*] = .{ .path = path, .line = number, .section = sections[index] };
            count.* += 1;
        }
    }

    /// Report the contradictions collected here, once, at the end of the block.
    /// A Changed bullet that names shipped API is a change, not a fold: the
    /// rename of a function an earlier release added is not part of a module
    /// this block introduces. Nothing is collected outside Unreleased, so a
    /// released block has nothing to say: what a release adds is what the next
    /// release may change, which is the process and not a contradiction.
    fn close(self: *const Block, log: []u8, shipped: *const Shipped) Finding {
        var failures: u32 = 0;
        var used: usize = 0;
        for (self.changed[0..self.changed_count]) |change| {
            if (self.shippedBullet(shipped, change.line)) continue;

            const added_line = for (self.added[0..self.added_count]) |addition| {
                if (sameSubject(addition.path, change.path)) break addition.line;
            } else continue;

            // The six section names are shorter than this, and `Changed`
            // heads a list while the sentence needs `changed`.
            var name_buffer: [32]u8 = undefined;
            failures += 1;
            used += append(log[used..], contradiction_message, .{
                change.line,
                change.path,
                std.ascii.lowerString(&name_buffer, change.section),
                added_line,
            });
        }

        // Once, after the failures and not once per failure: deleting the
        // change is the fix, and this says where its content belongs.
        if (failures != 0) {
            used += append(log[used..], fold_message, .{});
        }

        return .{ .failures = failures, .used = used };
    }

    /// True when any subject on the bullet at `line` shipped in an earlier
    /// release. One shipped name is enough: a bullet that moves
    /// `mem.isShellNameByte` to `shell.isNameByte` is about the old name even
    /// though it also names the new module's member.
    fn shippedBullet(self: *const Block, shipped: *const Shipped, line: u32) bool {
        for (self.changed[0..self.changed_count]) |change| {
            if (change.line != line) continue;
            if (shipped.introduced(change.path)) return true;
        }
        return false;
    }
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    if (args.len > 1 and mem.eql(u8, args[1], "--self-test")) return selfTest();

    const text = Io.Dir.cwd().readFileAlloc(init.io, "CHANGELOG.md", arena, .limited(1 << 20)) catch |err| {
        print("changelog: cannot read CHANGELOG.md: {t}\n", .{err});
        std.process.exit(1);
    };

    var log_buffer: [log_capacity]u8 = undefined;
    const report = check(text, &log_buffer);
    if (report.failures == 0) return;

    print("{s}", .{report.log});
    print("changelog: {d} structure failure(s)\n", .{report.failures});
    std.process.exit(1);
}

/// Collect the subjects the `Added` bullets of every released block name.
/// Unreleased is not a release: what it adds is what the contradiction rule is
/// checking. This walks the file before `check` does, because the Unreleased
/// block closes before the releases below it are read, and those are the
/// earlier releases a change is measured against.
fn collectShipped(text: []const u8, shipped: *Shipped) void {
    var unreleased = false;
    var added = false;

    var lines = mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const trimmed = mem.trimEnd(u8, line, " \r");
        if (mem.startsWith(u8, trimmed, "## ")) {
            unreleased = mem.eql(u8, trimmed, "## [Unreleased]");
            added = false;
            continue;
        }
        if (mem.startsWith(u8, trimmed, "### ")) {
            added = mem.eql(u8, trimmed[4..], "Added");
            continue;
        }
        if (unreleased or !added) continue;
        const bullet = mem.trimStart(u8, trimmed, " ");
        if (!mem.startsWith(u8, bullet, "- ")) continue;
        shipped.record(bullet);
    }
}

/// Count the structural failures in `text`, writing the messages into `log`.
fn check(text: []const u8, log: []u8) Report {
    var failures: u32 = 0;
    var used: usize = 0;
    var seen: [sections.len]bool = @splat(false);
    var release: u32 = 1;
    var block: Block = .{};
    var shipped: Shipped = .{};
    collectShipped(text, &shipped);

    var lines = mem.splitScalar(u8, text, '\n');
    var previous: []const u8 = "";
    var number: u32 = 0;
    while (lines.next()) |line| {
        number += 1;
        const trimmed = mem.trimEnd(u8, line, " \r");

        // A new release starts a new set of sections, and ends the Unreleased
        // block: what it collected is due before the next heading's bullets
        // mean anything.
        if (mem.startsWith(u8, trimmed, "## ")) {
            const closed = block.close(log[used..], &shipped);
            failures += closed.failures;
            used += closed.used;

            seen = @splat(false);
            release += 1;
            block = .{ .open = mem.eql(u8, trimmed, "## [Unreleased]") };
        }

        // A known heading has to be the whole line. This is the glued case, and
        // it is checked before the heading check below so the message says what
        // happened rather than "unknown section".
        for (sections) |section| {
            var buffer: [32]u8 = undefined;
            const heading = mem.print(&buffer, "### {s}", .{section}) catch unreachable;
            if (mem.find(u8, trimmed, heading) == null) continue;
            if (mem.eql(u8, trimmed, heading)) break;
            failures += 1;
            used += append(log[used..], "changelog: {d}: '{s}' does not own its line\n", .{ number, heading });
            break;
        }

        if (mem.startsWith(u8, trimmed, "### ")) {
            const name = trimmed[4..];
            const known = for (sections, 0..) |section, index| {
                if (mem.eql(u8, name, section)) break index;
            } else null;
            if (known) |index| {
                if (seen[index]) {
                    failures += 1;
                    used += append(log[used..], "changelog: {d}: '{s}' appears twice in release {d}\n", .{
                        number,
                        name,
                        release,
                    });
                }
                seen[index] = true;
            } else {
                failures += 1;
                used += append(log[used..], "changelog: {d}: '### {s}' is not one of the six sections\n", .{
                    number,
                    name,
                });
                used += append(log[used..], "changelog: the six are\n", .{});
                used += append(log[used..], "changelog: Added, Changed, Deprecated, Removed, Fixed, Security\n", .{});
            }

            // The bullets under it belong to the section it named, unknown or
            // not: an unknown one collects nothing, since it can be none of
            // the five a change can be.
            block.section = known;

            // A heading starts a block, so the line above it is blank.
            if (previous.len != 0) {
                failures += 1;
                used += append(log[used..], "changelog: {d}: '### {s}' needs a blank line before it\n", .{
                    number,
                    name,
                });
            }
        }

        // A bullet names subjects. Inside Unreleased they are what the block
        // compares when it ends.
        const bullet = mem.trimStart(u8, trimmed, " ");
        if (mem.startsWith(u8, bullet, "- ")) block.record(bullet, number);

        previous = trimmed;
    }

    // A file that ends inside Unreleased owes the report its heading would
    // have given; one that ended the block earlier has already given it.
    const ended = block.close(log[used..], &shipped);
    failures += ended.failures;
    used += ended.used;

    return .{ .failures = failures, .log = log[0..used] };
}

/// Format one message into `log`, or drop it when the report is full. A cut
/// report still fails; the count is what the exit code depends on.
fn append(log: []u8, comptime format: []const u8, args: anytype) usize {
    const written = mem.print(log, format, args) catch return 0;
    return written.len;
}

/// The subject of one backticked identifier: its dotted path, up to the first
/// character that is not a letter, a digit, an underscore, a hyphen, or a dot,
/// so `dotenv.Entry` is `dotenv.Entry`, `expand(*Doc)` is `expand`, and
/// `quic-io` is `quic-io`. A trailing dot is punctuation, not a segment, so
/// `dotenv.` is `dotenv`. A file name has no subject, because the file is
/// not the feature: `build.zig` and `build.zig.zon` both come back empty. A
/// command-line flag and an ABI symbol have none either: `-fno-llvm`,
/// `-ffuzz` and `__udivti3` are how something is built, and what the linker
/// resolves, not what a bullet adds or changes. A path whose first segment is
/// under three characters, or on the stoplist, names a type or a language
/// constant rather than a feature, and comes back empty too: `std.sort` is the
/// standard library, not a feature called `std`.
fn subject(identifier: []const u8) []const u8 {
    if (isFileName(identifier)) return "";
    // A flag is not a feature, and neither is a symbol the linker uses.
    if (mem.startsWith(u8, identifier, "-")) return "";
    if (mem.startsWith(u8, identifier, "__")) return "";

    var end: usize = 0;
    while (end < identifier.len) : (end += 1) {
        const character = identifier[end];
        if (std.ascii.isAlphanumeric(character)) continue;
        if (character == '_') continue;
        if (character == '-') continue;
        if (character == '.') continue;
        break;
    }

    const path = mem.trimEnd(u8, identifier[0..end], ".");
    const root = path[0..(mem.findScalar(u8, path, '.') orelse path.len)];
    if (root.len < 3) return "";
    for (stoplist) |stop| {
        if (mem.eql(u8, root, stop)) return "";
    }
    return path;
}

/// True when `a` and `b` name the same subject: one is a prefix of the other
/// at a segment boundary. `dotenv` and `dotenv.Entry` are one, because a change
/// to a member is a change to what introduced it, and `expand` and
/// `expand(*Doc)` are one, because both spans cut to `expand`. `image.resize`
/// and `image.tiff.encode` are two: neither is a prefix of the other, and two
/// members of one namespace are siblings, not the same feature. The boundary
/// is the dot, not the text, so `image` is a prefix of both while `imagery` is
/// a prefix of neither.
fn sameSubject(a: []const u8, b: []const u8) bool {
    if (a.len == b.len) return mem.eql(u8, a, b);
    const shorter, const longer = if (a.len < b.len) .{ a, b } else .{ b, a };
    if (!mem.startsWith(u8, longer, shorter)) return false;
    return longer[shorter.len] == '.';
}

/// True when `identifier` names a file: its last dot-separated segment is one
/// of `file_extensions`, so `build.zig`, `build.zig.zon`, `Cargo.toml` and
/// `README.md` are files. `dotenv.Entry`'s last segment is `Entry`, so it is
/// an identifier, and a span with no dot in it cannot be a file name.
fn isFileName(identifier: []const u8) bool {
    const dot = mem.findScalarLast(u8, identifier, '.') orelse return false;
    const extension = identifier[dot + 1 ..];
    for (file_extensions) |known| {
        if (mem.eql(u8, extension, known)) return true;
    }
    return false;
}

/// Run the fixtures and fail when a rule stops rejecting, or a good file starts
/// being rejected.
///
/// Each case names the exact number of failures it must produce, not "more than
/// none": a rule that starts reporting twice per problem is a broken rule, and a
/// count is what makes that visible.
fn selfTest() void {
    const Case = struct { name: []const u8, text: []const u8, failures: u32 };
    const cases = [_]Case{
        // The known-good file. Two releases, each with a section of the same
        // name, because the duplicate rule is per release and must reset, and
        // an Unreleased block whose Added and Fixed name different subjects,
        // because the contradiction rule must not fire on them.
        .{ .name = "a correct changelog", .text = good, .failures = 0 },
        .{ .name = "a heading that does not own its line", .text = glued, .failures = 1 },
        .{ .name = "a heading with no blank line above it", .text = tight, .failures = 1 },
        .{ .name = "a section this file does not use", .text = unknown, .failures = 1 },
        .{ .name = "one section twice in a release", .text = duplicate, .failures = 1 },
        .{ .name = "a change to something this block adds", .text = contradiction, .failures = 1 },
        // `shell` is new in this block, but the Changed bullet moves
        // `mem.isShellNameByte`, which shipped in 0.8.0. A prefix match on the
        // new module must not turn the rename into part of what it adds.
        .{ .name = "a change to a subject an earlier release added", .text = shipped_rename, .failures = 0 },
        // `dotenv` shipped in 0.8.0, so its member `dotenv.Entry` is shipped
        // API even though this block is the first to name the member.
        .{ .name = "a member of a subject an earlier release added", .text = shipped_member, .failures = 0 },
        // A file name is not a subject, so one file in both sections is not a
        // contradiction. Every file name here appears in both.
        .{ .name = "a file name in both sections", .text = file_name, .failures = 0 },
        // A dotted path is compared by its segments, not by its first one: the
        // Added bullet introduces `image.resize`, and the Changed bullets
        // change its siblings `image.tiff.encode` and `image.webp.encode`.
        .{ .name = "a change to a sibling path", .text = sibling, .failures = 0 },
        // A span is cut at its first non-name character, so a signature is the
        // subject its name is: the change is to what the block adds.
        .{ .name = "a signature of the same subject", .text = signature, .failures = 1 },
        // Nor is a flag or an ABI symbol: each of these names one in both
        // sections, and neither mention is a change to a feature.
        .{ .name = "a flag in both sections", .text = flag, .failures = 0 },
        .{ .name = "an ABI symbol in both sections", .text = abi_symbol, .failures = 0 },
        .{ .name = "different subjects across Added and Changed", .text = apart, .failures = 0 },
        .{ .name = "a released section is not checked", .text = released, .failures = 0 },
    };

    var failed: u32 = 0;
    for (cases) |case| {
        var log_buffer: [log_capacity]u8 = undefined;
        const report = check(case.text, &log_buffer);
        if (report.failures == case.failures) continue;
        print(
            "changelog --self-test: '{s}' produced {d} failure(s), expected {d}\n",
            .{ case.name, report.failures, case.failures },
        );
        print("{s}", .{report.log});
        failed += 1;
    }

    if (failed != 0) {
        print("changelog --self-test: {d} case(s) wrong\n", .{failed});
        std.process.exit(1);
    }
}

const good =
    \\# Changelog
    \\
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `expand`: substitution into a document.
    \\
    \\### Fixed
    \\
    \\- `Conn` no longer acknowledges a packet before its frames parse.
    \\
    \\## [0.1.0] - 2026-11-01
    \\
    \\### Added
    \\
    \\- the first release.
    \\
    \\### Fixed
    \\
    \\- a bug.
    \\
;

const glued =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- one
    \\both.### Changed
    \\- two
    \\
;

const tight =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- one
    \\### Changed
    \\
    \\- two
    \\
;

const unknown =
    \\## [Unreleased]
    \\
    \\### Notes
    \\
    \\- one
    \\
;

const duplicate =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- one
    \\
    \\### Added
    \\
    \\- two
    \\
;

const contradiction =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `dotenv`: a parser.
    \\
    \\### Changed
    \\
    \\- `dotenv.Entry` gains a field.
    \\
;

// `shell` is new in this block, but `mem.isShellNameByte` shipped in 0.8.0.
// The Changed bullet moves the shipped function to `shell.isNameByte`, so a
// prefix match on the new module would report the rename as part of what the
// module adds. One shipped name makes the bullet a change.
const shipped_rename =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `shell`: quote a byte string as one shell word.
    \\
    \\### Changed
    \\
    \\- `mem.isShellNameByte` moved to `shell.isNameByte`; `shell.quote`, `shell.word`, `shell.next`, `shell.expand`.
    \\
    \\## [0.8.0] - 2026-12-09
    \\
    \\### Added
    \\
    \\- `mem.findWord` and `mem.isShellNameByte`: a word walk and its class.
    \\
;

// `dotenv` shipped in 0.8.0 and this block is the first to name its member, so
// `dotenv.Entry` is shipped API: a change to it is a change, not a fold.
const shipped_member =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `dotenv.Entry`: a quoted field.
    \\
    \\### Changed
    \\
    \\- `dotenv.Entry` gains a field.
    \\
    \\## [0.8.0] - 2026-12-09
    \\
    \\### Added
    \\
    \\- `dotenv`: a parser.
    \\
;

// A file name is not the subject its root looks like: `build.zig` names a
// file, not the `build` an Added bullet introduced, and neither does
// `build.zig.zon`, `Cargo.toml` or `README.md`. Each of them is named in both
// sections, so a file name read as a subject puts this at four failures.
const file_name =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `build.zig`: a step that writes the file.
    \\- `Cargo.toml` and `README.md` document the build.
    \\
    \\### Changed
    \\
    \\- `build.zig` takes a step for the file the runner writes.
    \\- `build.zig.zon` gains a field; so do `Cargo.toml` and `README.md`.
    \\
;

// A dotted path is a hierarchy, and a change to a sibling is not a change to
// what the block adds: `image.resize` and `image.tiff.encode` share a root and
// nothing else. Both Changed bullets here are performance changes to encoders
// released in 0.1.0; folding them into the new resize feature says something
// false about what the release contains.
const sibling =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `image.resize`: `resize.resize` scales a `PixelBuffer`.
    \\
    \\### Changed
    \\
    \\- `image.tiff.encode` starts each strip's stream in place.
    \\- `image.webp.encode` breaks ties by index.
    \\
;

// The span is cut at its first non-name character, so `expand(*Doc)` names the
// same subject as `expand`: a signature is not a new feature.
const signature =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `expand`: substitution into a document.
    \\
    \\### Changed
    \\
    \\- `expand(*Doc)` takes a context.
    \\
;

// A command-line flag is not a feature. `-fno-llvm` in an Added bullet and
// again in a Changed one is one build flag named twice, not two descriptions of
// one unreleased feature, and the fix is not to take the backticks off it.
const flag =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `bs build` passes `-fno-llvm` through to the link.
    \\
    \\### Changed
    \\
    \\- A `@call(.always_tail)` refused under `-fno-llvm` is `bad-call`.
    \\
;

// Neither is an ABI symbol: `__udivti3` is what compiler_rt exports and the
// linker resolves, so naming it in both sections says nothing about a release.
const abi_symbol =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- A release build links no runtime that pulls `__udivti3` in.
    \\
    \\### Changed
    \\
    \\- compiler_rt's `__udivti3` is listed under its C name.
    \\
;

const apart =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `expand`: substitution.
    \\
    \\### Changed
    \\
    \\- `dotenv` takes a document.
    \\
;

const released =
    \\## [Unreleased]
    \\
    \\### Added
    \\
    \\- `expand`: substitution.
    \\
    \\## [0.2.0] - 2026-12-01
    \\
    \\### Added
    \\
    \\- `quic-io`: the socket shell.
    \\
    \\### Changed
    \\
    \\- `quic-io` builds the handshake from a certificate and key.
    \\
;
