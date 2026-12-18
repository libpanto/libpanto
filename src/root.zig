//! Native Zig API for libpanto — standalone, zero-dependency, lossless
//! RFC-compliant MIME parsing, editing, validation, and serialization.
//!
//! This module does not export any C ABI (`panto_*`) symbols; C library builds
//! use `src/abi.zig` as their root module instead.

const std = @import("std");
const build_options = @import("build_options");
const types = @import("types.zig");
const doclib = @import("doc.zig");
const headerslib = @import("headers.zig");
const parserlib = @import("parser.zig");
const serializerlib = @import("serializer.zig");
const validatelib = @import("validate.zig");
const ctelib = @import("cte.zig");
const smimelib = @import("smime.zig");
const hplib = @import("hp.zig");

pub const version_string: [:0]const u8 = build_options.version_string;
pub const version_major: u32 = build_options.version_major;
pub const version_minor: u32 = build_options.version_minor;
pub const version_patch: u32 = build_options.version_patch;

pub const CTE = types.CTE;
pub const PartKind = types.PartKind;
pub const LineEnding = types.LineEnding;
pub const ParseMode = types.ParseMode;
pub const DiagSeverity = types.DiagSeverity;
pub const DiagCode = types.DiagCode;
pub const Span = types.Span;
pub const SmimeKind = types.SmimeKind;
pub const SmimeType = types.SmimeType;
pub const SignedBytesMode = types.SignedBytesMode;
pub const HpMode = types.HpMode;
pub const HpState = types.HpState;

pub const Document = doclib.Document;
pub const Part = doclib.Part;
pub const Body = doclib.Body;
pub const Diagnostic = doclib.Diagnostic;
pub const Header = headerslib.Header;

pub const DocError = doclib.Error;
pub const ParseError = parserlib.Error;
pub const ParseOptions = parserlib.Options;
pub const ParseErrorDetail = parserlib.ErrorDetail;
pub const WriteError = serializerlib.Error;
pub const WriteOptions = serializerlib.Options;
pub const ValidateError = validatelib.Error;
pub const ValidateCallback = validatelib.Callback;
pub const ValidateResult = validatelib.Result;

pub const SmimeError = smimelib.Error;
pub const SmimeInfo = smimelib.SmimeInfo;
pub const MicalgClass = smimelib.MicalgClass;
pub const MicalgIterator = smimelib.MicalgIterator;
pub const SigningPrepOptions = smimelib.SigningPrepOptions;
pub const WrapSignedOptions = smimelib.WrapSignedOptions;
pub const WrapPkcs7Options = smimelib.WrapPkcs7Options;
pub const WrapEncryptedOptions = smimelib.WrapEncryptedOptions;

pub const HpError = hplib.Error;
pub const HpInfo = hplib.HpInfo;
pub const HpCryptoContext = hplib.CryptoContext;
pub const HpOuterField = hplib.HpOuterField;
pub const HpHeaderPair = hplib.HeaderPair;
pub const HpComposeOptions = hplib.ComposeOptions;

pub const cte = ctelib;
pub const smime = smimelib;
pub const hp = hplib;

/// Parses `input` into a new `Document`, copying `input` into the document arena
/// so the caller does not need to keep `input` alive.
/// Free the returned document with `doc.deinit()`.
pub fn parse(allocator: std.mem.Allocator, input: []const u8, opts: ParseOptions) ParseError!*Document {
    return parserlib.parse(input, opts, false, allocator);
}

/// Parses `input` into a new `Document` without copying `input`.
/// Callers must keep `input` alive until `doc.deinit()`.
pub fn parseBorrowed(allocator: std.mem.Allocator, input: []const u8, opts: ParseOptions) ParseError!*Document {
    return parserlib.parse(input, opts, true, allocator);
}

/// Parses `input` into a new `Document` and populates `detail` (1-based line,
/// column, byte offset, and static message) on error.
pub fn parseWithDetail(
    allocator: std.mem.Allocator,
    input: []const u8,
    opts: ParseOptions,
    borrow: bool,
    detail: ?*ParseErrorDetail,
) ParseError!*Document {
    return parserlib.parseWithDetail(input, opts, borrow, allocator, detail);
}

/// Validates `doc` recursively from `doc.root` without mutating it.
pub fn validate(doc: *const Document, cb: ?ValidateCallback, ctx: ?*anyopaque) ValidateResult {
    return validatelib.validateDoc(doc, cb, ctx);
}

/// Serializes `doc` starting from `doc.root` into `writer`.
pub fn writeDoc(doc: *const Document, opts: WriteOptions, writer: *std.Io.Writer) WriteError!void {
    return serializerlib.Serializer.writeDoc(doc, opts, writer);
}

/// Serializes a single `part` subtree into `writer`.
pub fn writePart(part: *const Part, opts: WriteOptions, is_root: bool, writer: *std.Io.Writer) WriteError!void {
    return serializerlib.Serializer.writePart(part, opts, is_root, writer);
}

test {
    _ = @import("types.zig");
    _ = @import("doc.zig");
    _ = @import("headers.zig");
    _ = @import("parser.zig");
    _ = @import("serializer.zig");
    _ = @import("validate.zig");
    _ = @import("cte.zig");
    _ = @import("smime.zig");
    _ = @import("hp.zig");
}
