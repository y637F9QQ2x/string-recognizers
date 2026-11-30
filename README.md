# String Recognizers

A Binary Ninja plugin that recognizes strings stored in layouts a plain
NUL-terminated string search does not understand:

* Delphi `AnsiString`, `UnicodeString` and `ShortString` literals, Delphi RTTI
  names, and 64-bit Free Pascal strings,
* OLE `BSTR`s (and Delphi `WideString` literals),
* Windows `UNICODE_STRING` and `ANSI_STRING` structures,
* the strings of PE string tables (`RT_STRING`),
* `std::string` / `std::wstring` objects of MSVC, libstdc++ and libc++,
* strings that a function builds on its stack with constant stores, optionally
  decoded with byte-wise operations that you supply or that the plugin detects.

Recognized strings are annotated with comments, character arrays and structure
types, listed in a report with clickable addresses, and (on Binary Ninja
versions with the `StringRecognizer` API) rendered as strings in the
decompiler.

Everything runs locally. The plugin makes no network connections and collects
no telemetry.

## Commands

All commands are under **Plugins > String Recognizers**. Every address in a
report is a link: click it to go there.

| Command | Context | What it does |
| --- | --- | --- |
| `Scan View` | view | Scans the readable segments in a cancellable background task for the layouts enabled in the settings (by default Delphi literals and RTTI names, `UNICODE_STRING` / `ANSI_STRING` and PE string tables), adds comments, data variables and structure types, stores the result in the database and shows a report. The report says what was changed in the database. Only one scan per view runs at a time. |
| `Scan View (Report Only)` | view | The same scan without changing comments, types or tags: a preview. The result is stored so that `Annotate Last Scan Results` can apply it later. |
| `Annotate Last Scan Results` | view | Applies the stored results of the last scan with the current annotation settings. |
| `Recognize String at Address` | address | Tries every supported layout at the address (see below) and annotates the best match; when the bytes there are a pointer into the view, the string it points at is offered too. When the address is an instruction, it looks behind the constants and pointers the instruction references instead (for example `mov rcx, 0x4a1b2c`). When several layouts match and the UI is available, it asks which one to annotate. The report lists every interpretation with its structure fields and says what was annotated. |
| `Recover Stack Strings` | function | Rebuilds the bytes the function writes into its stack frame with constant stores, splits them at NUL boundaries and comments every plausible string at the first instruction that writes it. |
| `Decode Stack Strings...` | function | Like `Recover Stack Strings`, but first decodes each stack block with operations you enter (see [Decode operations](#decode-operations)). The dialog remembers the operations you used last in this database. |
| `Decode Stack Strings (Auto-Detect)` | function | Like `Recover Stack Strings`, but decodes each stack block with the single-key operation that turns it into text (see [Automatic decoding](#automatic-decoding)); the report lists the operation found for each block. |
| `Recover Stack Strings (All Functions)` | view | Runs `Recover Stack Strings` over every function in a cancellable background task and shows one report sorted by function. Functions whose analysis was skipped or that have no MLIL are listed as skipped. |
| `Decode Selection...` | selection | Decodes the selected bytes (at most 1 MiB) with operations you enter, lists the plausible UTF-8 / UTF-16LE strings and comments each one at its own address. |
| `Decode Selection (Auto-Detect)` | selection | Finds the single-key operation that turns the selection into text, decodes it and comments the strings; the report also names the runners-up. |
| `Show Last Scan Report` | view | Shows the result of the last scan stored in the database. |
| `Export Last Scan...` | view | Saves every result of the last scan as CSV or JSON (by file extension; `.csv` when none is given): address, kind, structure start and end, character data location and length, encoding, text and the structure fields. Reports show at most 5000 rows; the export has all of them. In a later session it exports the copy stored in the database, which may lack results (see [Annotations](#annotations)); the message says so. |
| `Clear Annotations...` | view | Removes what the plugin added (see [Annotations](#annotations)); it asks whether to remove the data variables and structure types too. |

## Recognized layouts

| Kind | Layout and checks |
| --- | --- |
| Delphi `UnicodeString` | The pointer refers to the first character. In front of it: `codePage` (UInt16) = 1200, `elemSize` (UInt16) = 2, `refCnt` (Int32), `length` (Int32, UTF-16 code units). `length` must be positive, the characters must be valid UTF-16 and a two-byte NUL must follow exactly at `length`. 32- and 64-bit literals use the same 12-byte header; this was checked against literals in Delphi-built executables. |
| Delphi `AnsiString` | Same header with `elemSize` = 1 and a one-byte NUL. The header's code page selects the codec (every Windows code page Python has a text codec for, UTF-7 excepted; for example 1252, 1251, 28592, 51932, 65001). The system code pages 0, 1, 2, 3 and $FFFF, and Windows code pages without a Python codec (reported with "Code page has a codec: no"), use the ANSI code page setting. Without a valid header the pre-2009 layout (`refCnt`, `length` only) is accepted for 32-bit views; 64-bit views require the header. |
| Free Pascal (64-bit) | `CodePage` (UInt16), `ElementSize` (UInt16), 4 padding bytes, `Ref` (Int64, -1 for literals), `Len` (Int64): 24 bytes; `ElementSize` 2 with code page 1200 is a `UnicodeString`. Free Pascal before 2.7 stores only `Ref` and `Len` (16 bytes, read as an `AnsiString`). 32-bit Free Pascal uses the Delphi header above. Enabled by the `freePascal` setting (by default when the view has Free Pascal RTL symbols or the `FPC x.y.z` version string). |
| Delphi `ShortString` | One length byte followed by that many bytes of UTF-8 (the encoding of RTTI names since Delphi 2009). |
| `BSTR` | UInt32 byte length, UTF-16LE characters, two-byte NUL. Odd byte lengths (binary data from `SysAllocStringByteLen`) are rejected. The pointer refers to the first character. Delphi `WideString` literals have the same layout. |
| `UNICODE_STRING` / `ANSI_STRING` | `Length`, `MaximumLength` (USHORT), 4 padding bytes on 64-bit (zero in scans unless `relaxedCountedStrings` is on), `Buffer` pointer: 16 bytes on 64-bit, 8 on 32-bit. `Length` <= `MaximumLength`; for `UNICODE_STRING` both are even and `Buffer` is 2-byte aligned. The text is read at `Buffer` anywhere in the view. `ANSI_STRING` text uses the ANSI code page setting. `Recognize String at Address` also tries the other pointer width (WOW64 `UNICODE_STRING32` / `UNICODE_STRING64`). |
| PE string table | Each `RT_STRING` resource block holds 16 strings, each a UInt16 count of UTF-16 code units followed by the units. Reported as 16-bit length-prefixed strings with their string ID and language. |
| `std::string` (MSVC) | `_Bx` (16-byte buffer or pointer), `_Mysize`, `_Myres`. Small-string mode when the capacity is below 16 / C (C = character size; the capacity is then 15, 7 or 3; lower capacities are rejected); otherwise the pointer is followed. The iterator-debugging layout with a leading `_Container_proxy*` is supported as `msvc-debug`. |
| `std::string` (libstdc++) | C++11 ABI: `_M_p`, `_M_string_length`, 16-byte local buffer / capacity (15 / C characters); short when `_M_p` points into the object. Copy-on-write ABI: one pointer to the characters, preceded by `length`, `capacity`, `refcount`. |
| `std::string` (libc++) | Default ABI: the first byte holds the `is_long` flag (bit 0 on little-endian targets, bit 7 on big-endian ones) and the short size; up to (3P - 1) / C - 1 characters follow at byte C (22 `char`s on 64-bit). Long strings store the allocation size with the flag, the size and a data pointer. `libc++-alt` is `_LIBCPP_ABI_ALTERNATE_STRING_LAYOUT` (data pointer first; the short size in the last byte). |
| Length-prefixed | Only tried by `Recognize String at Address`: UTF-8 text after an 8-, 16-, 32- or 64-bit byte count, UTF-16 text after a 16- or 32-bit byte count or code-unit count, and UTF-8 / UTF-16 text after a ULEB128 (7-bit encoded) length as written by .NET's `BinaryWriter` and protobuf. Big-endian views also try big-endian prefixes. |

`std::string` layouts cover 1-, 2- and 4-byte characters (`std::string`,
`std::wstring`, `std::u16string`, `std::u32string`) and little- and big-endian
targets. All layouts require the terminator their library writes
(`ShortString`, `UNICODE_STRING` / `ANSI_STRING` and length-prefixed strings
have none) and reject embedded NUL characters. On big-endian views the
`std::string` fields, Delphi / Free Pascal headers and length prefixes are read
big-endian; `BSTR`, `UNICODE_STRING` and PE resources are always little-endian
(Windows runs little-endian).

### What a scan looks for

| Kind | Default | How candidates are found |
| --- | --- | --- |
| Delphi strings | on | Every `FF FF FF FF` (`refCnt` = -1, i.e. a literal) followed by a valid header, length, characters and terminator; with Free Pascal layouts also eight `FF` bytes followed by a 64-bit length. Delphi keeps literals in the code section, so executable segments are scanned too. |
| Delphi RTTI names | on | Every pointer-aligned value that points 88 bytes (32-bit Delphi 2009+), 76 bytes (32-bit Delphi 2007 and earlier) or 200 bytes (64-bit; 176 for the first 64-bit compilers) past its own address: a VMT's `vmtSelfPtr`. Its class name, its type information's name and the names in its published field and method tables are reported as `ShortString`s of any length (source "rtti"). With Free Pascal layouts, Free Pascal VMTs (`InstanceSize`, `-InstanceSize`, ..., `ClassName`) are followed too. |
| Delphi heap strings | off | Headers (`codePage` of a known code page, `elemSize` 1 or 2) followed by a reference count from 0 to 2^20, a length, the characters and the terminator: strings on the heap of a memory dump. |
| `UNICODE_STRING` / `ANSI_STRING` | on | Every pointer-aligned position whose fields pass the checks above and whose `Buffer` points at readable text that is NUL-terminated inside `MaximumLength` (or fills it exactly), as `RtlInitUnicodeString` and `RTL_CONSTANT_STRING` leave it; `relaxedCountedStrings` drops this and the padding check for memory dumps. |
| PE string tables | on | The `RT_STRING` resources of PE views. |
| `BSTR` | off | Every 4-byte-aligned even byte length followed by that many bytes of plausible UTF-16LE text (any script) and a two-byte NUL, plus unaligned runs of Latin-1 UTF-16LE text preceded by their byte length. |
| `ShortString` | off | RTTI-style names (identifiers, dotted unit names, generic instantiations such as `TList<System.Integer>`) preceded by a length byte that is not printable ASCII, so lengths 32-126 are found only through RTTI or in chains. ShortStrings have no structure beyond the length byte; random data does produce some matches. |
| Length-prefixed chains | off | Three or more consecutive strings that each start with their length: 8-bit byte counts with UTF-8 text, or 16-bit character counts with UTF-16LE text. |
| `std::string` | off | Every pointer-aligned position, for the layout and character types selected in the settings. Objects in a file image are usually not constructed yet; this is meant for memory dumps. |

Every result must also look like text: at least `minLength` characters (4),
at least `minPrintableRatio` (0.9) of them printable, at least one letter or
digit, and letters from at most two writing systems of which at most one is
not Latin (random UTF-16 data mostly mixes CJK and Hangul). Scanned `BSTR` and
`UNICODE_STRING` text is also rejected when it is single-byte data read two
bytes at a time: CJK Extension A characters (which real text practically never
uses), characters made of two printable ASCII bytes, or every second character
the same Latin-1 character (an array of pointers). On two Delphi-built
uninstallers these checks cut the scan's `UNICODE_STRING` / `ANSI_STRING` /
`BSTR` results from about 400 (nearly all noise) to a handful. When results
overlap, the kind earlier in this order wins: Delphi `UnicodeString`, Delphi
`AnsiString`, `UNICODE_STRING`, `ANSI_STRING`, `BSTR`, `std::string`,
`std::wstring`, `ShortString`, length-prefixed strings.

The view is scanned in 4 MiB windows that overlap by `maxStringKiB`, so strings
crossing a window boundary are found once. A scan stops after `maxScanMiB` and
keeps at most 100000 strings; the report says when either limit was reached.

`Recognize String at Address` also accepts heap strings (Delphi `refCnt` >= 0),
strings with a single character, and a cursor placed on a Delphi or Free Pascal
header instead of the first character.

### Code pages

`ANSI_STRING` text, Delphi `AnsiString`s without their own code page (pre-2009
literals and code page 0, CP_ACP) and the header-less Free Pascal layout are
decoded with the `ansiCodePage` setting. With `auto`, PE views use the code
page their resources imply: the version resource's `VarFileInfo\Translation`
code page, else the code pages of the resource data entries, else the default
ANSI code page of the resources' languages (Russian: 1251, Japanese: 932,
Simplified Chinese: 936, Polish: 1250, ...); 1252 when nothing says (also for
COFF views and views with a Windows platform). All other views use UTF-8, the
ANSI code page of Delphi and Free Pascal on Linux and macOS; set the code page
explicitly for a raw memory dump of a Windows process. `oemCodePage` (by
default the OEM code page that goes with the ANSI one, for example 866 for
1251) decodes `OEM_STRING`s in the decompiler. The scan report says which code
page was used and where it came from.

## Decompiler string rendering

On Binary Ninja versions that provide `StringRecognizer` (6.0 and later), the
plugin registers a recognizer that renders constants in HLIL as strings when
they point at a Delphi `AnsiString` / `UnicodeString` literal (shown as
`delphi"..."`, including 64-bit Free Pascal literals when enabled), the first
character of a `BSTR` (`bstr"..."`), a `UNICODE_STRING` (`us"..."`) or an
`ANSI_STRING` (`ansi"..."`); with `hlilShortStrings` also at a plausible
`ShortString` (`short"..."`). Pointers to `void`, 1- and 2-byte integers, wide
characters and the `UNICODE_STRING` / `ANSI_STRING` / `STRING` / `OEM_STRING`
structure types are inspected; with `hlilIntegerConstants` (on) also
pointer-sized integer constants that point into a readable segment, because
Delphi code without type information passes string literals to RTL helpers
such as `@LStrAsg` as plain integers. The recognizer uses the view's code page
and `minPrintableRatio` settings (re-read every two seconds) and `minLength`
for ShortStrings; the other layouts accept single characters because their
structure is checked. Each check reads the 12 bytes in front of the address
and the structure at it; longer reads follow only when a length field is
plausible. Python string recognizers run for every matching constant during
analysis; turn `hlilRecognizer` off if analysis becomes slow. Setting changes
apply to functions analyzed afterwards.

## Stack strings

`Recover Stack Strings` reads the function's MLIL and collects constant writes
into stack variables:

* `var = constant`, `var.field = constant` and stores through `&var`,
  `&var.field`, `&var + constant`, and through registers or variables MLIL
  data flow knows hold a stack address (`rax = &var_30; *(rax + 4) = ...`),
  including structure-field stores;
* sources: integer constants, constant pointers, constant data, loads from a
  constant address in a read-only segment (for example SSE constants in
  `.rdata`) and values MLIL data flow resolves to a constant. Loads from
  writable segments are ignored, because their contents can change at run
  time; the report counts them.

Writes are applied in instruction order (a later write replaces earlier bytes)
without regard to control flow. When a write replaces text with different
text (a buffer reused for another string), the block as it was before is kept
too, and its strings are reported as "overwritten later". Each contiguous block
of written bytes is split at NUL boundaries and into runs of printable
characters; plausible strings are taken as UTF-8 first, then as UTF-16LE from
the bytes no UTF-8 string claimed. Index-dependent decode operations count from
the first byte of each block (see `skip` and `per_string` below).

When analysis was skipped for a function (it is too large, or excluded by a
setting), the command says so and offers to analyze it.

## Decode operations

Operations are applied in order, like a loop
`for (i = 0; i < n; i++) buf[i] = op_k(... op_1(buf[i]) ...)`. Write them
separated by `;`, `,` or new lines, with decimal or `0x` hex operands, as
`name k`, `name=k` or `name(k)`. A mistyped name is reported with the list of
valid names.

| Operation | Operand | Effect at index `i` (bytes mod 256, words mod 65536) |
| --- | --- | --- |
| `xor_const` (alias `xor`) | 0-255 | `b ^ k` |
| `add` | 0-255 | `b + k` |
| `sub` | 0-255 | `b - k` |
| `rol` (alias `rotl`) | 0-255 | rotate left by `k % 8` |
| `ror` (alias `rotr`) | 0-255 | rotate right by `k % 8` |
| `not` | none | `~b` |
| `xor_index` | optional, 0-255 | `b ^ (i + k)` |
| `add_index` | optional, 0-255 | `b + i + k` |
| `sub_index` | optional, 0-255 | `b - i - k` |
| `xor_mul_index` | 0-255 | `b ^ (k * i)` |
| `xor_key` | key | `b ^ key[i % len(key)]` |
| `add_key` | key | `b + key[i % len(key)]` |
| `sub_key` | key | `b - key[i % len(key)]` |
| `xor16` | 0-0xFFFF | each little-endian 16-bit word `w ^ k` (UTF-16 strings) |
| `add16` | 0-0xFFFF | `w + k` |
| `sub16` | 0-0xFFFF | `w - k` |
| `chain_xor` | optional, 0-255 | `b[i] ^ b[i - 1]` (the previous encoded byte; `k` before the first) |
| `running_xor` | optional, 0-255 | `b[i] ^ out[i - 1]` (the previous decoded byte; `k` before the first) |

Keys (1 to 256 bytes) are written as byte lists, `xor_key 0x12 0x34 0x56`,
`xor_key(0x12, 0x34)` or `xor_key [1, 2, 3]`, or as quoted text,
`xor_key "secret"`.

Two directives change where the index counts from: `skip n` leaves the first
`n` bytes alone and starts the index at byte `n` (for a key or a different
string in front of the encoded one); `per_string` restarts the index after
every run of NUL bytes and leaves the NUL bytes alone.

Example: `xor_const 0x5a; add 3`. At most 64 operations are accepted.

## Automatic decoding

The `(Auto-Detect)` commands try every key of `xor_const`, `add`, `xor_index`,
`add_index` and `sub_index` (1280 candidates; `sub k` is `add 256 - k`) and
score the plausible strings each decoding produces: common lowercase letters
and spaces count most, symbols and non-ASCII characters least, isolated
letters and runs of one character less, strings followed by a NUL terminator
twice (a wrong key almost never turns the encoded terminator into NUL), and
characters decoded from runs of NUL bytes (padding) count against it. When the
block holds NUL bytes, each operation is also tried with `per_string`, so that
a terminator stored separately from the encoded characters stays a terminator.
A decoding is used only when at least half of the block's non-NUL bytes end up
in plausible strings (nine tenths when no string is NUL-terminated), its
characters are text-like on average, and it beats the undecoded bytes by more
than a quarter. Near-equivalent keys (for
example `xor 1` and `sub 1` on mostly odd bytes) can tie on short strings; the
selection report lists the runners-up. Selections are ranked on their first
16 KiB.

## Annotations

Every comment line the plugin writes starts with `[SR] `, for example
`[SR] Delphi UnicodeString: "True"`. Running a command again replaces the
plugin's earlier lines at that address and keeps your own lines. An annotating
scan also removes the lines the previous annotating scan wrote at addresses the
new scan no longer reports (for example after raising `minLength`).

With `defineDataVariables`, the commands define `char` / `wchar16` arrays over
the characters (for `UNICODE_STRING` / `ANSI_STRING` including the NUL that
follows inside `MaximumLength`) and unsigned integers over length prefixes;
with `defineStructures` they also type the structures: `UNICODE_STRING` /
`ANSI_STRING` (imported from the view's type library when it has them, else
defined as user types; the WOW64 variants as `UNICODE_STRING32` /
`UNICODE_STRING64`), the Delphi / Free Pascal header (`DelphiStrRec`,
`DelphiStrRecLegacy`, `FpcStrRec64`, `FpcStrRec64Legacy`) and `std::string`
objects (`std_string_msvc`, `std_u16string_libcxx`, ...). They never define
data inside a function or over a data variable you defined yourself. With
`addTags` they add a `String Recognizers` tag at each string, so the Tags
sidebar lists them.

The addresses the plugin annotated, the data variables it defined (with their
types), the structure types it defined, its tags and the last scan are stored
in the database metadata key `string_recognizers.state` (the operations last
entered in `string_recognizers.last_ops`). `Clear Annotations...` removes the
`[SR] ` lines and the tags at exactly those addresses and, if you choose so,
the data variables the plugin defined that still have the type it gave them
(variables you changed since are kept) together with the structure types it
defined itself (`DelphiStrRec`, `std_string_msvc`, its own `UNICODE_STRING` /
`ANSI_STRING`, ...). A structure type is removed only when it is unchanged and
no data variable, function or other type uses it any more; the message names
the types it kept, and a later `Clear Annotations...` tries again. Types
imported from a type library are left in place. Choosing to keep the data
variables keeps the structure types too. Each command is also one undo step.

The annotation index holds up to 1,000,000 entries (a comment address, a data
variable, a tag or a type each; a 100,000-result scan with structures and tags
needs at most 400,000). Should it ever be full, the annotations that do
not fit are still made but not recorded: the report and a message say how
many, and `Clear Annotations...` says that it could not remove them.

The stored copy of the last scan holds at most 50,000 results, texts cut at
1,024 characters, and only as many results as fit in the 64 Mi-character
state document (the annotation index always fits). `Show Last Scan Report` and
`Export Last Scan...` say when they read the stored copy and how many results
it lacks. When `Annotate Last Scan Results` works on a stored copy that lacks
results, it keeps the comment lines of the previous scan (it cannot tell stale
ones from the results it lacks); the next `Scan View` cleans them up.

## Settings

Under **Settings > String Recognizers**:

| Key | Default | Meaning |
| --- | --- | --- |
| `string_recognizers.scanDelphi` | `true` | Scan for Delphi `AnsiString` / `UnicodeString` literals. |
| `string_recognizers.scanDelphiRtti` | `true` | Follow Delphi VMTs to their RTTI names. |
| `string_recognizers.scanDelphiHeap` | `false` | Also scan for Delphi heap strings (memory dumps). |
| `string_recognizers.freePascal` | `auto` | Free Pascal layouts: `auto` (RTL symbols or version string), `on`, `off`. |
| `string_recognizers.scanWindowsStructs` | `true` | Scan for `UNICODE_STRING` / `ANSI_STRING`. |
| `string_recognizers.relaxedCountedStrings` | `false` | Memory-dump mode for `UNICODE_STRING` / `ANSI_STRING` scans: accept nonzero 64-bit padding and buffers without a NUL after the text. |
| `string_recognizers.scanBstr` | `false` | Scan for `BSTR`s. |
| `string_recognizers.scanShortStrings` | `false` | Scan for Delphi `ShortString` names. |
| `string_recognizers.scanPrefixedChains` | `false` | Scan for chains of length-prefixed strings. |
| `string_recognizers.scanStringTables` | `true` | Read the `RT_STRING` resources of PE views. |
| `string_recognizers.scanStdStrings` | `false` | Scan for `std::string` objects. |
| `string_recognizers.stdStringCompiler` | `auto` | `std::string` layout for scans: `auto` (Windows / PE: `msvc`, Linux / ELF: `libstdc++`, macOS, iOS, FreeBSD, Android / Mach-O: `libc++`), `msvc`, `msvc-debug`, `libstdc++` (C++11 ABI, then copy-on-write), `libc++`, `libc++-alt`. |
| `string_recognizers.stdStringCharType` | `char+wchar_t` | Character types for scans: `char+wchar_t` (`wchar_t` is 2 bytes on Windows / PE, 4 elsewhere), `char`, `wchar_t`, `all` (1, 2 and 4 bytes). |
| `string_recognizers.ansiCodePage` | `auto` | ANSI code page (see [Code pages](#code-pages)). |
| `string_recognizers.oemCodePage` | `auto` | OEM code page for `OEM_STRING`. |
| `string_recognizers.includeCode` | `true` | Also scan executable segments. |
| `string_recognizers.minLength` | `4` | Minimum characters for scans, stack strings, decoded selections and decompiler ShortStrings. |
| `string_recognizers.minPrintableRatio` | `0.9` | Minimum share of printable characters (every command and the decompiler). |
| `string_recognizers.maxStringKiB` | `64` | Longest string recognized (1-16384 KiB); larger values make scans slower. |
| `string_recognizers.maxScanMiB` | `256` | A scan stops after this many MiB. |
| `string_recognizers.addComments` | `true` | Write comments. |
| `string_recognizers.defineDataVariables` | `true` | Define character arrays and length-prefix integers. |
| `string_recognizers.defineStructures` | `true` | Also type the string structures. |
| `string_recognizers.addTags` | `false` | Tag each recognized string. |
| `string_recognizers.showReport` | `true` | Show a Markdown report after each command. |
| `string_recognizers.hlilRecognizer` | `true` | Render recognized strings in the decompiler. |
| `string_recognizers.hlilIntegerConstants` | `true` | Also render pointer-sized integer constants that point at a string. |
| `string_recognizers.hlilShortStrings` | `false` | Also render `ShortString`s in the decompiler. |

## Limitations

* Stack-string recovery is flow-insensitive and only sees constant writes;
  overwritten versions of a buffer are kept, but the order of writes on
  different paths is not modeled.
* Automatic decoding tries single-key operations only; multi-byte keys and
  chained operations have to be entered.
* Free Pascal's pre-2.7 64-bit `UnicodeString` / `WideString` headers are not
  recognized (only the `AnsiString` one).
* Windows code pages without a Python codec (for example 10001 x-mac-japanese
  or the EBCDIC variants other than 37, 500, 875, 1026, 1140, 20273 and
  20424) are decoded with the ANSI code page.
* Structure types are defined from C declarations, which Binary Ninja parses
  with the view's platform; in views without a platform (for example a raw
  memory dump without an architecture) the structures stay untyped and are
  counted as skipped in the report, while the character arrays are still
  defined.
* Data variables are typed, not named; the `[SR]` comment and the array
  carry the text.

## How it was tested

The parsers live in `string_recognizers/core` (standard library only) and are
tested with byte vectors taken from real sources (Delphi literals and RTTI
names copied from Delphi-built executables, `BSTR`s from `SysAllocString`,
`UNICODE_STRING` / `ANSI_STRING` from `RtlInitUnicodeString` /
`RtlInitAnsiString`), with layouts assembled by hand from the MS STL,
libstdc++, libc++ and Free Pascal RTL sources and the PE format specification,
with builder/parser round trips, and with 2000 seeded fuzz iterations per
parser (fewer for whole PE images and full scans; every parser returns a
result or raises its own `ParseError`; no other exception escapes). The
scanners were also run over two Delphi-built Inno Setup uninstallers (32- and
64-bit): Delphi literals, about 1400 RTTI class names each and the 490 string
table entries are found in under a second each with the default settings.

The Binary Ninja side (`bn_adapter.py`, `plugin.py`) is tested against an
offline stand-in of the Binary Ninja API in `tests/fake_binaryninja`. When a
Binary Ninja installation is found, `tests/test_fake_api_conformance.py`
compares that stand-in with the installed Python API sources (function
signatures, attributes, enum values); it was run against Binary Ninja 6.0.
The automated tests do not drive a running Binary Ninja.

```
python -m pytest tests/ -v
```

The test suite passes on CPython 3.10 to 3.14 and needs only `pytest`.

## License

MIT, Copyright (c) 2026 Kazuma Matsumoto; see [LICENSE](LICENSE).
