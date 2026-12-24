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
types, listed in a report with clickable addresses, and rendered as strings in
the decompiler (see
[Decompiler string rendering](#decompiler-string-rendering)).

Everything runs locally. The plugin makes no network connections and collects
no telemetry.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`, search
for `String Recognizers`), or clone (or unpack) this repository into the
Binary Ninja user plugin folder (`Plugins > Open Plugin Folder...`) and restart
Binary Ninja:

```
git clone https://github.com/y637F9QQ2x/string-recognizers
```

It needs Binary Ninja build 10601 or later with Python 3. There are no Python
dependencies outside the standard library.

## Commands

All commands are under **Plugins > String Recognizers**. Every address in a
report is a link: click it to go there. Every command does its work in a
background task that shows its progress and can be cancelled; the dialogs
(operations, file name, what to remove) come first. `Recognize String at
Address` reads the bytes at the address and asks which interpretation to use
before its task starts; annotating the chosen string and showing the report run
in the task.

| Command | Menu path | Context | What it does |
| --- | --- | --- | --- |
| `Scan View` | Plugins > String Recognizers > Scan View | view | Scans the readable segments for the layouts enabled in the settings (by default Delphi literals and RTTI names, `UNICODE_STRING` / `ANSI_STRING` and PE string tables), adds comments, data variables and structure types, stores the result in the database and shows a report. The report says what was changed in the database. Only one scan per view runs at a time. |
| `Scan View (Report Only)` | Plugins > String Recognizers > Scan View (Report Only) | view | The same scan without changing comments, types or tags: a preview. The result is stored so that `Annotate Last Scan Results` can apply it later. |
| `Annotate Last Scan Results` | Plugins > String Recognizers > Annotate Last Scan Results | view | Applies the stored results of the last scan with the current annotation settings. When cancelled, what it annotated so far is recorded, so `Clear Annotations...` still removes it. |
| `Recognize String at Address` | Plugins > String Recognizers > Recognize String at Address | address | Tries every supported layout at the address (see below) and annotates the best match; when the bytes there are a pointer into the view, the string it points at is offered too. When the address is an instruction, it looks behind the constants and pointers the instruction references instead (for example `mov rcx, 0x4a1b2c`). When several layouts match and the UI is available, it asks which one to annotate. The report lists every interpretation with its structure fields and says what was annotated. |
| `Recover Stack Strings` | Plugins > String Recognizers > Recover Stack Strings | function | Rebuilds the bytes the function writes into its stack frame with constant stores, splits them at NUL boundaries and comments every plausible string at the first instruction that writes it. |
| `Decode Stack Strings...` | Plugins > String Recognizers > Decode Stack Strings... | function | Like `Recover Stack Strings`, but first decodes each stack block with operations you enter (see [Decode operations](#decode-operations)). The dialog remembers the operations you used last in this database. |
| `Decode Stack Strings (Auto-Detect)` | Plugins > String Recognizers > Decode Stack Strings (Auto-Detect) | function | Like `Recover Stack Strings`, but decodes each stack block with the single-key operation that turns it into text (see [Automatic decoding](#automatic-decoding)); the report lists the operation found for each block. |
| `Recover Stack Strings (All Functions)` | Plugins > String Recognizers > Recover Stack Strings (All Functions) | view | Runs `Recover Stack Strings` over every function and shows one report sorted by function. Functions whose analysis was skipped or that have no MLIL are listed as skipped. |
| `Decode Selection...` | Plugins > String Recognizers > Decode Selection... | selection | Decodes the selected bytes (at most 1 MiB) with operations you enter, lists the plausible UTF-8 / UTF-16LE strings and comments each one at its own address. |
| `Decode Selection (Auto-Detect)` | Plugins > String Recognizers > Decode Selection (Auto-Detect) | selection | Finds the single-key operation that turns the selection into text, decodes it and comments the strings; the report also names the runners-up. |
| `Show Last Scan Report` | Plugins > String Recognizers > Show Last Scan Report | view | Shows the result of the last scan stored in the database. |
| `Export Last Scan...` | Plugins > String Recognizers > Export Last Scan... | view | Saves every result of the last scan as CSV or JSON (by file extension; `.csv` when none is given): address, kind, structure start and end, character data location and length, encoding, text and the structure fields. Reports show at most 5000 rows; the export has all of them. In a later session, or for a view that is not among the four most recently used ones (only their full results are kept in memory), it exports the copy stored in the database, which may lack results (see [Annotations](#annotations)); the message says so. The text comes from the analyzed binary: in the CSV file a text that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`, so that spreadsheet programs show it instead of evaluating it as a formula (the JSON file keeps the text as it is). A cancelled export leaves a partial file and says so. |
| `Clear Annotations...` | Plugins > String Recognizers > Clear Annotations... | view | Removes what the plugin added (see [Annotations](#annotations)); it asks whether to remove the data variables and structure types too. When cancelled, what it has not removed yet stays recorded for the next run. |

## Recognized layouts

| Kind | Layout and checks |
| --- | --- |
| Delphi `UnicodeString` | The pointer refers to the first character. In front of it: `codePage` (UInt16) = 1200, `elemSize` (UInt16) = 2, `refCnt` (Int32), `length` (Int32, UTF-16 code units). `length` must be positive, the characters must be valid UTF-16 and a two-byte NUL must follow exactly at `length`. 32- and 64-bit literals use the same 12-byte header; the two Delphi-built Inno Setup uninstallers in [Development](#development) (32- and 64-bit) were checked for this. |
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
| `ShortString` | off | RTTI-style names (identifiers, dotted unit names, generic instantiations such as `TList<System.Integer>`) preceded by a length byte that is not printable ASCII, so lengths 32-126 are found only through RTTI or in chains. A `ShortString` has no structure beyond the length byte, so random data produces some matches. Names made only of the letters `A`, `P` to `W` inside executable segments are skipped: they are x86-64 push instructions and REX prefixes (`UVWATAUA`). |
| Length-prefixed chains | off | Three or more consecutive strings that each start with their length: 8-bit byte counts with UTF-8 text, or 16-bit character counts with UTF-16LE text. A chain whose counts and text together are only printable ASCII (8-bit) or printable ASCII UTF-16LE characters (16-bit) is plain text split at characters read as counts, and is skipped. For 16-bit chains a first count of 0 to 2 (or below `minLength`) just before UTF-16 text, such as the `Flags` of a message table entry, is left out of the check, so it does not make the text a chain. Counts of 9, 10 and 13 (tab, line feed, carriage return) are common string lengths: when the strings contain no tab or line break themselves, the span counts as text only if some count is printable and none is 13, so a chain whose counts are all 9, 10 or 13 is found while multi-line text is not. The bytes of such text and of a real chain are the same, so a 16-bit chain of printable ASCII text whose counts are all 9, 10 or 32 to 126 with at least one of 32 to 126 is skipped too. |
| `std::string` | off | Every pointer-aligned position, for the layout and character types selected in the settings. Objects in a file image are usually not constructed yet; this is meant for memory dumps. |

Every result must also look like text: at least `minLength` characters (4),
at least `minPrintableRatio` (0.9) of them printable, at least one letter or
digit, and letters from at most two writing systems of which at most one is
not Latin (random UTF-16 data mostly mixes CJK and Hangul). Scanned `BSTR` and
`UNICODE_STRING` text is also rejected when it is single-byte data read two
bytes at a time: CJK Extension A characters (which real text practically never
uses), characters made of two printable ASCII bytes, or every second character
the same Latin-1 character (an array of pointers). In a manual check on two
Delphi-built uninstallers (not included in this repository), the scan found
about 400 `UNICODE_STRING` / `ANSI_STRING` / `BSTR` results without these
checks, nearly all of them noise; with the checks, a handful remained.

When results overlap, the kind earlier in this order wins: Delphi
`UnicodeString`, Delphi `AnsiString`, `UNICODE_STRING`, `ANSI_STRING`, `BSTR`,
`std::string`, `std::wstring`, `ShortString`, length-prefixed strings.

The view is scanned in 4 MiB windows that overlap by `maxStringKiB`, so strings
crossing a window boundary are found once. A scan stops after `maxScanMiB` and
keeps at most 100000 strings; it also stops early when the strings it found
hold more than 64 Mi characters of text or number more than 200000 (for
example many structures that all point at one long buffer).

Following pointers (`UNICODE_STRING` / `ANSI_STRING` buffers, `std::string`
data and Delphi RTTI) has a budget of 16 MiB per window (or four times the
window size, if that is more). Everything the RTTI search reads counts. For a
`UNICODE_STRING` / `ANSI_STRING` or `std::string`, what is read counts only
when its text goes on to the checks above, not when the buffer is rejected
before that (not terminated, unreadable, not valid in its encoding, or holding
a NUL character), however long it is. In a check of the 30 largest DLLs in
each of `System32` and `SysWOW64` of a Windows 11 system, with the default
settings and with every scan kind and the memory-dump mode enabled, no 4 MiB
window used more than 0.7 MiB of the budget. A window that reaches the budget
follows no more pointers but still runs its other searches (Delphi literals,
`BSTR`s, `ShortString`s, chains), and the report adds a `Pointers` line,
separate from the `Results` line of the result limit. `UNICODE_STRING` /
`ANSI_STRING` structures that share a buffer have it read and checked once (as
UTF-16 text and, if that fails, as ANSI text).

The `UNICODE_STRING` / `ANSI_STRING`, `BSTR`, chain, `std::string` and Delphi
heap-string searches each also have a budget of 256 MiB per window (or 64 times
the window size, if that is more) for text they read and decode in full but do
not keep. A text whose first 64 bytes already hold a NUL character or are not
valid in its encoding (and a `std::string` or Delphi heap-string text that is
not NUL-terminated at its length) is rejected from those bytes alone and does
not count. A search that reaches the budget stops in that window while the
other searches still run, and the report adds a `Work` line.

The report says when a limit was reached.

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

Through Binary Ninja's `StringRecognizer` API (available since Binary Ninja
5.2), the plugin registers a recognizer that renders constants in HLIL as strings when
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
for `ShortString`s; the other layouts accept single characters because their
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

[Prior art](#prior-art) describes how Binary Ninja's own outlining can show
such stores in HLIL.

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

A database whose `string_recognizers.state` was written by a newer version of
String Recognizers (a newer format version) is never overwritten: `Scan View`
still shows its report but neither annotates nor stores the result,
`Annotate Last Scan Results` and `Clear Annotations...` refuse to run, and
the other commands add their comments without recording them. Each of them
says that the plugin needs an update.

## Settings

Under **Settings > String Recognizers**:

| Key | Title | Default | Meaning |
| --- | --- | --- | --- |
| `string_recognizers.scanDelphi` | Scan for Delphi strings | `true` | Scan for Delphi `AnsiString` / `UnicodeString` literals. |
| `string_recognizers.scanDelphiRtti` | Scan Delphi RTTI names | `true` | Follow Delphi VMTs to their RTTI names. |
| `string_recognizers.scanDelphiHeap` | Scan for Delphi heap strings | `false` | Also scan for Delphi heap strings (memory dumps). |
| `string_recognizers.freePascal` | Free Pascal string layouts | `auto` | Free Pascal layouts: `auto` (RTL symbols or version string), `on`, `off`. |
| `string_recognizers.scanWindowsStructs` | Scan for UNICODE_STRING / ANSI_STRING | `true` | Find pointer-aligned `UNICODE_STRING` / `ANSI_STRING` structures whose `Buffer` points at readable text. |
| `string_recognizers.relaxedCountedStrings` | Memory-dump mode for UNICODE_STRING scans | `false` | Memory-dump mode for `UNICODE_STRING` / `ANSI_STRING` scans: accept nonzero 64-bit padding and buffers without a NUL after the text. |
| `string_recognizers.scanBstr` | Scan for BSTRs | `false` | Find `BSTR`s and Delphi `WideString` literals: a 4-byte-aligned byte length, UTF-16LE text of any script and a two-byte NUL. |
| `string_recognizers.scanShortStrings` | Scan for Delphi ShortStrings | `false` | Find RTTI-style names preceded by a length byte that is not printable. Noisy outside Delphi binaries; `scanDelphiRtti` finds RTTI names more reliably. |
| `string_recognizers.scanPrefixedChains` | Scan for chains of length-prefixed strings | `false` | Find three or more consecutive strings with 8-bit byte counts (UTF-8) or 16-bit character counts (UTF-16LE). |
| `string_recognizers.scanStringTables` | Read PE string tables | `true` | Report the strings of the `RT_STRING` resources of PE views. |
| `string_recognizers.scanStdStrings` | Scan for std::string objects | `false` | Find `std::string` / `std::wstring` objects at pointer-aligned addresses (for memory dumps). |
| `string_recognizers.stdStringCompiler` | std::string layout | `auto` | `std::string` layout for scans: `auto` (Windows / PE: `msvc`, Linux / ELF: `libstdc++`, macOS, iOS, FreeBSD, Android / Mach-O: `libc++`), `msvc`, `msvc-debug`, `libstdc++` (C++11 ABI, then copy-on-write), `libc++`, `libc++-alt`. |
| `string_recognizers.stdStringCharType` | std::string character types | `char+wchar_t` | Character types for scans: `char+wchar_t` (`wchar_t` is 2 bytes on Windows / PE, 4 elsewhere), `char`, `wchar_t`, `all` (1, 2 and 4 bytes). |
| `string_recognizers.ansiCodePage` | ANSI code page | `auto` | ANSI code page (see [Code pages](#code-pages)). |
| `string_recognizers.oemCodePage` | OEM code page | `auto` | OEM code page for `OEM_STRING`. |
| `string_recognizers.includeCode` | Scan executable segments | `true` | Also scan executable segments. |
| `string_recognizers.minLength` | Minimum length | `4` | Minimum characters for scans, stack strings, decoded selections and decompiler `ShortString`s. |
| `string_recognizers.minPrintableRatio` | Minimum printable ratio | `0.9` | Minimum share of printable characters (every command and the decompiler). |
| `string_recognizers.maxStringKiB` | Longest string (KiB) | `64` | Longest string recognized (1-16384 KiB); larger values make scans slower. |
| `string_recognizers.maxScanMiB` | Scan limit (MiB) | `256` | A scan stops after this many MiB. |
| `string_recognizers.addComments` | Add comments | `true` | Write a `[SR]` comment line for each string (see [Annotations](#annotations)). |
| `string_recognizers.defineDataVariables` | Define character arrays | `true` | Define character arrays and length-prefix integers. |
| `string_recognizers.defineStructures` | Type string structures | `true` | Also type the string structures. |
| `string_recognizers.addTags` | Tag strings | `false` | Tag each recognized string. |
| `string_recognizers.showReport` | Show report | `true` | Show a Markdown report after each command. |
| `string_recognizers.hlilRecognizer` | Recognize strings in decompiled code | `true` | Render recognized strings in the decompiler. |
| `string_recognizers.hlilIntegerConstants` | Recognize integer constants in decompiled code | `true` | Also render pointer-sized integer constants that point at a string. |
| `string_recognizers.hlilShortStrings` | Recognize ShortStrings in decompiled code | `false` | Also render constant pointers to plausible Delphi `ShortString`s in HLIL. |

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

## Prior art

The projects below, Binary Ninja itself among them, cover parts of the same
ground. Many thanks to their authors for building them and sharing what they
learned:

- [FLOSS](https://github.com/mandiant/flare-floss) (FLARE Obfuscated String
  Solver) by Mandiant (Apache-2.0) extracts stack strings, tight strings and
  strings that a program decodes with its own routines, which it emulates.
  The stack-string and decode commands here cover a small part of that:
  constant stack writes found in each function's MLIL, optionally decoded
  with operations you enter or with a detected single-key operation. For
  strings decoded at run time, FLOSS is the tool to use.
- [IDR](https://github.com/crypto2011/IDR) (Interactive Delphi Reconstructor)
  by crypto2011 (MIT) is a standalone decompiler for programs built with
  Delphi 2 to Delphi XE4. Among much else it lists their RTTI, their
  `ShortString`, `AnsiString`, `WideString` and `UnicodeString` literals and
  their resource strings.
- [DelphiHelper](https://github.com/eset/DelphiHelper) by ESET (BSD 2-Clause
  license, FreeBSD variant) is an IDA Pro plugin that parses Delphi RTTI
  structures (VMTs, field and method tables) and DFM forms.
- [Dhrake](https://github.com/huettenhain/dhrake) by huettenhain (no license
  stated) is a set of Ghidra scripts that apply IDR's symbols and build Delphi
  class and VMT structures.
- These Binary Ninja plugins work on Delphi programs:
  [Delphinja](https://github.com/psifertex/delphinja) by Jordan Wiens (MIT)
  recovers Delphi and VCL class metadata (VMTs, published method and field
  tables, RTTI) as types and names, demangles Borland symbols and ships WARP
  signatures for the Delphi runtime;
  [Delphi VMT Analyzer](https://github.com/ImNotAVirus/delphi_ninja) by
  ImNotAVirus (MIT) finds Delphi class VMTs and defines a structure for each;
  and [Delphi Mapper](https://github.com/CTM1/BinjaDelphiMapper)
  (BinjaDelphiMapper) by Claudio Teixeira (CTM1, MIT) names Delphi functions
  from a map file produced by IDR. The RTTI scan here reads some of the same
  metadata (class names and the names in published field and method tables)
  and treats it as strings: it reports and comments those names and can define
  character arrays over them, but it defines no class types and names no
  functions.
- Binary Ninja itself, by Vector 35, covers part of this ground as well. Its
  string analysis (setting `core.module.stringsAnalysis`, with
  `analysis.unicode.utf8`, `analysis.unicode.utf16` and
  `analysis.unicode.utf32`) detects strings in the binary, considering UTF-8,
  UTF-16 and UTF-32 code points; String Recognizers reads the length fields,
  headers and structures that Delphi, Free Pascal, the Windows API and the C++
  standard libraries keep around such text. Its outlining (setting
  `analysis.outlining.builtins`, on by default) can show runs of constant
  stores, such as a string written into a buffer byte by byte, as
  `__builtin_strcpy`, `__builtin_wcscpy`, `__builtin_memcpy` and related calls
  in HLIL. The stack-string commands here work on MLIL: they list the strings
  of one function or of every function in a report, comment each string at
  the earliest instruction that writes it, keep the earlier contents of a
  reused buffer and can decode each block. The decompiler rendering here uses
  Binary Ninja's `StringRecognizer` API, whose documented examples in the
  [binaryninja-api](https://github.com/Vector35/binaryninja-api) repository
  (MIT) include `encoded_strings.py`, a recognizer that decodes XOR, add and
  sub encoded strings, reading the decoder and its key from a type attribute.

[String Decoder](https://github.com/y637F9QQ2x/string-decoder) (MIT), another
extension of this suite, decodes strings with recipes (chains of cipher,
encoding and decompression steps, or a small per-byte program) applied to a
selection, an address or a string-decryption function, and searches unknown
keys by brute force. The decode commands here apply per-byte operations to
stack blocks and selections.

No code from these projects is used; this implementation follows the public
format documentation: Embarcadero's DocWiki ("Internal Data Formats
(Delphi)" and the `vmt*` offset constants of the `System` unit), the Free
Pascal Programmer's Guide, Microsoft's documentation of
`BSTR`, `UNICODE_STRING` / `ANSI_STRING`, string table and version resources
and the PE format, and the memory layouts of `std::basic_string` objects as
the public headers of the Microsoft STL, libstdc++ and libc++ declare them
(only the layouts are used, to read the objects; no library code is
included). String Recognizers is not affiliated with or endorsed by Mandiant,
crypto2011, ESET, huettenhain, Jordan Wiens, ImNotAVirus, Claudio Teixeira
(CTM1), Vector 35, Embarcadero, the Free Pascal team, Microsoft, or the GCC or
LLVM projects. If a credit here is wrong or missing, please open an issue so
that it can be corrected.

## Development

The parsers live in `string_recognizers/core` (standard library only). All
test data is synthetic and generated by the tests themselves: Delphi, Free
Pascal, `BSTR`, `UNICODE_STRING` / `ANSI_STRING` and `std::string` objects and
PE images are assembled byte by byte from the documented layouts (see
`tests/_fixtures.py` and `tests/_pe.py`); no bytes are taken from third-party
programs. The tests also use builder/parser round trips and 2000 seeded fuzz
iterations per parser (fewer for full scans; every parser returns a result or
raises its own `ParseError`; no other exception escapes). Hostile PE resource
trees (overlapping or shared directories, huge names and version values) and
scan inputs (many structures sharing one buffer, long runs of `FF` bytes) are
tested for bounded work, and a dense 32-bit table of `UNICODE_STRING`-like
values pointing into code for a complete scan. In addition, the scanners were
run by hand over two Delphi-built Inno Setup uninstallers (32- and 64-bit; not
included in this repository): Delphi literals, about 1400 RTTI class names
each and the 490 string table entries were found in under a second each with
the default settings.

The Binary Ninja side (`bn_adapter.py`, `plugin.py`) is tested against an
offline stand-in of the Binary Ninja API in `tests/fake_binaryninja`. When a
Binary Ninja installation is found, `tests/test_fake_api_conformance.py`
compares that stand-in with the installed Python API sources (function
signatures, attributes, enum values); it was run against Binary Ninja 6.0.
The automated tests do not drive a running Binary Ninja.

Run the tests the way CI does (CPython 3.10 to 3.13 on Linux and Windows);
the last command fails when the line and branch coverage of
`string_recognizers/core` drops below 90%:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

| Environment variable | Effect |
| --- | --- |
| `BN_PYTHON_API` | Directory that contains the `binaryninja` Python package of the installation `tests/test_fake_api_conformance.py` compares the stand-in with (default: the usual installation folders; the test is skipped when none is found, as on CI). |
| `STRING_RECOGNIZERS_PERF` | Set to any non-empty value to also check the wall-clock budgets of the bounded-work tests (30 seconds each). They are off by default because a fixed 30-second budget fails on shared CI runners, which are slower than a development machine; the tests still do their work and check the work caps either way. |

## License

`.github/workflows/release.yml` is the release workflow of Vector 35's
[sample_plugin](https://github.com/Vector35/sample_plugin) (MIT License),
kept unmodified as that file invites plugin repositories to do. All test
data is synthetic and generated by the tests (see [Development](#development));
the repository contains no third-party files besides that workflow.

MIT, see [LICENSE](LICENSE).
