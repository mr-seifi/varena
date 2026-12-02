Interop note (maintainers): some MTAs send XCLIENT/XFORWARD lines with long attribute lists
between BDAT chunks, and enforcing the normal 2000-byte MaxLineLength there has broken
delivery from them before. When the line limit is re-enabled inside a BDAT transaction, use a
generous fixed limit (64 KiB is enough for any real client) rather than MaxLineLength; the
memory concern only applies to unbounded lines.
