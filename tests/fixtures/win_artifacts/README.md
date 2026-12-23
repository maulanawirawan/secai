Synthetic artifacts. The registry hives were written by Windows itself
(RegLoadAppKey) and the prefetch body was compressed by Windows
(RtlCompressBuffer), so the parsers are tested against the real formats.
Every name, path and time in them is invented.
