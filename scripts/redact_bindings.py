# Copyright 2026 SIROS Foundation. BSD 2-Clause License.
"""UniFFI records do not inherit Rust's redacted Debug implementation."""

from pathlib import Path
import re
import sys

records = ("IssuedInstance", "ProtectedMetadata", "ProtectedRenewal", "ProofJob")
if sys.argv[1] == "kotlin":
    path = Path("bindings/kotlin/uniffi/engine_adapter_sdk/engine_adapter_sdk.kt")
    code = path.read_text()
    for name in records:
        # Match only this record's constructor, even if a future template changes.
        constructor = rf"(data class {name}\s*\([^{{}}]*?\)\s*\{{)\s*(?=companion object)"
        method = f'override fun toString(): String = "{name}(<redacted>)"'
        code, count = re.subn(constructor, rf"\1\n    {method}\n    ", code)
        if count != 1:
            raise SystemExit(f"Unexpected Kotlin binding for {name}")
elif sys.argv[1] == "swift":
    path = Path("bindings/swift/engine_adapter_sdk.swift")
    code = path.read_text()
    for name in records:
        if code.count(f"public struct {name} ") != 1:
            raise SystemExit(f"Unexpected Swift binding for {name}")
        code += f"""
extension {name}: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {{
    public var description: String {{ "{name}(<redacted>)" }}
    public var debugDescription: String {{ description }}
    public var customMirror: Mirror {{ Mirror(self, children: [:]) }}
}}
"""
else:
    raise SystemExit("Expected kotlin or swift")
path.write_text(code)
