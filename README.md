# abi-selector-extract

A small ABI reader for Ethereum JSON files. It is built as a learning project: one stdlib-only module, dataclasses for ABI entries, and a CLI that prints the hashes you need for calldata and logs.

## What it does
- Reads an ABI array from a JSON file.
- Builds canonical signatures such as `transfer(address,uint256)`.
- Computes 4-byte function selectors with Keccak-256.
- Computes 32-byte event topics for non-anonymous events.
- Sorts output by signature so runs are stable.
- Stores results in SQLite when `--db` is passed.

## Usage
```sh
python src/abiextract.py token.abi.json --selectors
python src/abiextract.py token.abi.json --events --json
abiextract token.abi.json --selectors --db cache.db
```

Sample text output:
```text
Selectors:
balanceOf(address) 0x70a08231
transfer(address,uint256) 0xa9059cbb
```

## Edge cases
- Tuple parameters become `(address,uint256)`; array suffixes such as `[]` are preserved.
- Anonymous events are skipped because they do not have a signature topic.
- Entries without a `type`, `name`, or supported kind are ignored.
- Duplicate signatures are reported once per kind.
- If neither `--selectors` nor `--events` is passed, both are printed.

## Caveats
- Keccak-256 is pure Python, so very large ABIs will be slower than a native library.
- Only `function` and `event` entries are handled.
- The SQLite cache is a convenience store; it is not required for normal use.

## Tests
```sh
python -m unittest discover -s tests
```
