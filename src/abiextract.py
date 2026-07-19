'''Extract function selectors and event topics from ABI JSON.'''
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

MASK64 = (1 << 64) - 1
RATE = 136
ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rol(value: int, shift: int) -> int:
    if shift == 0:
        return value & MASK64
    return ((value << shift) | (value >> (64 - shift))) & MASK64


def _keccak_f(state: list[int]) -> list[int]:
    for rc in ROUND_CONSTANTS:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        state[0] ^= rc
    return state


def keccak256(data: bytes) -> bytes:
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % RATE != RATE - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), RATE):
        block = padded[offset:offset + RATE]
        for index in range(RATE // 8):
            state[index] ^= int.from_bytes(block[index * 8:(index + 1) * 8], 'little')
        state = _keccak_f(state)
    output = bytearray()
    for index in range(RATE // 8):
        output.extend(state[index].to_bytes(8, 'little'))
    return bytes(output[:32])


@dataclass(frozen=True)
class AbiParam:
    type: str
    components: tuple['AbiParam', ...] = ()

    def canonical(self) -> str:
        if self.type.startswith('tuple'):
            inner = ','.join(part.canonical() for part in self.components)
            return '(' + inner + ')' + self.type[5:]
        return self.type


@dataclass(frozen=True)
class AbiEntry:
    kind: str
    name: str
    inputs: tuple[AbiParam, ...] = ()
    anonymous: bool = False

    @property
    def signature(self) -> str:
        parts = ','.join(part.canonical() for part in self.inputs)
        return self.name + '(' + parts + ')'


@dataclass(frozen=True)
class SignatureResult:
    signature: str
    value: str


@dataclass(frozen=True)
class Extraction:
    functions: tuple[SignatureResult, ...]
    events: tuple[SignatureResult, ...]


def _param_from_json(raw: dict[str, Any]) -> AbiParam:
    components = raw.get('components', [])
    if not isinstance(components, list):
        components = []
    return AbiParam(
        type=str(raw.get('type', '')),
        components=tuple(_param_from_json(item) for item in components if isinstance(item, dict)),
    )


def parse_abi(raw: Any) -> tuple[AbiEntry, ...]:
    if not isinstance(raw, list):
        raise ValueError('ABI root must be a JSON array')
    entries: list[AbiEntry] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        kind = item.get('type')
        name = item.get('name')
        if kind not in {'function', 'event'} or not isinstance(name, str) or not name:
            continue
        raw_inputs = item.get('inputs', [])
        if not isinstance(raw_inputs, list):
            raw_inputs = []
        inputs = tuple(_param_from_json(part) for part in raw_inputs if isinstance(part, dict))
        entries.append(AbiEntry(kind=kind, name=name, inputs=inputs, anonymous=bool(item.get('anonymous', False))))
    return tuple(entries)


def selector(signature: str) -> str:
    return '0x' + keccak256(signature.encode('utf-8'))[:4].hex()


def topic(signature: str) -> str:
    return '0x' + keccak256(signature.encode('utf-8')).hex()


def extract(entries: Sequence[AbiEntry]) -> Extraction:
    functions: list[SignatureResult] = []
    events: list[SignatureResult] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        signature = entry.signature
        key = (entry.kind, signature)
        if key in seen:
            continue
        if entry.kind == 'function':
            seen.add(key)
            functions.append(SignatureResult(signature, selector(signature)))
        elif entry.kind == 'event' and not entry.anonymous:
            seen.add(key)
            events.append(SignatureResult(signature, topic(signature)))
    return Extraction(
        functions=tuple(sorted(functions, key=lambda item: item.signature)),
        events=tuple(sorted(events, key=lambda item: item.signature)),
    )


def save_cache(path: Path, extraction: Extraction) -> None:
    with sqlite3.connect(path) as connection:
        connection.execute('CREATE TABLE IF NOT EXISTS functions (signature TEXT PRIMARY KEY, selector TEXT NOT NULL)')
        connection.execute('CREATE TABLE IF NOT EXISTS events (signature TEXT PRIMARY KEY, topic TEXT NOT NULL)')
        connection.executemany(
            'INSERT OR REPLACE INTO functions VALUES (?, ?)',
            [(item.signature, item.value) for item in extraction.functions],
        )
        connection.executemany(
            'INSERT OR REPLACE INTO events VALUES (?, ?)',
            [(item.signature, item.value) for item in extraction.events],
        )


def format_text(extraction: Extraction, show_selectors: bool, show_events: bool) -> str:
    blocks: list[str] = []
    if show_selectors:
        lines = ['Selectors:']
        lines.extend(f'{item.signature} {item.value}' for item in extraction.functions)
        blocks.append('\n'.join(lines))
    if show_events:
        lines = ['Event topics:']
        lines.extend(f'{item.signature} {item.value}' for item in extraction.events)
        blocks.append('\n'.join(lines))
    return '\n\n'.join(blocks)


def to_payload(extraction: Extraction, show_selectors: bool, show_events: bool) -> dict[str, list[dict[str, str]]]:
    payload: dict[str, list[dict[str, str]]] = {}
    if show_selectors:
        payload['selectors'] = [
            {'signature': item.signature, 'selector': item.value} for item in extraction.functions
        ]
    if show_events:
        payload['events'] = [
            {'signature': item.signature, 'topic': item.value} for item in extraction.events
        ]
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='abiextract', description='Extract selectors and event topics from an ABI JSON file.')
    parser.add_argument('abi', type=Path, help='Path to the ABI JSON file')
    parser.add_argument('--selectors', action='store_true', help='Print function selectors')
    parser.add_argument('--events', action='store_true', help='Print event topics')
    parser.add_argument('--json', action='store_true', help='Print JSON instead of text')
    parser.add_argument('--db', type=Path, help='Optional SQLite cache file')
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        raw = json.loads(args.abi.read_text(encoding='utf-8'))
        extraction = extract(parse_abi(raw))
        if args.db is not None:
            save_cache(args.db, extraction)
    except (OSError, json.JSONDecodeError, ValueError, sqlite3.Error) as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2
    show_selectors = args.selectors or not (args.selectors or args.events)
    show_events = args.events or not (args.selectors or args.events)
    if args.json:
        print(json.dumps(to_payload(extraction, show_selectors, show_events), indent=2, sort_keys=True))
    else:
        print(format_text(extraction, show_selectors, show_events))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
