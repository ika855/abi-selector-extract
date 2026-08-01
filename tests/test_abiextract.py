import io
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import abiextract


class HashTest(unittest.TestCase):
    def test_transfer_selector(self):
        self.assertEqual(abiextract.selector('transfer(address,uint256)'), '0xa9059cbb')

    def test_transfer_event_topic(self):
        self.assertEqual(
            abiextract.topic('Transfer(address,address,uint256)'),
            '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        )


class ParseTest(unittest.TestCase):
    def test_tuple_signature(self):
        raw = [
            {
                'type': 'function',
                'name': 'setPair',
                'inputs': [
                    {
                        'type': 'tuple',
                        'components': [{'type': 'address'}, {'type': 'uint256'}],
                    }
                ],
            }
        ]
        entries = abiextract.parse_abi(raw)
        self.assertEqual(entries[0].signature, 'setPair((address,uint256))')

    def test_non_array_root(self):
        with self.assertRaises(ValueError):
            abiextract.parse_abi({'type': 'function'})


class ExtractTest(unittest.TestCase):
    def test_duplicates_and_anonymous(self):
        raw = [
            {'type': 'function', 'name': 'balanceOf', 'inputs': [{'type': 'address'}]},
            {'type': 'function', 'name': 'balanceOf', 'inputs': [{'type': 'address'}]},
            {'type': 'event', 'name': 'Ping', 'anonymous': True, 'inputs': []},
            {'type': 'event', 'name': 'Ping', 'inputs': []},
        ]
        result = abiextract.extract(abiextract.parse_abi(raw))
        self.assertEqual([item.signature for item in result.functions], ['balanceOf(address)'])
        self.assertEqual([item.signature for item in result.events], ['Ping()'])


class CliTest(unittest.TestCase):
    def test_selectors_json_and_cache(self):
        raw = [
            {'type': 'function', 'name': 'transfer', 'inputs': [{'type': 'address'}, {'type': 'uint256'}]},
            {'type': 'event', 'name': 'Transfer', 'inputs': [{'type': 'address'}, {'type': 'address'}, {'type': 'uint256'}]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            abi_path = Path(tmp) / 'token.abi.json'
            db_path = Path(tmp) / 'cache.db'
            abi_path.write_text(json.dumps(raw), encoding='utf-8')
            output = io.StringIO()
            with redirect_stdout(output):
                code = abiextract.main([str(abi_path), '--selectors', '--json', '--db', str(db_path)])
            self.assertEqual(code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload['selectors'][0]['selector'], '0xa9059cbb')
            with sqlite3.connect(db_path) as connection:
                row = connection.execute(
                    'SELECT selector FROM functions WHERE signature = ?',
                    ('transfer(address,uint256)',),
                ).fetchone()
            self.assertEqual(row[0], '0xa9059cbb')

    def test_missing_file_returns_two(self):
        code = abiextract.main(['missing.abi.json', '--selectors'])
        self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
