"""Unit tests for sb/results2csv.py."""

import sb.results2csv


def _sample_task_log() -> dict:
    return {
        "filename": "dataset/arithmetic/token.sol",
        "tool": {"id": "resolver", "mode": "solidity"},
        "runid": "20260315_0503",
        "result": {
            "start": 1773551143.220287,
            "duration": 5.3389129638671875,
            "exit_code": 0,
        },
    }


def _sample_parser_output() -> dict:
    return {
        "parser": {"version": "2026/03/14"},
        "findings": [
            {"name": "Assertion warning"},
            {"name": "Assertion warning"},
            {"name": "Assertion warning"},
            {"name": "Assertion warning"},
            {"name": "Other finding"},
        ],
        "infos": [],
        "errors": [],
        "fails": [],
    }


def test_data2csv_preserves_duplicate_findings_excel_encoding() -> None:
    fields = ["findings"]

    row = sb.results2csv.data2csv(_sample_task_log(), _sample_parser_output(), False, fields)

    assert row == [
        "Assertion_warning,Assertion_warning,Assertion_warning,Assertion_warning,Other_finding"
    ]


def test_data2csv_preserves_duplicate_findings_postgres_encoding() -> None:
    fields = ["findings"]

    row = sb.results2csv.data2csv(_sample_task_log(), _sample_parser_output(), True, fields)

    assert row == [
        "{Assertion_warning,Assertion_warning,Assertion_warning,Assertion_warning,Other_finding}"
    ]