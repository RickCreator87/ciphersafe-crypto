"""CLI tests."""

from cipherforge.__main__ import main, build_parser


def test_version(capsys):
    try:
        main(["--version"])
    except SystemExit:
        pass
    captured = capsys.readouterr()
    assert "cipherforge" in captured.out.lower()


def test_no_command():
    assert main([]) == 0


def test_parser_commands_with_input():
    parser = build_parser()
    for cmd in ["hash", "audit", "compliance"]:
        args = parser.parse_args([cmd, "test-input"])
        assert args.command == cmd


def test_parser_commands_optional():
    parser = build_parser()
    for cmd in ["encrypt", "decrypt"]:
        args = parser.parse_args([cmd])
        assert args.command == cmd


def test_hash_command(capsys):
    result = main(["hash", "hello"])
    assert result == 0
    captured = capsys.readouterr()
    assert "sha256" in captured.out.lower()


def test_audit_command(tmp_path, capsys):
    (tmp_path / "bad.py").write_text('hashlib.md5(data)\n')
    result = main(["audit", str(tmp_path)])
    assert result == 1
    captured = capsys.readouterr()
    assert "critical" in captured.out.lower() or "CRITICAL" in captured.out
