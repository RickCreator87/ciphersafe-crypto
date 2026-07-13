"""Shared test fixtures."""

from pathlib import Path
import pytest


@pytest.fixture
def sample_code_dir(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(
        'import hashlib\n'
        'import os\n\n'
        'def hash_data(d):\n'
        '    return hashlib.md5(d).hexdigest()\n\n'
        'def secure_hash(d):\n'
        '    return hashlib.sha256(d).hexdigest()\n\n'
        'def get_random():\n'
        '    return os.urandom(32)\n\n'
        'def weak_random():\n'
        '    import random\n'
        '    return random.random()\n\n'
        'def encrypt_password(password, secret):\n'
        '    return hashlib.sha256(password).hexdigest()\n'
    )
    (tmp_path / "config.py").write_text(
        'DES_KEY = "mydeskey"\n'
        'RC4_KEY = "myrc4key"\n'
    )
    return tmp_path


@pytest.fixture
def clean_code_dir(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(
        'import hashlib\n'
        'import os\n\n'
        'def secure_hash(d):\n'
        '    return hashlib.sha256(d).hexdigest()\n\n'
        'def get_random():\n'
        '    return os.urandom(32)\n'
    )
    return tmp_path
