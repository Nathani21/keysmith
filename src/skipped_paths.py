"""Files that are tests, examples or documentation."""

import re

TEST_FILE = re.compile(
    r"(?:^|/)(?:tests?|testing|__tests__|spec|e2e|fixtures?|__mocks__|mocks?|examples?|samples?|docs?)/"
    r"|(?:^|/)(?:test_[^/]*|conftest)\.py$|[._-](?:test|spec|stories|mock)s?\.\w+$",
    re.I,
)
