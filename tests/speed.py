"""Time limit for the tests that scan hostile files.

They catch rules whose work explodes, which would take minutes. A normal laptop can be several times
slower than CI, so it gets more time; the strict limit applies in CI, which every pull request must pass.
"""

import os

MAX_SECONDS = 5 if os.environ.get("CI") else 20
