# Apply Progress

## TDD Cycle Evidence

| Task | RED | GREEN | REFACTOR |
| :--- | :--- | :--- | :--- |
| Implement RFC 1918 private IP filtering | Added `tests/test_geo.py` testing private IP addresses. Ran `pytest` and got `AssertionError: 'fail' != 'local'`. | Added `ipaddress` parsing and `.is_private` check in `core/geo.py` catching `ValueError`. | Code was well structured, just added to the existing fast-return block. No further refactor needed. |
| Formalize the test suite | Created `tests/__init__.py` and `tests/test_geo.py` using `unittest` and `core.geo.obtener_geolocalizacion` checking for loopback and private IP status. Tests failed. | Implemented test file with `test_localhost`, `test_private_ip`, `test_another_private_ip`. Running tests succeeded. | Code is clean. |
