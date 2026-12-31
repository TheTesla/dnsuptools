# DNSupTools

This is a python library enabling easy dns server record updates. Currently only
inwx.de is supported. 

This program library depends on pycurl. To use this you need:

```bash
sudo apt install libcurl4-openssl-dev libssl-dev
```

# Two-factor authentication

For INWX accounts with two-factor authentication pass the shared secret, this is the text of the QR code:

```python
from dnsuptools import dnsuptools

dnsup = dnsuptools.DNSUpTools()
dnsup.setHandler('inwx')
dnsup.handler.setUserDict({'default': 'user'})
dnsup.handler.setPasswdDict({'default': 'password'})
dnsup.handler.setSharedSecretDict({'default': 'shared secret'})
```

# Tests

```bash
python -m unittest discover
```

The tests in `tests/test_dnsupdate.py` using a real INWX account are skipped unless `DNSUPTOOLS_LIVE=1` is set and `tests/passwords.py` contains the credentials (`inwxUserDict`, `inwxPasswdDict`). They delete all records of the test domain.

# Releasing

The version is maintained in `pyproject.toml` only. Pushing a tag `vX.Y.Z` runs the tests, builds the package and publishes it to PyPI:

```bash
poetry version patch
git commit -am "Release $(poetry version --short)"
git push origin master
git tag -a "v$(poetry version --short)" -m "Release $(poetry version --short)"
git push origin "v$(poetry version --short)"
```

PyPI needs a trusted publisher once: owner `TheTesla`, repository `dnsuptools`, workflow `release.yml`, environment `pypi`.

# ToDo

complete all tests!

# Author

Stefan Helmert


