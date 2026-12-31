#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

# The live tests change records of a real INWX account. They only run on
# request: DNSUPTOOLS_LIVE=1 and the credentials in tests/passwords.py
# (never committed).

import os

NOTLIVE = 'live test, set DNSUPTOOLS_LIVE=1 and create tests/passwords.py'
LIVE = '1' == os.environ.get('DNSUPTOOLS_LIVE')

inwxUserDict = {}
inwxPasswdDict = {}
if LIVE:
    from tests.passwords import inwxUserDict, inwxPasswdDict
