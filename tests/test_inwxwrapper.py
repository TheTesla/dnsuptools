#!/usr/bin/env python3
# -*- encoding: UTF8 -*-

import contextlib
import io
import logging
import unittest
from unittest import mock

from dnsuptools import inwxwrapper
from simpleloggerplus import simpleloggerplus as log


class TestLogin(unittest.TestCase):

    def setUp(self):
        patcher = mock.patch.object(inwxwrapper, 'ApiClient')
        self.client = patcher.start().return_value
        self.addCleanup(patcher.stop)
        self.client.login.return_value = {'code': 1000}
        self.client.call_api.return_value = {'code': 1000, 'resData': {}}
        self.inwx = inwxwrapper.INWXwrapper()
        self.inwx.setUserDict({'default': 'me'})
        self.inwx.setPasswdDict({'default': 'geheim'})

    def testLoginWithoutSharedSecret(self):
        self.inwx.info({'name': 'www.example.org'})
        self.client.login.assert_called_once_with('me', 'geheim', None)

    def testSharedSecretIsUsedForTheSecondFactor(self):
        self.inwx.setSharedSecretDict({'default': 'ABC', 'example.org': 'DEF'})
        self.inwx.info({'name': 'www.example.org'})
        self.client.login.assert_called_once_with('me', 'geheim', 'DEF')

    def testFailedLoginIsAnError(self):
        self.client.login.return_value = {'code': 2200, 'msg': 'Authentication error'}
        with self.assertRaisesRegex(RuntimeError, 'example.org.*2200.*Authentication error'):
            self.inwx.info({'name': 'www.example.org'})
        self.client.call_api.assert_not_called()

    def testSecretsAreNotLogged(self):
        self.inwx.setSharedSecretDict({'default': 'ABCDEF'})
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        log.logger.addHandler(handler)
        self.addCleanup(log.logger.removeHandler, handler)
        self.addCleanup(log.logger.setLevel, log.logger.level)
        log.logger.setLevel(logging.DEBUG)
        with contextlib.redirect_stderr(io.StringIO()):
            self.inwx.info({'name': 'www.example.org'})
        self.assertIn('me', stream.getvalue())
        self.assertNotIn('geheim', stream.getvalue())
        self.assertNotIn('ABCDEF', stream.getvalue())


class TestSecondFactor(unittest.TestCase):

    def testInwxLibrarySendsTheCode(self):
        # only the network access is replaced
        calls = []

        def callApi(client, api_method, method_params=None):
            calls.append((api_method, method_params))
            return {'code': 1000, 'resData': {'tfa': 'GOOGLE-AUTH'} if 'account.login' == api_method else {}}

        inwx = inwxwrapper.INWXwrapper()
        inwx.setUserDict({'default': 'me'})
        inwx.setPasswdDict({'default': 'geheim'})
        inwx.setSharedSecretDict({'default': 'JBSWY3DPEHPK3PXP'})
        with mock.patch.object(inwxwrapper.ApiClient, 'call_api', callApi):
            inwx.info({'name': 'www.example.org'})
        self.assertEqual(['account.login', 'account.unlock', 'nameserver.info'], [c[0] for c in calls])
        self.assertRegex(str(calls[1][1]['tan']), r'^\d{6}$')


if __name__ == '__main__':
    unittest.main()
