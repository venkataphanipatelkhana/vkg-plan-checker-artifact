import unittest
from integration.security import QUERY,SUMMARY,admit,sign,verify,scoped

class SecurityTests(unittest.TestCase):
    def test_valid_signed_context(self):
        self.assertEqual(verify(sign(QUERY,['A'],1,'secret',now=100),QUERY,'secret',now=101)['customers'],['A'])
    def test_tampering(self):
        token=sign(QUERY,['A'],1,'secret',now=100)
        with self.assertRaises(ValueError): verify(token[:-1]+'z',QUERY,'secret',now=101)
    def test_wrong_key(self):
        with self.assertRaises(ValueError): verify(sign(QUERY,['A'],1,'secret'),QUERY,'other')
    def test_expired(self):
        with self.assertRaises(ValueError): verify(sign(QUERY,['A'],1,'secret',now=100),QUERY,'secret',now=131)
    def test_query_bound(self):
        with self.assertRaises(ValueError): verify(sign(QUERY,['A'],1,'secret'),SUMMARY,'secret')
    def test_unsupported_query(self):
        with self.assertRaises(ValueError): admit(QUERY+' FILTER(true)')
    def test_scope_A(self):
        self.assertIn('VALUES ?customer { "A" }',scoped(QUERY,['A']))
        self.assertNotIn('"B"',scoped(QUERY,['A']))
    def test_scope_AB(self):
        self.assertIn('VALUES ?customer { "A" "B" }',scoped(QUERY,['A','B']))
    def test_scope_injection(self):
        with self.assertRaises(ValueError): scoped(QUERY,['A" } UNION {'])
    def test_summary(self):
        self.assertTrue(scoped(SUMMARY,['A']).startswith('SELECT ?summary'))
