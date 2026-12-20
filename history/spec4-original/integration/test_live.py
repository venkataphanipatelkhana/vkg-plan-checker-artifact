"""Live service tests. Run through run.py, not core unittest discovery."""
import json
import subprocess
import time
import unittest
import urllib.error
import urllib.request
from integration.security import QUERY,SUMMARY

COMPOSE=['docker','compose','--env-file','integration/local.env','--profile','integration']

def compose(*args,check=True):
    return subprocess.run(COMPOSE+list(args),text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=check)

def sql(statement):
    return compose('exec','-T','postgres','psql','-U','postgres','-d','vkg','-At','-c',statement).stdout.strip()

def request(token='fixture-a',query=QUERY,headers=None):
    h={'Content-Type':'application/sparql-query','Accept':'application/sparql-results+json','Authorization':'Bearer '+token}
    h.update(headers or {})
    req=urllib.request.Request('http://127.0.0.1:18080/sparql',data=query.encode(),headers=h)
    try:
        with urllib.request.urlopen(req,timeout=30) as response: return response.status,response.read()
    except urllib.error.HTTPError as error: return error.code,error.read()

def source_reads():
    # Count actual PostgreSQL Ontop role SQL log records, including multiline SQL.
    log=compose('logs','--no-color','postgres').stdout
    import re
    records=re.split(r'VKG\[(.*?)\] ',log)
    return sum(1 for user,body in zip(records[1::2],records[2::2]) if user=='ontop' and
               re.search(r'\bSELECT\b',body,re.I) and
               re.search(r'\b(current_cases|legacy_cases)\b',body,re.I))


def oracle(customers,summary=False):
    # Independent raw fixture reads: does not import integration scope/query compiler.
    current=json.loads(sql('SELECT json_agg(t) FROM current_cases t'))
    legacy=json.loads(sql('SELECT json_agg(t) FROM legacy_cases t'))
    cross=json.loads(sql('SELECT json_agg(t) FROM crosswalk t'))
    accounts={r['account_id']:r['customer_id'] for r in cross}
    facts=[]
    for r in current:
        if r['customer_id'] in customers:
            facts.append(('urn:case:current:'+r['customer_id']+':'+r['case_id'],r['status'],r['summary']))
    for r in legacy:
        if accounts.get(r['account_id']) in customers:
            facts.append(('urn:case:legacy:'+r['account_id']+':'+r['legacy_case_id'],r['state'],r['description']))
    return {(s,) if summary else (i,s) for i,status,s in facts if status=='open'}

def rows(body,summary=False):
    return {(r['summary']['value'],) if summary else (r['case']['value'],r['summary']['value'])
            for r in json.loads(body)['results']['bindings']}

class LiveTests(unittest.TestCase):
    def denied(self,**kwargs):
        before=source_reads(); status,_=request(**kwargs)
        self.assertIn(status,(400,403,409,503)); self.assertEqual(source_reads(),before)
    def test_A_both_sources(self):
        before=source_reads()
        status,body=request(); self.assertEqual(status,200)
        self.assertGreater(source_reads(),before, 'PostgreSQL protected-read tracing must observe successful execution')
        self.assertEqual(rows(body),oracle({'A'})); self.assertEqual(len(rows(body)),2)
    def test_AB_identity_collision(self):
        status,body=request('fixture-ab'); self.assertEqual(status,200)
        self.assertEqual(rows(body),oracle({'A','B'})); self.assertEqual(len(rows(body)),4)
    def test_summary(self):
        status,body=request(query=SUMMARY); self.assertEqual(status,200)
        self.assertEqual(rows(body,True),oracle({'A'},True))
    def test_unauthorized(self): self.denied(token='unknown')
    def test_unsupported(self): self.denied(query='SELECT (COUNT(*) AS ?n) WHERE {?s ?p ?o}')
    def test_spoofed_headers(self):
        status,body=request(headers={'x-vkg-context':'forged','x-vkg-entitlements':'A,B','x-vkg-schema':'999','x-vkg-identity':'admin'})
        self.assertEqual(status,200); self.assertEqual(rows(body),oracle({'A'}))
    def test_auth_unavailable(self):
        compose('stop','auth')
        try: self.denied()
        finally:
            compose('start','auth')
            for _ in range(30):
                try:
                    if request()[0]==200: break
                except OSError: pass
                time.sleep(1)
            else: self.fail('auth did not recover')
    def test_no_backend_published_ports(self):
        for service in ('ontop','postgres','auth','bridge'):
            cid=compose('ps','-q',service).stdout.strip()
            info=json.loads(subprocess.check_output(['docker','inspect',cid],text=True))[0]
            self.assertFalse(any(info['NetworkSettings']['Ports'].values()))
    def test_external_network_denies_ontop(self):
        result=compose('run','--rm','--no-deps','probe',check=False)
        self.assertNotEqual(result.returncode,0)
        self.assertRegex(result.stdout,'gaierror|ConnectionRefusedError|TimeoutError')
    def test_stale_schema_before_select(self):
        # Get a real authorization response internally; change DDL; replay to bridge.
        code="import urllib.request; from tls import client_context; from security import QUERY; r=urllib.request.Request('https://auth:8080/sparql',data=QUERY.encode(),headers={'Authorization':'Bearer fixture-a'}); print(urllib.request.urlopen(r,context=client_context()).headers['x-vkg-context'])"
        token=compose('exec','-T','auth','python','-c',code).stdout.strip()
        old=int(sql('SELECT version FROM schema_epoch'))
        sql('ALTER TABLE current_cases ADD COLUMN integration_extra text')
        try:
            self.assertGreater(int(sql('SELECT version FROM schema_epoch')),old)
            before=source_reads()
            code="import urllib.request,urllib.error; from tls import client_context; from security import QUERY\nr=urllib.request.Request('https://bridge:8080/sparql',data=QUERY.encode(),headers={'x-vkg-context':"+repr(token)+"})\ntry: print(urllib.request.urlopen(r,context=client_context()).status)\nexcept urllib.error.HTTPError as e: print(e.code)"
            result=compose('exec','-T','auth','python','-c',code)
            self.assertEqual(result.stdout.strip(),'409'); self.assertEqual(source_reads(),before)
        finally: sql('ALTER TABLE current_cases DROP COLUMN integration_extra')
