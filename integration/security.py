"""Bounded query admission and authenticated internal context, no SPARQL parser."""
import base64
import hashlib
import hmac
import json
import time

QUERY = 'SELECT ?case ?summary WHERE { ?case <urn:vkg:status> "open" ; <urn:vkg:summary> ?summary . }'
SUMMARY = 'SELECT ?summary WHERE { ?case <urn:vkg:status> "open" ; <urn:vkg:summary> ?summary . }'
TOKENS = {'fixture-a': ('A',), 'fixture-ab': ('A','B')}

def admit(query):
    if query not in (QUERY, SUMMARY):
        raise ValueError('unsupported query; use the exact documented template')

def sign(query, customers, schema, key, now=None):
    admit(query)
    data = {'query':hashlib.sha256(query.encode()).hexdigest(), 'customers':list(customers),
            'schema':schema,'expires':int(time.time() if now is None else now)+30}
    payload=base64.urlsafe_b64encode(json.dumps(data,sort_keys=True).encode()).decode()
    return payload+'.'+hmac.new(key.encode(),payload.encode(),hashlib.sha256).hexdigest()

def verify(token, query, key, now=None):
    admit(query)
    payload,mac=token.split('.')
    if not hmac.compare_digest(mac,hmac.new(key.encode(),payload.encode(),hashlib.sha256).hexdigest()):
        raise ValueError('invalid context signature')
    data=json.loads(base64.urlsafe_b64decode(payload))
    if data['expires'] < (time.time() if now is None else now) or data['query'] != hashlib.sha256(query.encode()).hexdigest():
        raise ValueError('stale context or query mismatch')
    if data['customers'] not in [['A'],['A','B']]:
        raise ValueError('unknown entitlement')
    return data

def scoped(query, customers):
    admit(query)
    if list(customers) not in [['A'],['A','B']]: raise ValueError('unknown entitlement')
    values=' '.join('"'+c+'"' for c in customers)
    return query[:-1]+' ?case <urn:vkg:customer> ?customer . VALUES ?customer { '+values+' } }'
