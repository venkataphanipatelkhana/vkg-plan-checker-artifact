import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import psycopg
from tls import server_context
from security import TOKENS, admit, sign, verify, scoped

MODE=os.environ['MODE']
KEY=os.environ['CONTEXT_KEY']
DSN=os.environ['DATABASE_URL']

def schema(conn):
    return conn.execute('SELECT version FROM schema_epoch').fetchone()[0]

class Handler(BaseHTTPRequestHandler):
    def reply(self,status,body=b'',headers=None):
        self.send_response(status)
        for k,v in (headers or {}).items(): self.send_header(k,v)
        self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        self.reply(200 if self.path=='/health' else 405)
    def do_POST(self):
        try:
            if self.path != '/sparql': raise ValueError('unsupported route')
            size=int(self.headers.get('Content-Length','0'))
            if size<=0 or size>8192: raise ValueError('body size')
            query=self.rfile.read(size).decode(); admit(query)
            if MODE=='auth':
                customers=TOKENS.get(self.headers.get('Authorization','').removeprefix('Bearer '))
                if customers is None: return self.reply(403)
                with psycopg.connect(DSN) as conn:
                    context=sign(query,customers,schema(conn),KEY)
                return self.reply(200,headers={'x-vkg-context':context})
            context=verify(self.headers.get('x-vkg-context',''),query,KEY)
            with psycopg.connect(DSN) as conn:
                # Keep locks through upstream completion, serializing source/crosswalk DDL.
                conn.execute('LOCK TABLE current_cases, legacy_cases, crosswalk, schema_epoch IN ACCESS SHARE MODE')
                if context['schema'] != schema(conn): return self.reply(409)
                # Crosswalk constraints ensure uniqueness; missing entries reject globally.
                missing=conn.execute("SELECT count(*) FROM (VALUES ('A'),('B')) c(id) LEFT JOIN crosswalk x ON x.customer_id=c.id WHERE x.customer_id IS NULL").fetchone()[0]
                if missing: return self.reply(409)
                request=urllib.request.Request('http://ontop:8080/sparql',data=scoped(query,context['customers']).encode(),
                    headers={'Content-Type':'application/sparql-query','Accept':'application/sparql-results+json'})
                with urllib.request.urlopen(request,timeout=20) as response:
                    body=response.read()
                return self.reply(200,body,{'Content-Type':'application/sparql-results+json'})
        except (ValueError,KeyError,UnicodeError): self.reply(403)
        except Exception as exc:
            print(type(exc).__name__,str(exc),flush=True); self.reply(503)

server=ThreadingHTTPServer(('0.0.0.0',8080),Handler)
server.socket=server_context().wrap_socket(server.socket,server_side=True)
server.serve_forever()
