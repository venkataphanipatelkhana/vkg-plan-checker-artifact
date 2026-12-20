import secrets
from pathlib import Path
p=Path(__file__).with_name('local.env')
if not p.exists():
    p.write_text('VKG_CONTEXT_KEY='+secrets.token_hex(32)+'\n')
    p.chmod(0o600)
print('Local integration context key ready (not displayed).')
import subprocess
certs=p.with_name('certs'); certs.mkdir(exist_ok=True)
if not (certs/'server.crt').exists():
    def openssl(*args):
        subprocess.run(['openssl',*args],cwd=certs,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.crt','-days','30','-subj','/CN=VKG local test CA')
    for name,usage in [('server','serverAuth'),('client','clientAuth')]:
        openssl('req','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name)
        (certs/(name+'.ext')).write_text('subjectAltName=DNS:auth,DNS:bridge\nextendedKeyUsage='+usage+'\n')
        openssl('x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial','-out',name+'.crt','-days','30','-extfile',name+'.ext')
    # Containers need readable test keys on bind mounts; directory is local/private.
    certs.chmod(0o700)
print('Ephemeral local mTLS certificates ready (30 days).')
