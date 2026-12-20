import ssl

def client_context():
    ctx=ssl.create_default_context(cafile='/certs/ca.crt')
    ctx.load_cert_chain('/certs/client.crt','/certs/client.key')
    return ctx

def server_context():
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain('/certs/server.crt','/certs/server.key')
    ctx.load_verify_locations('/certs/ca.crt')
    ctx.verify_mode=ssl.CERT_REQUIRED
    return ctx
