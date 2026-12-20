import json
from .legacy_core import Engine, drop_scope, Rejected
from .oracle import authorized_view

def main():
    e=Engine(); e.activate()
    for caller,customers in [('a',{'A'}),('ab',{'A','B'})]:
        p,t=e.prepare(caller); rows=e.execute(p,t,caller)
        print(json.dumps({'caller':caller,'rows':sorted(rows),'oracle_agrees':rows==authorized_view(e.store.db,customers)}))
    p,t=e.prepare(); expected=authorized_view(e.store.db,{'A'})
    baseline=e._run(drop_scope(p))
    print('Activation-only baseline unauthorized rows:',len(baseline-expected))
    try: e.admit(drop_scope(p))
    except Rejected as exc: print('T13 rejected:',exc)
    print('T14 L3 passed; faulty optimizer unauthorized rows:',len(e.execute(p,t,fault_optimizer=True)-expected))
    e.store.db.close()

if __name__ == '__main__': main()
