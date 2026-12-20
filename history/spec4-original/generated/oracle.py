"""Source-record multiset oracle. No planner, checker or SQL compiler imports."""
from collections import Counter
import json

def authorized_bag(connection, sources, customers, columns):
    pairs=connection.execute('SELECT customer_id, account_id FROM crosswalk').fetchall()
    if len({c for c,a in pairs})!=len(pairs) or len({a for c,a in pairs})!=len(pairs):
        raise ValueError('invalid crosswalk')
    reverse={a:c for c,a in pairs}
    out=[]
    if 'current_cases' in sources:
        for key,customer,state,summary in connection.execute('SELECT * FROM current_cases'):
            if customer in customers and state=='open':
                identity=json.dumps(['current_cases',customer,key],separators=(',',':'))
                out.append((summary,) if columns==('summary',) else (identity,summary))
    if 'legacy_cases' in sources:
        for key,account,state,summary in connection.execute('SELECT * FROM legacy_cases'):
            if reverse.get(account) in customers and state=='open':
                identity=json.dumps(['legacy_cases',account,key],separators=(',',':'))
                out.append((summary,) if columns==('summary',) else (identity,summary))
    return Counter(out)
