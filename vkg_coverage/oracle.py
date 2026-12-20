"""Independent fixture-to-authorized-facts oracle; no core helper imports."""
import json

def authorized_view(connection, customers, summary_only=False):
    pairs = connection.execute('SELECT customer_id, account_id FROM crosswalk').fetchall()
    if len({p[0] for p in pairs}) != len(pairs) or len({p[1] for p in pairs}) != len(pairs):
        raise ValueError('ambiguous crosswalk')
    accounts = {account:customer for customer,account in pairs}
    facts = []
    for key,customer,status,summary in connection.execute('SELECT * FROM current_cases'):
        if customer in customers:
            facts.append((json.dumps(['current_cases',customer,key],separators=(',',':')),status,summary))
    for key,account,status,summary in connection.execute('SELECT * FROM legacy_cases'):
        if accounts.get(account) in customers:
            facts.append((json.dumps(['legacy_cases',account,key],separators=(',',':')),status,summary))
    return {(summary,) if summary_only else (identity,summary)
            for identity,status,summary in facts if status == 'open'}
