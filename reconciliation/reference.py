"""Independent, finite specification evaluator and immutable-record SET oracle.
No production checker, resolver, planner, optimizer or compiler calls.
"""
import json
import hashlib
from dataclasses import fields,is_dataclass
from collections import Counter
from vkg_coverage.restricted import Scalar, CURRENT, LEGACY, OUTPUT

RECORDS={'current_cases':CURRENT,'legacy_cases':LEGACY,'archive_cases':CURRENT}
# Manual independent mapping-domain evidence for the fixed fixture.
ACCOUNTS={'A':'acct-101','B':'acct-202'}

def expected_values(mapping,customers):
    raw=[v.value for v in customers]
    return frozenset(Scalar('TEXT',ACCOUNTS[c] if mapping.domain=='account' else c) for c in raw)

def answers(descriptor,mappings,caller):
    bag=[]
    for m in mappings:
        if not (m.produced & descriptor.predicates):continue
        for key,owner,state,summary in RECORDS[m.relation]:
            customer=owner if m.domain=='customer' else {'acct-101':'A','acct-202':'B'}[owner]
            if m.classification=='Protected' and Scalar('TEXT',customer) not in caller.customers:continue
            record={'case_id':json.dumps([m.namespace,owner,key],separators=(',',':')),
                    'customer':customer,'status':state,'summary':summary}
            if not all((record[c.column]==c.value.value if c.operator=='EQ' else record[c.column]!=c.value.value) for c in descriptor.conditions):continue
            bag.append(tuple(Scalar(kind,record[col]) for col,kind in descriptor.output))
    return frozenset(bag),Counter(bag)

def mapping_identity(mapping):
    # Independent implementation of the documented, type-tagged wire format.
    def wire(x):
        if x is None:return ['none']
        if type(x) is str:return ['str',x]
        if type(x) is bool:return ['bool',x]
        if type(x) is int:return ['int',str(x)]
        if type(x) is tuple:return ['tuple',[wire(v) for v in x]]
        if type(x) is frozenset:return ['set',sorted([wire(v) for v in x],key=lambda v:json.dumps(v,sort_keys=True))]
        if is_dataclass(x):return [type(x).__name__,[[f.name,wire(getattr(x,f.name))] for f in fields(x)]]
        raise ValueError()
    return hashlib.sha256(json.dumps(wire(mapping),ensure_ascii=True,separators=(',',':')).encode()).hexdigest()

def admission(plan,descriptor,mappings,caller):
    """Separate declarative tree evaluator for generated contract-valid metadata.
    Activation and stale-envelope decisions are tested separately by explicit cases.
    """
    if descriptor.profile!='vkg-set-1' or descriptor.result_mode!='SET' or descriptor.named_graph is not None:return False
    known={'case','customer','status','summary','current','legacy','archive'}
    if not descriptor.predicates or not descriptor.predicates<=known:return False
    required={m.mapping_id for m in mappings if m.produced & descriptor.predicates}
    if not required or any(not any(p in m.produced for m in mappings) for p in descriptor.predicates):return False
    by_id={m.mapping_id:m for m in mappings};occ=[];mapping_ids=[];objects=set();count=0
    def walk(node,conditions=(),parent=None,depth=1):
        nonlocal count
        count+=1
        if id(node) in objects or depth>48 or count>256:raise ValueError()
        objects.add(id(node));name=type(node).__name__
        if name=='Scan':
            import re
            if type(node.occurrence_id) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}',node.occurrence_id) is None:raise ValueError()
            m=by_id[node.mapping_id]
            if node.source_relation!=m.relation:raise ValueError()
            if node.mapping_digest!=mapping_identity(m):raise ValueError()
            occ.append(node.occurrence_id);mapping_ids.append(node.mapping_id)
            if m.classification=='Protected':
                if parent is None or type(parent).__name__!='Restrict':raise ValueError()
                if parent.occurrence_id!=node.occurrence_id or parent.scope_column!=m.scope_column:raise ValueError()
                if parent.values!=expected_values(m,caller.customers):raise ValueError()
            elif parent is not None and type(parent).__name__=='Restrict':raise ValueError()
            if not all(c in conditions for c in descriptor.conditions):raise ValueError()
            return OUTPUT
        if name=='Restrict':
            if type(node.child).__name__!='Scan':raise ValueError()
            return walk(node.child,conditions,node,depth+1)
        if name=='Filter':
            schema=walk(node.child,conditions+(node.predicate,),node,depth+1)
            p=node.predicate
            if type(p).__name__!='Predicate' or p.operator not in ('EQ','NE') or p.column not in dict(schema):raise ValueError()
            if p.value.type!=dict(schema)[p.column] or type(p.value.value) is not str or p not in descriptor.conditions:raise ValueError()
            return schema
        if name=='Project':
            schema=walk(node.child,conditions,node,depth+1)
            if not node.columns or len(set(node.columns))!=len(node.columns):raise ValueError()
            return tuple((c,dict(schema)[c]) for c in node.columns)
        if name=='Union':
            a=walk(node.left,conditions,node,depth+1);b=walk(node.right,conditions,node,depth+1)
            if a!=b:raise ValueError()
            return a
        raise ValueError()
    try:
        schema=walk(plan)
        return schema==descriptor.output and set(mapping_ids)==required and len(mapping_ids)==len(set(mapping_ids)) and len(occ)==len(set(occ))
    except (ValueError,KeyError,TypeError,AttributeError,RecursionError):return False
