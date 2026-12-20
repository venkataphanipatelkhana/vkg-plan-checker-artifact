"""Primary SET profile. Trusted final checker -> immutable issued envelope -> SQL.
Historical pre-check-only code is separate; no optimizer runs in execute().
"""
from __future__ import annotations
from dataclasses import dataclass, fields, is_dataclass, replace
import hashlib
import json
import re
import sqlite3
import threading

PROFILE='vkg-set-1'
MAX_DEPTH=48
MAX_NODES=256
KNOWN=frozenset({'case','customer','status','summary','current','legacy','archive'})
OUTPUT=(('case_id','TEXT'),('customer','TEXT'),('status','TEXT'),('summary','TEXT'))

@dataclass(frozen=True,eq=False)
class Scalar:
    type: str
    value: object
    def __eq__(self,other):
        return type(other) is Scalar and self.type==other.type and type(self.value) is type(other.value) and self.value==other.value
    def __hash__(self):return hash((self.type,type(self.value),self.value))

def text(v):return Scalar('TEXT',v)

@dataclass(frozen=True)
class Predicate:
    column: str
    operator: str
    value: Scalar

@dataclass(frozen=True)
class Descriptor:
    predicates: frozenset = frozenset({'case','summary'})
    output: tuple = (('case_id','TEXT'),('summary','TEXT'))
    conditions: tuple = (Predicate('status','EQ',Scalar('TEXT','open')),)
    result_mode: str = 'SET'
    profile: str = PROFILE
    named_graph: str | None = None

@dataclass(frozen=True)
class MappingBundle:
    mapping_id: str
    relation: str
    key_column: str
    scope_column: str
    status_column: str
    summary_column: str
    namespace: str
    produced: frozenset
    domain: str
    classification: str = 'Protected'
    scope_type: str = 'TEXT'
    policy: str | None = 'customer-access-v1'
    approval: str | None = None
    identity: str = 'namespace-owner-key-v1'

M1=MappingBundle('M1','current_cases','case_id','customer_id','status','summary','current',frozenset({'case','customer','status','summary','current'}),'customer')
M2=MappingBundle('M2','legacy_cases','legacy_case_id','account_id','state','description','legacy',frozenset({'case','customer','status','summary','legacy'}),'account')
M3=MappingBundle('M3','archive_cases','case_id','customer_id','status','summary','archive',frozenset({'case','customer','status','summary','archive'}),'customer')

@dataclass(frozen=True)
class Approval:
    mapping_id: str
    mapping_digest: str
    active: bool = True

@dataclass(frozen=True)
class Caller:
    customers: frozenset
    version: int = 1

@dataclass(frozen=True)
class Scan:
    occurrence_id: str
    mapping_id: str
    source_relation: str
    mapping_digest: str

@dataclass(frozen=True)
class Restrict:
    occurrence_id: str
    scope_column: str
    values: frozenset
    child: Scan

@dataclass(frozen=True)
class Filter:
    predicate: Predicate
    child: object

@dataclass(frozen=True)
class Project:
    columns: tuple
    child: object

@dataclass(frozen=True)
class Union:
    left: object
    right: object

@dataclass(frozen=True)
class Join:
    left: object
    right: object

@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    metadata: tuple = ()

class Reject(Exception):
    def __init__(self,reason):super().__init__(reason);self.reason=reason

def require(test,code):
    if not test:raise Reject(code)

def canonical(value):
    """Type tags prevent bool/int and class-shape collisions. Only sets sort."""
    active=set()
    def visit(v):
        if v is None:return ['none']
        if type(v) is str:return ['str',v]
        if type(v) is bool:return ['bool',v]
        if type(v) is int:return ['int',str(v)]
        if type(v) is tuple:return ['tuple',[visit(x) for x in v]]
        if type(v) is frozenset:
            return ['set',sorted([visit(x) for x in v],key=lambda x:json.dumps(x,sort_keys=True))]
        if is_dataclass(v) and type(v).__dataclass_params__.frozen:
            require(id(v) not in active,'INVALID_TREE');active.add(id(v))
            result=[type(v).__name__,[[f.name,visit(getattr(v,f.name))] for f in fields(v)]]
            active.remove(id(v));return result
        raise Reject('UNSUPPORTED_VALUE')
    return json.dumps(visit(value),ensure_ascii=True,separators=(',',':'))

def digest(value):return hashlib.sha256(canonical(value).encode()).hexdigest()

def scalar_valid(v):
    return type(v) is Scalar and ((v.type=='TEXT' and type(v.value) is str) or
        (v.type=='INTEGER' and type(v.value) is int) or (v.type=='BOOLEAN' and type(v.value) is bool))

def ident(s):return type(s) is str and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*',s) is not None

def occurrence(s):return type(s) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}',s) is not None

# Immutable fixture inputs; no production authorization is used to derive these rows.
CURRENT=(('1','A','open','shared'),('2','A','closed','closed A'),('1','B','open','shared'),('2','B','closed','closed B'))
LEGACY=(('1','acct-101','open','shared'),('2','acct-101','closed','closed A'),('1','acct-202','open','shared'),('2','acct-202','closed','closed B'))
CROSSWALK=(('A','acct-101'),('B','acct-202'))

class Store:
    def __init__(self,archive=False):
        self.lock=threading.RLock();self.db=sqlite3.connect(':memory:',check_same_thread=False)
        self.protected_select_count=0;self.trace=[];self.protected_relations=set()
        self.relations=['current_cases','legacy_cases']+(['archive_cases'] if archive else [])
        for m,rows in [(M1,CURRENT),(M2,LEGACY)]+([(M3,CURRENT)] if archive else []):
            self.db.execute(f'CREATE TABLE {m.relation}({m.key_column} TEXT NOT NULL,{m.scope_column} TEXT NOT NULL,{m.status_column} TEXT NOT NULL,{m.summary_column} TEXT NOT NULL,PRIMARY KEY({m.scope_column},{m.key_column}))')
            self.db.executemany(f'INSERT INTO {m.relation} VALUES (?,?,?,?)',rows)
        self.db.execute('CREATE TABLE crosswalk(customer TEXT NOT NULL,account TEXT NOT NULL)')
        self.db.executemany('INSERT INTO crosswalk VALUES (?,?)',CROSSWALK)
        self.crosswalk_version=1
        self.protected_relations=set(self.relations)
        self.db.set_trace_callback(self._trace)
    def _trace(self,sql):
        if sql.lstrip().upper().startswith('SELECT') and any('"'+r+'"' in sql for r in self.protected_relations):
            self.protected_select_count+=1;self.trace.append(sql)
    def catalog(self):
        return tuple((r,tuple(tuple(x) for x in self.db.execute(f'PRAGMA table_info("{r}")'))) for r in self.relations)
    def schema_id(self):return digest((self.db.execute('PRAGMA schema_version').fetchone()[0],self.catalog()))
    def crosswalk(self):return tuple(sorted(tuple(x) for x in self.db.execute('SELECT customer,account FROM crosswalk')))
    def crosswalk_id(self):return digest((self.crosswalk_version,self.crosswalk()))
    def ddl(self,sql):
        with self.lock:self.db.execute(sql)
    def close(self):self.db.close()

@dataclass(frozen=True)
class Envelope:
    plan: object
    descriptor: Descriptor
    descriptor_id: str
    bundle_id: str
    caller_name: str
    caller_id: str
    values: tuple
    crosswalk_id: str
    schema_id: str
    checker_version: str
    plan_digest: str

@dataclass(frozen=True)
class Admission:
    decision: Decision
    envelope: Envelope | None = None

@dataclass(frozen=True)
class Execution:
    decision: Decision
    rows: frozenset | None
    protected_select_count: int

class Engine:
    def __init__(self,mappings=(M1,M2),store=None):
        self.mappings=tuple(mappings);self.store=store or Store(any(m.relation=='archive_cases' for m in mappings))
        self.callers={'a':Caller(frozenset({text('A')})),'b':Caller(frozenset({text('B')})),
            'ab':Caller(frozenset({text('A'),text('B')})),'empty':Caller(frozenset())}
        self.approvals={};self.policy_registry=frozenset({'customer-access-v1'})
        self.configuration_version=1;self._issued={};self.activation=None
        self.store.protected_relations={m.relation for m in self.mappings if m.classification=='Protected'}
    def bundle_id(self):
        approvals=tuple(sorted(self.approvals.items()))
        return digest((self.mappings,approvals,self.policy_registry,self.configuration_version,PROFILE,()))
    def validate_inventory(self):
        require(type(self.mappings) is tuple and 0<len(self.mappings)<=8,'CONFIGURATION_MISMATCH')
        ids=set();names=set();catalog=dict(self.store.catalog())
        for m in self.mappings:
            require(type(m) is MappingBundle,'CONFIGURATION_MISMATCH')
            require(ident(m.mapping_id) and m.mapping_id not in ids,'CONFIGURATION_MISMATCH');ids.add(m.mapping_id)
            require(m.identity=='namespace-owner-key-v1' and ident(m.namespace) and m.namespace not in names,'IDENTITY_CONFIGURATION');names.add(m.namespace)
            require(all(ident(x) for x in (m.relation,m.key_column,m.scope_column,m.status_column,m.summary_column)),'CONFIGURATION_MISMATCH')
            require(m.relation in catalog,'SCHEMA_MISMATCH')
            schema={x[1]:x for x in catalog[m.relation]}
            for col in (m.key_column,m.scope_column,m.status_column,m.summary_column):
                require(col in schema and schema[col][2]=='TEXT' and schema[col][3]==1,'SCHEMA_MISMATCH')
            require({x[1] for x in schema.values() if x[5]>0}=={m.key_column,m.scope_column},'IDENTITY_CONFIGURATION')
            require(type(m.produced) is frozenset and m.produced and m.produced<=KNOWN,'CONFIGURATION_MISMATCH')
            require(m.scope_type=='TEXT' and m.domain in ('customer','account'),'SCOPE_MISMATCH')
            require(type(m.classification) is str and m.classification in ('Protected','ApprovedUnprotected'),'CLASSIFICATION_INVALID')
            if m.classification=='Protected':require(type(m.policy) is str and m.policy in self.policy_registry,'POLICY_UNRESOLVED')
            else:
                require(type(m.approval) is str,'APPROVAL_INVALID')
                approval=self.approvals.get(m.approval)
                require(type(approval) is Approval and approval.active is True and approval.mapping_id==m.mapping_id and approval.mapping_digest==digest(m),'APPROVAL_INVALID')
    def activate(self):
        try:
            with self.store.lock:
                self.validate_inventory();self._resolve(Caller(frozenset()))
                self.store.protected_relations={m.relation for m in self.mappings if m.classification=='Protected'}
                self.activation=(self.bundle_id(),self.store.schema_id(),self.store.crosswalk_id())
            return Decision('ACCEPT','OK')
        except Reject as exc:return Decision('REJECT',exc.reason)
        except Exception as exc:return Decision('ERROR','INTERNAL_ERROR',(type(exc).__name__,))
    def _resolve(self,caller):
        require(type(caller) is Caller and type(caller.customers) is frozenset and type(caller.version) is int,'ENTITLEMENT_MISMATCH')
        require(all(scalar_valid(v) and v.type=='TEXT' for v in caller.customers),'ENTITLEMENT_MISMATCH')
        rows=self.store.crosswalk()
        require(all(type(c) is str and type(a) is str and c and a for c,a in rows),'CROSSWALK_RESOLUTION_FAILED')
        require(len({c for c,a in rows})==len(rows) and len({a for c,a in rows})==len(rows),'CROSSWALK_RESOLUTION_FAILED')
        cross=dict(rows);out=[]
        for m in self.mappings:
            if m.domain=='account':
                require(all(v.value in cross for v in caller.customers),'CROSSWALK_RESOLUTION_FAILED')
                values=frozenset(text(cross[v.value]) for v in caller.customers)
            else:values=caller.customers
            out.append((m.mapping_id,values))
        return tuple(out)
    def _predicate(self,p,schema):
        require(type(p) is Predicate and p.operator in ('EQ','NE') and scalar_valid(p.value),'MALFORMED_EXPRESSION')
        require(p.column in dict(schema) and p.value.type==dict(schema)[p.column],'FILTER_TYPE_MISMATCH')
    def required(self,d):
        require(type(d) is Descriptor and d.profile==PROFILE and d.result_mode=='SET' and d.named_graph is None,'UNSUPPORTED_DESCRIPTOR')
        require(type(d.predicates) is frozenset and d.predicates and d.predicates<=KNOWN,'UNMAPPED_PREDICATE')
        require(type(d.output) is tuple and d.output,'OUTPUT_SCHEMA_MISMATCH')
        require(all(type(c) is tuple and len(c)==2 and c in OUTPUT for c in d.output),'OUTPUT_SCHEMA_MISMATCH')
        require(len({x[0] for x in d.output})==len(d.output),'OUTPUT_SCHEMA_MISMATCH')
        require(type(d.conditions) is tuple,'UNSUPPORTED_DESCRIPTOR')
        for condition in d.conditions:self._predicate(condition,OUTPUT)
        # R7: independent intersection lookup; never sees candidate nodes.
        selected={m.mapping_id:m for m in self.mappings if m.produced & d.predicates}
        require(selected and all(any(p in m.produced for m in selected.values()) for p in d.predicates),'UNMAPPED_PREDICATE')
        return selected
    def _check(self,plan,d,caller,admission_schema):
        require(self.activation is not None,'CONFIGURATION_MISMATCH')
        require(self.activation[0]==self.bundle_id(),'CONFIGURATION_MISMATCH')
        require(self.activation[1]==self.store.schema_id()==admission_schema,'SCHEMA_MISMATCH')
        require(self.activation[2]==self.store.crosswalk_id(),'CROSSWALK_MISMATCH')
        self.validate_inventory();expected=self.required(d);values=dict(self._resolve(caller))
        seen_nodes=set();occurrences=set();counts={};bounds=[0]
        def visit(n,depth,restriction=None,conditions=()):
            require(depth<=MAX_DEPTH,'RESOURCE_LIMIT');bounds[0]+=1;require(bounds[0]<=MAX_NODES,'RESOURCE_LIMIT')
            require(id(n) not in seen_nodes,'INVALID_TREE');seen_nodes.add(id(n))
            require(type(n) in (Scan,Restrict,Filter,Project,Union),'UNSUPPORTED_NODE')
            if type(n) is Scan:
                require(occurrence(n.occurrence_id),'INVALID_OCCURRENCE')
                require(n.occurrence_id not in occurrences,'DUPLICATE_OCCURRENCE');occurrences.add(n.occurrence_id)
                all_maps={m.mapping_id:m for m in self.mappings}
                require(n.mapping_id in all_maps,'UNKNOWN_MAPPING');m=all_maps[n.mapping_id]
                require(m.mapping_id in expected,'MAPPING_SET_MISMATCH')
                counts[m.mapping_id]=counts.get(m.mapping_id,0)+1
                require(counts[m.mapping_id]==1,'MAPPING_MULTIPLICITY')
                require(n.source_relation==m.relation,'SOURCE_MISMATCH')
                require(n.mapping_digest==digest(m),'MAPPING_PROVENANCE')
                if m.classification=='Protected':
                    require(restriction is not None,'MISSING_RESTRICTION')
                    require(restriction.occurrence_id==n.occurrence_id,'SCOPE_MISMATCH')
                    require(restriction.scope_column==m.scope_column,'SCOPE_MISMATCH')
                    require(type(restriction.values) is frozenset and all(scalar_valid(v) for v in restriction.values),'ENTITLEMENT_MISMATCH')
                    require(restriction.values==values[m.mapping_id],'ENTITLEMENT_MISMATCH')
                else:require(restriction is None,'MISPLACED_RESTRICTION')
                require(all(c in conditions for c in d.conditions),'DESCRIPTOR_FILTER_MISSING')
                return OUTPUT
            if type(n) is Restrict:
                require(type(n.child) is Scan and restriction is None,'MISPLACED_RESTRICTION')
                return visit(n.child,depth+1,n,conditions)
            if type(n) is Filter:
                schema=visit(n.child,depth+1,None,conditions+(n.predicate,))
                self._predicate(n.predicate,schema)
                require(n.predicate in d.conditions,'DESCRIPTOR_FILTER_MISMATCH');return schema
            if type(n) is Project:
                schema=visit(n.child,depth+1,None,conditions)
                require(type(n.columns) is tuple and n.columns and len(set(n.columns))==len(n.columns),'OUTPUT_SCHEMA_MISMATCH')
                require(all(type(c) is str and c in dict(schema) for c in n.columns),'OUTPUT_SCHEMA_MISMATCH')
                return tuple((c,dict(schema)[c]) for c in n.columns)
            left=visit(n.left,depth+1,None,conditions);right=visit(n.right,depth+1,None,conditions)
            require(left==right,'OUTPUT_SCHEMA_MISMATCH');return left
        schema=visit(plan,1)
        require(set(counts)==set(expected),'MAPPING_SET_MISMATCH')
        require(schema==d.output,'OUTPUT_SCHEMA_MISMATCH')
        return tuple(values.items())
    def admit(self,plan,descriptor=Descriptor(),caller_name='a',transform=None,admission_schema=None):
        """Mandatory final validation after the supplied modeled transformation."""
        try:
            with self.store.lock:
                require(type(caller_name) is str and caller_name in self.callers,'ENTITLEMENT_MISMATCH')
                schema=self.store.schema_id() if admission_schema is None else admission_schema
                final=transform(plan) if transform is not None else plan
                values=self._check(final,descriptor,self.callers[caller_name],schema)
                envelope=Envelope(final,descriptor,digest(descriptor),self.bundle_id(),caller_name,
                    digest(self.callers[caller_name]),values,self.store.crosswalk_id(),schema,PROFILE,digest(final))
                self._issued[id(envelope)]=(envelope,digest(envelope))
                return Admission(Decision('ACCEPT','OK'),envelope)
        except Reject as exc:return Admission(Decision('REJECT',exc.reason))
        except Exception as exc:return Admission(Decision('ERROR','INTERNAL_ERROR',(type(exc).__name__,)))
    def _compile(self,plan):
        """Trusted compiler. All identifiers already allowlisted by final check."""
        maps={m.mapping_id:m for m in self.mappings}
        def source(scan,restriction=None):
            m=maps[scan.mapping_id];cross=self.store.crosswalk();params=[m.namespace]
            owner='"'+m.scope_column+'"'
            customer=owner
            if m.domain=='account' and not cross:customer='NULL'
            elif m.domain=='account':
                customer='CASE '+owner+' '+ ' '.join('WHEN ? THEN ?' for _ in cross)+' ELSE NULL END'
                for c,a in cross:params.extend((a,c))
            sql=f'SELECT json_array(?,{owner},"{m.key_column}") AS case_id, {customer} AS customer, "{m.status_column}" AS status, "{m.summary_column}" AS summary FROM "{m.relation}"'
            if restriction is not None:
                vals=sorted(restriction.values,key=canonical)
                sql+=' WHERE '+owner+' IN ('+','.join('?' for _ in vals)+')'
                params.extend(v.value for v in vals)
            return sql,params,OUTPUT
        def rec(n):
            if type(n) is Scan:return source(n)
            if type(n) is Restrict:return source(n.child,n)
            if type(n) is Filter:
                sql,params,schema=rec(n.child)
                return f'SELECT * FROM ({sql}) WHERE "{n.predicate.column}" '+('= ?' if n.predicate.operator=='EQ' else '<> ?'),params+[n.predicate.value.value],schema
            if type(n) is Project:
                sql,params,schema=rec(n.child)
                return 'SELECT '+','.join('"'+c+'"' for c in n.columns)+f' FROM ({sql})',params,tuple((c,dict(schema)[c]) for c in n.columns)
            if type(n) is Union:
                left,lp,ls=rec(n.left);right,rp,rs=rec(n.right)
                return f'SELECT * FROM ({left}) UNION ALL SELECT * FROM ({right})',lp+rp,ls
            raise Reject('UNSUPPORTED_NODE')
        return rec(plan)
    def execute(self,envelope):
        start=self.store.protected_select_count
        try:
            with self.store.lock:
                issued=self._issued.pop(id(envelope),None)
                require(issued is not None and issued[0] is envelope,'UNISSUED_ENVELOPE')
                require(issued[1]==digest(envelope),'ENVELOPE_INTEGRITY')
                require(envelope.bundle_id==self.bundle_id(),'CONFIGURATION_MISMATCH')
                require(envelope.caller_name in self.callers and envelope.caller_id==digest(self.callers[envelope.caller_name]),'ENTITLEMENT_MISMATCH')
                require(envelope.schema_id==self.store.schema_id(),'SCHEMA_MISMATCH')
                require(envelope.crosswalk_id==self.store.crosswalk_id(),'CROSSWALK_MISMATCH')
                require(envelope.descriptor_id==digest(envelope.descriptor) and envelope.plan_digest==digest(envelope.plan) and envelope.checker_version==PROFILE,'ENVELOPE_INTEGRITY')
                sql,params,schema=self._compile(envelope.plan)
                cursor=self.store.db.execute(sql,params)
                try:raw=cursor.fetchall()
                finally:cursor.close()
                rows=[]
                for row in raw:
                    require(all(v is not None and type(v) is str for v in row),'SOURCE_VALUE_INVALID')
                    rows.append(tuple(Scalar(kind,v) for (_,kind),v in zip(schema,row)))
                return Execution(Decision('ACCEPT','OK'),frozenset(rows),self.store.protected_select_count-start)
        except Reject as exc:return Execution(Decision('REJECT',exc.reason),None,self.store.protected_select_count-start)
        except sqlite3.Error as exc:return Execution(Decision('ERROR','SOURCE_FAILURE',(type(exc).__name__,)),None,self.store.protected_select_count-start)
        except Exception as exc:return Execution(Decision('ERROR','INTERNAL_ERROR',(type(exc).__name__,)),None,self.store.protected_select_count-start)

# Planner is convenience only. The independent checker never trusts its structure.
def plan_for(engine,descriptor=Descriptor(),caller_name='a',reverse=False):
    needed=[m for m in engine.mappings if m.produced & descriptor.predicates]
    if reverse:needed.reverse()
    cross=dict(engine.store.crosswalk());caller=engine.callers[caller_name];branches=[]
    for index,m in enumerate(needed):
        scan=Scan('generated.'+str(index)+'.'+m.mapping_id,m.mapping_id,m.relation,digest(m))
        if m.classification=='Protected':
            values=caller.customers if m.domain=='customer' else frozenset(text(cross[v.value]) for v in caller.customers)
            node=Restrict(scan.occurrence_id,m.scope_column,values,scan)
        else:node=scan
        branches.append(node)
    require(branches,'MAPPING_SET_MISMATCH')
    plan=branches[0]
    for b in branches[1:]:plan=Union(plan,b)
    for condition in descriptor.conditions:plan=Filter(condition,plan)
    return Project(tuple(c for c,t in descriptor.output),plan)
