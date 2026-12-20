from __future__ import annotations
import hashlib
import json
import sqlite3
import threading
from dataclasses import asdict, dataclass, replace

class Rejected(Exception):
    pass

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()

@dataclass(frozen=True)
class Mapping:
    id: str
    source: str
    key: str
    status: str
    summary: str
    scope: str | None
    policy: str | None = 'customer-access-v1'
    classification: str = 'protected'
    approval: str | None = None
    predicates: tuple = ('case_id', 'summary', 'status')
    @property
    def digest(self):
        return digest(asdict(self))

M1 = Mapping('M1', 'current_cases', 'case_id', 'status', 'summary', 'customer_id')
M2 = Mapping('M2', 'legacy_cases', 'legacy_case_id', 'state', 'description', 'account_id')
M3 = replace(M2, id='M3', classification='unclassified')

@dataclass(frozen=True)
class Query:
    columns: tuple = ('case_id', 'summary')
    form: str = 'open-cases'
    customer: str | None = None

@dataclass(frozen=True)
class Entitlement:
    customers: tuple
    version: int = 1

@dataclass(frozen=True)
class Scan:
    mapping: str
    occurrence: str
    source: str
    mapping_digest: str

@dataclass(frozen=True)
class Scope:
    column: str
    values: tuple
    snapshot: str
    origin: str = 'trusted'

@dataclass(frozen=True)
class Open:
    column: str

@dataclass(frozen=True)
class Filter:
    child: object
    expression: object

@dataclass(frozen=True)
class Join:
    left: object
    right: object
    condition: object

@dataclass(frozen=True)
class Union:
    children: tuple

@dataclass(frozen=True)
class Project:
    child: object
    columns: tuple

@dataclass(frozen=True)
class Checked:
    plan: str
    bundle: str
    entitlement: str
    schema: str

class Store:
    """All DDL and reads must go through this process's shared lock."""
    def __init__(self):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(':memory:', check_same_thread=False)
        self.db.executescript('''
        CREATE TABLE current_cases(case_id TEXT, customer_id TEXT, status TEXT, summary TEXT);
        CREATE TABLE legacy_cases(legacy_case_id TEXT, account_id TEXT, state TEXT, description TEXT);
        CREATE TABLE crosswalk(customer_id TEXT, account_id TEXT);
        INSERT INTO crosswalk VALUES ('A','acct-101'),('B','acct-202');
        INSERT INTO current_cases VALUES ('1','A','open','A current'),('2','A','closed','A closed'),
          ('1','B','open','B current'),('2','B','closed','B closed');
        INSERT INTO legacy_cases VALUES ('1','acct-101','open','A legacy'),('2','acct-101','closed','A closed'),
          ('1','acct-202','open','B legacy'),('2','acct-202','closed','B closed');
        ''')
        self.protected_selects = []
        self.db.set_trace_callback(self._trace)
    def _trace(self, sql):
        if sql.lstrip().upper().startswith('SELECT') and any(t in sql for t in ('current_cases','legacy_cases')):
            self.protected_selects.append(sql)
    def catalog(self):
        return {t: {r[1]:r[2] for r in self.db.execute(f'PRAGMA table_info({t})')}
                for t in ('current_cases','legacy_cases','crosswalk')}
    def schema(self):
        return digest((self.db.execute('PRAGMA schema_version').fetchone()[0], self.catalog()))
    def ddl(self, sql):
        with self.lock:
            self.db.execute(sql)
    def crosswalk(self):
        rows = list(self.db.execute('SELECT customer_id, account_id FROM crosswalk'))
        if any(not c or not a for c,a in rows) or len({c for c,a in rows}) != len(rows) or len({a for c,a in rows}) != len(rows):
            raise Rejected('missing or ambiguous crosswalk')
        return dict(rows)

def validate(mappings, catalog):
    """Tested SHACL-equivalent structural checks, not a SHACL engine."""
    if len({m.id for m in mappings}) != len(mappings):
        raise Rejected('duplicate mapping')
    for m in mappings:
        canonical = {'current_cases': M1, 'legacy_cases': M2}.get(m.source)
        if canonical is None or (m.key,m.status,m.summary,m.predicates) != (canonical.key,canonical.status,canonical.summary,canonical.predicates):
            raise Rejected('unsupported mapping shape')
        if m.classification == 'protected':
            if m.policy != 'customer-access-v1' or m.scope != canonical.scope:
                raise Rejected('missing or unsupported binding/policy')
        elif m.classification == 'approved-unprotected':
            if m.approval != 'trusted-public-review-001':
                raise Rejected('missing trusted approval')
        else:
            raise Rejected('unclassified mapping')
        for col in (m.key, m.status, m.summary, canonical.scope):
            if catalog.get(m.source, {}).get(col) != 'TEXT':
                raise Rejected('missing column or wrong type')
    if catalog.get('crosswalk') != {'customer_id':'TEXT','account_id':'TEXT'}:
        raise Rejected('crosswalk schema')

def required(query, mappings):
    # Independent of planner scans: enumerate executable predicate providers.
    if query.form != 'open-cases' or query.columns not in (('case_id','summary'), ('summary',)) or query.customer is not None:
        raise Rejected('unsupported query; caller scope input is not accepted')
    return {m.id + ':0': m for m in mappings if set(query.columns + ('status',)).issubset(m.predicates)}

def scope_values(m, entitlement, crosswalk):
    if any(c not in crosswalk for c in entitlement.customers):
        raise Rejected('missing crosswalk')
    return tuple(sorted(entitlement.customers if m.source == 'current_cases' else
                        (crosswalk[c] for c in entitlement.customers)))

def planner(query, mappings, entitlement, crosswalk):
    branches = []
    # Planner deliberately does not call required(); checker derives its own set.
    for m in mappings:
        if set(query.columns + ('status',)).issubset(m.predicates):
            node = Scan(m.id, m.id + ':0', m.source, m.digest)
            if m.classification == 'protected':
                node = Filter(node, Scope(m.scope, scope_values(m, entitlement, crosswalk), digest(asdict(entitlement))))
            branches.append(Filter(node, Open(m.status)))
    return Project(Union(tuple(branches)), query.columns)

def check(plan, query, mappings, entitlement, catalog, crosswalk):
    validate(mappings, catalog)
    expected = required(query, mappings)
    if type(plan) is not Project or plan.columns != query.columns or type(plan.child) is not Union:
        raise Rejected('unsupported AST or misplaced filter')
    seen = set()
    for branch in plan.child.children:
        if type(branch) is not Filter or type(branch.expression) is not Open:
            raise Rejected('missing status filter')
        node = branch.child
        restriction = None
        if type(node) is Filter and type(node.expression) is Scope:
            restriction, node = node.expression, node.child
        if type(node) is not Scan:
            raise Rejected('unsupported node or unsafe filter placement')
        m = expected.get(node.occurrence)
        if m is None or node.occurrence in seen:
            raise Rejected('extra, duplicate or unknown occurrence')
        seen.add(node.occurrence)
        if (node.mapping,node.source,node.mapping_digest) != (m.id,m.source,m.digest):
            raise Rejected('mapping provenance mismatch')
        if branch.expression.column != m.status:
            raise Rejected('wrong status expression')
        if m.classification == 'protected':
            wanted = Scope(m.scope, scope_values(m, entitlement, crosswalk), digest(asdict(entitlement)))
            if restriction != wanted:
                raise Rejected('missing or incorrect trusted scope')
        elif restriction is not None:
            raise Rejected('unexpected scope')
    if seen != set(expected):
        raise Rejected('missing required occurrence')

def drop_scope(plan):
    """Fault injection ONLY: remove the M2 scope restriction."""
    return replace(plan, child=Union(tuple(
        replace(b, child=b.child.child) if type(b.child) is Filter and
        type(b.child.child) is Scan and b.child.child.mapping == 'M2' else b
        for b in plan.child.children)))

class Engine:
    def __init__(self, store=None, mappings=(M1,M2)):
        self.store = store or Store()
        self.mappings = mappings
        self.entitlements = {'a':Entitlement(('A',)), 'ab':Entitlement(('A','B'))}
        self._tickets = {}
        self.activation_schema = None
    def bundle(self):
        return digest({'mappings':[asdict(m) for m in self.mappings], 'catalog':self.store.catalog(),
                       'entailment':[], 'planner':'1', 'checker':'1', 'query':'open-cases-v1'})
    def activate(self):
        with self.store.lock:
            validate(self.mappings, self.store.catalog())
            self.store.crosswalk()
            self.activation_schema = self.store.schema()
            self.activation_bundle = self.bundle()
    def prepare(self, caller='a', query=Query(), fault=False):
        with self.store.lock:
            if self.activation_schema is None:
                raise Rejected('not activated')
            validate(self.mappings, self.store.catalog())
            if self.bundle() != self.activation_bundle or self.store.schema() != self.activation_schema:
                raise Rejected('stale activation')
            required(query,self.mappings)
            ent = self.entitlements[caller]
            plan = planner(query,self.mappings,ent,self.store.crosswalk())
            if fault:
                plan = drop_scope(plan)
            return plan, self.admit(plan,query,caller)
    def admit(self, plan, query=Query(), caller='a'):
        with self.store.lock:
            if self.activation_schema != self.store.schema() or getattr(self,'activation_bundle',None) != self.bundle():
                raise Rejected('stale activation')
            ent = self.entitlements[caller]
            check(plan,query,self.mappings,ent,self.store.catalog(),self.store.crosswalk())
            ticket = Checked(digest(asdict(plan)),self.bundle(),digest(asdict(ent)),self.store.schema())
            self._tickets[id(ticket)] = (ticket, caller, digest(self.store.crosswalk()))
            return ticket
    def execute(self, plan, ticket=None, caller='a', *, fault_optimizer=False, fail_legacy=False):
        with self.store.lock:
            registered = self._tickets.pop(id(ticket), None)
            if registered is None or registered[0] is not ticket or registered[1] != caller:
                raise Rejected('unchecked execution')
            if ticket != Checked(digest(asdict(plan)),self.bundle(),digest(asdict(self.entitlements[caller])),self.store.schema()):
                raise Rejected('stale execution binding')
            if registered[2] != digest(self.store.crosswalk()):
                raise Rejected('crosswalk changed')
            # Identity is the sole production-path trusted optimization. Fault switch is a test ablation.
            optimized = drop_scope(plan) if fault_optimizer else plan
            return self._run(optimized, fail_legacy)
    def _run(self, plan, fail_legacy=False):
        result = set()
        try:
            for branch in plan.child.children:
                restrictions = []
                node = branch
                while type(node) is Filter:
                    restrictions.append(node.expression)
                    node = node.child
                m = next(m for m in self.mappings if m.id == node.mapping)
                if fail_legacy and m.source == 'legacy_cases':
                    raise sqlite3.OperationalError('injected source outage')
                clauses, params = [], []
                for exp in restrictions:
                    if type(exp) is Open:
                        clauses.append(f'"{exp.column}" = ?'); params.append('open')
                    elif type(exp) is Scope:
                        clauses.append(f'"{exp.column}" IN ({",".join("?" for _ in exp.values)})')
                        params.extend(exp.values)
                    else:
                        raise Rejected('unsupported SQL expression')
                rows = self.store.db.execute(f'SELECT "{m.key}", "{m.scope}", "{m.summary}" FROM "{m.source}" WHERE ' + ' AND '.join(clauses), params)
                for key, tenant, summary in rows:
                    # JSON tuple encoding is injective even for identifiers containing separators.
                    identity = json.dumps([m.source,tenant,key],separators=(',',':'))
                    result.add((identity,summary) if plan.columns == ('case_id','summary') else (summary,))
        except sqlite3.Error as exc:
            raise Rejected('execution failed; no partial answer') from exc
        return result
