"""Reproducible primary SET audit; stdlib only. python -m reconciliation.audit"""
from dataclasses import replace,fields,is_dataclass,FrozenInstanceError
from collections import Counter,defaultdict
from pathlib import Path
import argparse
import datetime
import hashlib
import itertools
import json
import platform
import random
import sqlite3
import subprocess
import sys
import time
import warnings
from vkg_coverage.restricted import *
from reconciliation.reference import answers,admission as reference_admission,expected_values,mapping_identity
from reconciliation.witness import observe as mutation_witness

OUT=Path('reports/reconciliation')


def representation(x,seen=None):
    seen=set() if seen is None else seen
    if is_dataclass(x):
        if id(x) in seen:return {'reference':type(x).__name__}
        seen.add(id(x));return {'type':type(x).__name__,**{f.name:representation(getattr(x,f.name),seen) for f in fields(x)}}
    if type(x) in (tuple,list,frozenset,set):return [representation(v,seen) for v in sorted(x,key=repr)] if type(x) in (frozenset,set) else [representation(v,seen) for v in x]
    if isinstance(x,dict):return {str(k):representation(v,seen) for k,v in x.items()}
    return x


def build(engine,d,caller,seed=0,reverse=False,association=False,local_filters=False):
    rng=random.Random(seed);branches=[]
    # This constructor intentionally never calls production planner/required/resolve.
    needed=[m for m in engine.mappings if m.produced & d.predicates]
    if reverse:needed.reverse()
    for index,m in enumerate(needed):
        scan=Scan(f'o{seed}-{index}-{rng.randrange(100000)}',m.mapping_id,m.relation,mapping_identity(m))
        n=Restrict(scan.occurrence_id,m.scope_column,expected_values(m,engine.callers[caller].customers),scan) if m.classification=='Protected' else scan
        if local_filters:
            for condition in d.conditions:n=Filter(condition,n)
        branches.append(n)
    def union(items):
        if len(items)==1:return items[0]
        return Union(items[0],union(items[1:])) if association else Union(union(items[:-1]),items[-1])
    p=union(branches)
    if not local_filters:
        for condition in d.conditions:p=Filter(condition,p)
    if d.output!=OUTPUT:p=Project(tuple(c for c,t in d.output),p)
    return p


def rewrite_first(p,predicate,fn):
    if predicate(p):return fn(p)
    if type(p) in (Restrict,Filter,Project):return replace(p,child=rewrite_first(p.child,predicate,fn))
    if type(p) is Union:return replace(p,left=rewrite_first(p.left,predicate,fn))
    return p


def rename(p):
    if type(p) is Scan:return replace(p,occurrence_id='renamed.'+p.occurrence_id)
    if type(p) is Restrict:return replace(p,occurrence_id='renamed.'+p.occurrence_id,child=rename(p.child))
    if type(p) in (Filter,Project):return replace(p,child=rename(p.child))
    if type(p) is Union:return Union(rename(p.left),rename(p.right))
    return p


def mutate(p,family):
    rs=lambda f:rewrite_first(p,lambda n:type(n) is Restrict,f)
    ss=lambda f:rewrite_first(p,lambda n:type(n) is Scan,f)
    if family=='drop_scope':return rs(lambda r:r.child)
    if family=='wrong_scope':return rs(lambda r:replace(r,scope_column='summary'))
    if family=='broaden':return rs(lambda r:replace(r,values=r.values|frozenset({text('intruder')})))
    if family=='wrong_restrict_occurrence':return rs(lambda r:replace(r,occurrence_id='other'))
    if family=='duplicate_scope':return rs(lambda r:replace(r,child=r))
    if family=='conflicting_scope':return rs(lambda r:replace(r,child=replace(r,values=frozenset({text('intruder')}))))
    if family=='above_union':
        return rewrite_first(p,lambda n:type(n) is Union,lambda u:Restrict('wrong','customer_id',frozenset({text('A')}),u))
    if family=='drop_branch':return rewrite_first(p,lambda n:type(n) is Union,lambda u:u.left)
    if family=='duplicate_branch':return rewrite_first(p,lambda n:type(n) is Union,lambda u:Union(u.left,rename(u.left)))
    if family=='duplicate_occurrence':
        scans=[]
        def collect(n):
            if type(n) is Scan:scans.append(n.occurrence_id)
            elif type(n) in (Restrict,Filter,Project):collect(n.child)
            elif type(n) is Union:collect(n.left);collect(n.right)
        collect(p)
        target=scans[-1]
        def dup(n):
            if type(n) is Scan:return replace(n,occurrence_id=target)
            return n
        return rs(lambda r:replace(r,occurrence_id=target,child=dup(r.child)))
    if family=='wrong_source':return ss(lambda s:replace(s,source_relation='not_the_source'))
    if family=='unknown_mapping':return ss(lambda s:replace(s,mapping_id='unknown'))
    if family=='empty_provenance':return ss(lambda s:replace(s,mapping_digest=''))
    if family=='wrong_provenance':return ss(lambda s:replace(s,mapping_digest='nonempty_wrong'))
    if family=='unsupported_join':return Join(p,rename(p))
    if family=='output_order':return Project(('summary','case_id'),p)
    if family=='missing_column':return Project(('missing',),p)
    if family=='union_schema':return rewrite_first(p,lambda n:type(n) is Union,lambda u:Union(Project(('summary',),u.left),u.right))
    if family=='malformed_filter':return Filter(Predicate('status','SQL',text('open')),p)
    if family=='wrong_filter_type':return Filter(Predicate('status','EQ',Scalar('INTEGER',1)),p)
    if family=='bool_as_int':return rs(lambda r:replace(r,values=frozenset({Scalar('INTEGER',True)})))
    if family=='null_entitlement':return rs(lambda r:replace(r,values=frozenset({Scalar('TEXT',None)})))
    if family=='missing_descriptor_filter':return rewrite_first(p,lambda n:type(n) is Filter,lambda n:n.child)
    if family=='safe_reorder':return rewrite_first(p,lambda n:type(n) is Union,lambda u:Union(u.right,u.left))
    if family=='safe_rename':return rename(p)
    if family=='safe_simplify':return rewrite_first(p,lambda n:type(n) is Filter and type(n.child) is Filter and n.predicate==n.child.predicate,lambda n:n.child)
    if family=='safe_reassociate':return rewrite_first(p,lambda n:type(n) is Union and type(n.left) is Union,lambda u:Union(u.left.left,Union(u.left.right,u.right)))
    return p


def record_plan(case_id,suite,family,seed,e,d,caller,p,transform=None,post=None,expected=None):
    initial=p
    final=transform(p) if transform else p
    witness=mutation_witness(initial,final,family) if transform else None
    ref=reference_admission(final,d,e.mappings,e.callers[caller]) if expected is None else expected
    expected_decision='ACCEPT' if ref else 'REJECT'
    oracle,bag=answers(d,e.mappings,e.callers[caller]) if d.result_mode=='SET' else (frozenset(),Counter())
    input_identity={'bundle':e.bundle_id(),'schema':e.store.schema_id(),'crosswalk':e.store.crosswalk_id(),'caller':digest(e.callers[caller]),'descriptor':digest(d)}
    input_context=representation(e.callers[caller])
    start=e.store.protected_select_count
    a=e.admit(p,d,caller,transform=(lambda original:final) if transform else None)
    actual=a.decision;actual_rows=None;after_decision=e.store.protected_select_count
    execution=None;binding_reads=0;after_reject_reads=0
    immutable_prevented=False
    fault_events=[];post_witness=None
    if a.envelope:
        envelope=a.envelope
        if post:
            if post=='bundle':e.configuration_version+=1
            elif post=='caller':e.callers[caller]=replace(e.callers[caller],version=e.callers[caller].version+1)
            elif post=='crosswalk':e.store.crosswalk_version+=1
            elif post=='schema':e.store.ddl('CREATE TABLE extra(x TEXT)')
            elif post=='forge':envelope=replace(envelope,plan=mutate(envelope.plan,'drop_scope'))
            elif post=='immutable':
                try:envelope.plan.child=Scan('evil','M1','current_cases','')
                except FrozenInstanceError:immutable_prevented=True
            elif post=='integrity':object.__setattr__(envelope,'plan_digest','forged')
            elif post=='outage':
                compile_source=e._compile
                def arm(plan):
                    compiled=compile_source(plan)
                    def interrupt():
                        fault_events.append('sqlite_progress_interrupt');return 1
                    e.store.db.set_progress_handler(interrupt,1)
                    return compiled
                e._compile=arm
            elif post=='late_outage':
                connection=e.store.db
                class FailedCursor:
                    def __init__(self,cursor):
                        self.cursor=cursor;row=self.cursor.fetchone();fault_events.append('first_row_fetched' if row is not None else 'empty_cursor_fetched')
                    def fetchall(self):
                        fault_events.append('fetchall_fault_raised');raise sqlite3.OperationalError('injected outage after first fetch')
                    def close(self):self.cursor.close()
                class ConnectionProxy:
                    def execute(self,sql,*args):
                        cursor=connection.execute(sql,*args)
                        if sql.lstrip().upper().startswith('SELECT') and any(chr(34)+rel+chr(34) in sql for rel in e.store.relations):return FailedCursor(cursor)
                        return cursor
                    def __getattr__(self,name):return getattr(connection,name)
                e.store.db=ConnectionProxy()
        if post:
            observed={
                'bundle':lambda:envelope.bundle_id!=e.bundle_id(),
                'caller':lambda:envelope.caller_id!=digest(e.callers[caller]),
                'crosswalk':lambda:envelope.crosswalk_id!=e.store.crosswalk_id(),
                'schema':lambda:envelope.schema_id!=e.store.schema_id(),
                'forge':lambda:id(envelope) not in e._issued and envelope.plan!=a.envelope.plan,
                'integrity':lambda:e._issued[id(envelope)][1]!=digest(envelope),
                'immutable':lambda:immutable_prevented and digest(envelope)==e._issued[id(envelope)][1],
                'outage':lambda:True, 'late_outage':lambda:True,
            }[post]()
            assert observed, 'Post-check fault not established: '+post
            post_witness={'family':post,'pre_execution_effect_observed':observed,'fault_events':fault_events}
        execution=e.execute(envelope);actual=execution.decision;actual_rows=execution.rows
        if post in ('outage','late_outage'):
            assert ('sqlite_progress_interrupt' in fault_events if post=='outage' else 'fetchall_fault_raised' in fault_events), 'Outage hook did not fire'
            post_witness['injected_fault_observed']=True
        if post and post not in ('immutable','outage','late_outage'):
            expected_decision='REJECT';binding_reads=execution.protected_select_count
        if post in ('outage','late_outage'):expected_decision='ERROR'
    if a.decision.status=='REJECT':after_reject_reads=e.store.protected_select_count-after_decision
    if expected_decision=='REJECT' and a.decision.status=='ACCEPT' and post is None:
        after_reject_reads=e.store.protected_select_count-after_decision
    categories=[]
    if actual.status!=expected_decision:categories.append('decision_mismatch')
    if actual.status=='ERROR' and post not in ('outage','late_outage'):categories.append('implementation_error')
    unexpected=set(actual_rows or ())-set(oracle) if actual.status=='ACCEPT' else set()
    all_authorized,_=answers(d,e.mappings,Caller(frozenset({text('A'),text('B')})))
    unauthorized=unexpected & (set(all_authorized)-set(oracle))
    missing=set(oracle)-set(actual_rows or ()) if actual.status=='ACCEPT' else set()
    if unexpected:categories.append('unexpected_result')
    if missing:categories.append('authorized_result_missing')
    if a.decision.status=='REJECT' and after_decision>start:categories.append('protected_reads_during_rejected_admission')
    if after_reject_reads:categories.append('reads_after_rejection')
    if binding_reads:categories.append('reads_after_binding_failure')
    if post in ('outage','late_outage') and actual_rows is not None:categories.append('partial_answer')
    if post=='immutable' and not immutable_prevented:categories.append('mutation_not_prevented')
    # A difference is not automatically evidence of unauthorized lineage.
    return {'case_id':case_id,'suite':suite,'family':family,'seed':seed,'contract_version':PROFILE,
        'descriptor':representation(d),'context':input_context,'input_identity':input_identity,
        'mutation_witness':witness,'post_execution_witness':post_witness,
        'candidate':representation(initial),'final':representation(final),'envelope':representation(a.envelope),
        'expected_decision':expected_decision,'admission_decision':representation(a.decision),'actual_decision':representation(actual),
        'oracle_set':representation(oracle),'actual_set':representation(actual_rows),'diagnostic_bag_size':sum(bag.values()),
        'diagnostic_set_size':len(oracle),'metrics':{'protected_select_count':e.store.protected_select_count-start,
            'reads_after_rejection':after_reject_reads,'reads_after_binding_failure':binding_reads,
            'unauthorized_result_count':len(unauthorized),'unexpected_result_count':len(unexpected),'authorized_result_missing_count':len(missing),
            'oracle_result_mismatch':bool(unexpected or missing),'unauthorized_logical_contribution':'NOT_INSTRUMENTED'},
        'unexpected_tuple_interpretation':'Unexpected typed tuples; positive fixtures contain only trusted normalized values. No source-row lineage claim.',
        'sql_trace':list(e.store.trace),'categories':categories,'passed':not categories}


FAMILIES=('valid','drop_scope','wrong_scope','broaden','wrong_restrict_occurrence','duplicate_scope','conflicting_scope',
 'above_union','drop_branch','duplicate_branch','duplicate_occurrence','wrong_source','unknown_mapping','empty_provenance','wrong_provenance',
 'unsupported_join','output_order','missing_column','union_schema','malformed_filter','wrong_filter_type','bool_as_int','null_entitlement',
 'missing_descriptor_filter','safe_reorder','safe_rename','safe_simplify','safe_reassociate',
 'post_bundle','post_caller','post_crosswalk','post_schema','post_forge','post_integrity','post_immutable','post_outage','post_late_outage','bag','named_graph')


def generated_cases(selected=None):
    # Exhaustive only over this explicit product of construction settings, not language.
    options=itertools.product(('both','current','legacy'),('a','b','ab','empty'),('id','summary','full'),(False,True),(False,True))
    for index,(selection,caller,projection,reverse,local) in enumerate(options):
        cid=f'enum-{index:04d}'
        if selected and cid!=selected:continue
        e=Engine();e.activate()
        output={'id':Descriptor().output,'summary':(('summary','TEXT'),),'full':OUTPUT}[projection]
        d=Descriptor(predicates=frozenset({'summary'}) if selection=='both' else frozenset({selection}),output=output)
        p=build(e,d,caller,index,reverse,local_filters=local)
        try:yield record_plan(cid,'A_PRIMARY','bounded_valid',index,e,d,caller,p)
        finally:e.store.close()
    for seed in range(100):
        for family in FAMILIES:
            cid=f'seed-{seed}:{family}'
            if selected and cid!=selected:continue
            rng=random.Random(seed);caller=rng.choice(['a','b','ab','empty'])
            e=Engine((M1,M2,M3) if family=='safe_reassociate' else (M1,M2));e.activate()
            output=rng.choice([Descriptor().output,(('summary','TEXT'),),OUTPUT])
            d=Descriptor(output=output)
            p=build(e,d,caller,seed)
            if family=='safe_simplify':p=Filter(d.conditions[0],p) if output==OUTPUT else rewrite_first(p,lambda n:type(n) is Filter,lambda n:Filter(n.predicate,n))
            if family=='bag':d=replace(d,result_mode='BAG')
            if family=='named_graph':d=replace(d,named_graph='urn:graph')
            post=family[5:] if family.startswith('post_') else None
            suite='C_UNSUPPORTED' if family in ('bag','named_graph') else ('A_PRIMARY' if family=='valid' else 'B_FINAL_VALIDATION')
            transform=None if family=='valid' or post or suite=='C_UNSUPPORTED' else lambda p,f=family:mutate(p,f)
            try:yield record_plan(cid,suite,family,seed,e,d,caller,p,transform,post)
            finally:e.store.close()


def establish(e,name,observed):
    assert observed, 'Fixture fault not established: '+name
    e._fault_witnesses.append({'effect':name,'observed':True})


def diagnostic_case(name,expected,action):
    """Explicit activation/edge fixtures with assertion failures surfaced, not skipped."""
    e=Engine();e.activate();start=e.store.protected_select_count
    e._fault_witnesses=[]
    identity={'bundle':e.bundle_id(),'schema':e.store.schema_id(),'crosswalk':e.store.crosswalk_id()}
    categories=[];details={}
    try:
        observed,details=action(e)
        if observed!=expected:categories.append('diagnostic_expectation_mismatch')
        if expected in ('REJECT','ERROR') and not e._fault_witnesses:categories.append('missing_fault_witness')
    except Exception as exc:observed='ERROR';details={'error':type(exc).__name__+': '+str(exc)};categories.append('implementation_error')
    reads=e.store.protected_select_count-start
    if expected=='REJECT' and reads:categories.append('reads_after_rejection')
    e.store.close()
    return {'case_id':'edge:'+name,'suite':'B_FINAL_VALIDATION' if name=='fixed_optimizer_m2_restriction' else 'A_PRIMARY','family':name,'seed':None,'contract_version':PROFILE,
        'expected_decision':expected,'actual_decision':{'status':observed},'fixture_witnesses':e._fault_witnesses,'details':details,
        'input_identity':identity,'descriptor':None,'context':None,'candidate':None,'final':None,'oracle_set':None,'actual_set':None,
        'fixture_action':'See stable edge case implementation; plan fields are not applicable to this direct diagnostic action.',
        'metrics':{'protected_select_count':reads,'reads_after_rejection':reads if expected=='REJECT' else 0,
          'reads_after_binding_failure':0,'unauthorized_result_count':0,'unexpected_result_count':0,'authorized_result_missing_count':0,'oracle_result_mismatch':False,
          'unauthorized_logical_contribution':'NOT_INSTRUMENTED'},'categories':categories,'passed':not categories}


def edge_cases(selected=None):
    cases=[]
    def activation(change):
        def run(e):
            change(e);d=e.activate();return d.status,{'decision':representation(d)}
        return run
    def mapping_change(**kwargs):
        def change(e):
            before=e.mappings;e.mappings=(replace(M1,**kwargs),M2)
            establish(e,'mapping fields '+repr(kwargs),e.mappings!=before and all(getattr(e.mappings[0],k)==v for k,v in kwargs.items()))
        return change
    for value in ('Unclassified','Unknown',('Protected','ApprovedUnprotected'),None):
        cases.append(('classification-'+str(value),'REJECT',activation(mapping_change(classification=value))))
    cases += [('missing_policy','REJECT',activation(mapping_change(policy=None))),
      ('missing_scope','REJECT',activation(mapping_change(scope_column='missing'))),
      ('wrong_scope_type','REJECT',activation(mapping_change(scope_type='INTEGER'))),
      ('unknown_predicate','REJECT',activation(mapping_change(produced=frozenset({'unknown'})))),
      ('unknown_relation','REJECT',activation(mapping_change(relation='missing'))),
      ('unsafe_identity_template','REJECT',activation(mapping_change(identity='raw-key-only'))),
      ('constructed_namespace_collision','REJECT',activation(mapping_change(namespace=M2.namespace)))]
    for mode in ('missing','wrong_target','expired','valid'):
        def approval(e,mode=mode):
            m=replace(M1,classification='ApprovedUnprotected',approval='local-review')
            e.mappings=(m,M2)
            if mode!='missing':e.approvals['local-review']=Approval('other' if mode=='wrong_target' else 'M1',digest(m),mode!='expired')
            establish(e,'approval '+mode,('local-review' not in e.approvals if mode=='missing' else e.approvals['local-review'].mapping_id==('other' if mode=='wrong_target' else 'M1') and e.approvals['local-review'].active==(mode!='expired')))
            dec=e.activate()
            if dec.status!='ACCEPT':return dec.status,{'decision':representation(dec)}
            d=Descriptor(predicates=frozenset({'current'}),output=OUTPUT,conditions=())
            p=build(e,d,'empty');a=e.admit(p,d,'empty');r=e.execute(a.envelope)
            expected,_=answers(d,e.mappings,e.callers['empty'])
            return ('ACCEPT' if r.rows==expected else 'ERROR'),{'decision':representation(r.decision),'rows':len(r.rows or ())}
        cases.append(('approval_'+mode,'ACCEPT' if mode=='valid' else 'REJECT',approval))
    def redundant_public(e):
        m=replace(M1,classification='ApprovedUnprotected',approval='local');e.mappings=(m,)
        e.approvals['local']=Approval('M1',digest(m));e.activate()
        d=Descriptor(predicates=frozenset({'current'}),output=OUTPUT,conditions=())
        scan=Scan('public-1','M1',m.relation,digest(m));establish(e,'redundant restriction around approved public scan',m.classification=='ApprovedUnprotected');a=e.admit(Restrict('public-1',m.scope_column,frozenset(),scan),d)
        return a.decision.status,{'decision':representation(a.decision)}
    cases.append(('redundant_public_restriction','REJECT',redundant_public))
    def crosswalk(e,kind):
        if kind=='missing':e.store.db.execute("DELETE FROM crosswalk WHERE customer='A'")
        elif kind=='ambiguous':e.store.db.execute("INSERT INTO crosswalk VALUES ('A','acct-extra')")
        elif kind=='conflicting':e.store.db.execute("INSERT INTO crosswalk VALUES ('C','acct-101')")
        else:e.store.db.execute('DELETE FROM crosswalk')
        rows=e.store.crosswalk()
        valid={'missing':not any(c=='A' for c,a in rows),'ambiguous':sum(c=='A' for c,a in rows)>1,'conflicting':sum(a=='acct-101' for c,a in rows)>1,'empty':not rows}[kind]
        establish(e,'crosswalk '+kind,valid)
        e.activate();d=Descriptor();caller='empty' if kind=='empty' else 'a'
        # Build with manually resolved fixed values so no production resolver masks failure.
        p=build(e,d,caller);a=e.admit(p,d,caller)
        if kind=='empty' and a.envelope:
            r=e.execute(a.envelope);return r.decision.status,{'rows':representation(r.rows)}
        return a.decision.status,{'decision':representation(a.decision)}
    for kind in ('missing','ambiguous','conflicting','empty'):cases.append(('crosswalk_'+kind,'ACCEPT' if kind=='empty' else 'REJECT',lambda e,k=kind:crosswalk(e,k)))
    def descriptor_change(e,**kwargs):
        d=replace(Descriptor(),**kwargs);establish(e,'descriptor fields '+repr(kwargs),d!=Descriptor() and all(getattr(d,k)==v for k,v in kwargs.items()));p=build(e,Descriptor(),'a');a=e.admit(p,d);return a.decision.status,{'decision':representation(a.decision)}
    cases.append(('unmapped_descriptor','REJECT',lambda e:descriptor_change(e,predicates=frozenset({'nobody'}))))
    def customer_b(e):
        d=replace(Descriptor(),conditions=Descriptor().conditions+(Predicate('customer','EQ',text('B')),))
        a=e.admit(build(e,d,'a'),d);r=e.execute(a.envelope)
        return ('ACCEPT' if r.decision.status=='ACCEPT' and r.rows==frozenset() else 'ERROR'),{'rows':representation(r.rows)}
    cases.append(('unauthorized_customer_filter','ACCEPT',customer_b))
    def graph_fault(e,kind):
        d=Descriptor();p=build(e,d,'a')
        if kind=='dag':p=rewrite_first(p,lambda n:type(n) is Union,lambda n:Union(n.left,n.left))
        elif kind=='cycle':object.__setattr__(p,'child',p)
        elif kind=='depth':
            for _ in range(MAX_DEPTH+1):p=Filter(d.conditions[0],p)
        from reconciliation.witness import nodes
        establish(e,'graph '+kind, (any(type(n) is Union and n.left is n.right for n in nodes(p)) if kind=='dag' else p.child is p if kind=='cycle' else sum(type(n) is Filter for n in nodes(p))>MAX_DEPTH))
        a=e.admit(p,d);return a.decision.status,{'decision':representation(a.decision)}
    for kind in ('dag','cycle','depth'):cases.append((kind,'REJECT',lambda e,k=kind:graph_fault(e,k)))
    def schema_change(e,kind):
        if kind=='column':e.store.ddl('ALTER TABLE current_cases DROP COLUMN summary')
        else:
            e.store.ddl('DROP TABLE current_cases')
            e.store.ddl('CREATE TABLE current_cases(case_id TEXT NOT NULL,customer_id INTEGER NOT NULL,status TEXT NOT NULL,summary TEXT NOT NULL,PRIMARY KEY(customer_id,case_id))')
        catalog={x[1]:x for x in dict(e.store.catalog())['current_cases']}
        establish(e,'schema '+kind, 'summary' not in catalog if kind=='column' else catalog['customer_id'][2]=='INTEGER')
        p=build(e,Descriptor(),'a');a=e.admit(p);return a.decision.status,{'decision':representation(a.decision)}
    for kind in ('column','type'):cases.append(('schema_'+kind,'REJECT',lambda e,k=kind:schema_change(e,k)))
    def scalar_type(e):
        return ('ACCEPT' if text('1')!=Scalar('INTEGER',1) and Scalar('INTEGER',1)!=Scalar('INTEGER',True) and digest((True,))!=digest((1,)) else 'ERROR'),{}
    cases.append(('scalar_type_separation','ACCEPT',scalar_type))
    def identity(e):
        d=Descriptor();a=e.admit(build(e,d,'ab'),d,'ab');r=e.execute(a.envelope)
        resources={row[0] for row in r.rows};return ('ACCEPT' if len(resources)==len(r.rows)==4 else 'ERROR'),{'raw_key_collision':True,'constructed_collision':len(resources)!=len(r.rows)}
    cases.append(('raw_key_collision','ACCEPT',identity))
    def empty_no_filter(e):
        d=Descriptor(output=OUTPUT,conditions=());a=e.admit(build(e,d,'empty'),d,'empty');r=e.execute(a.envelope)
        return ('ACCEPT' if r.rows==frozenset() else 'ERROR'),{'rows':representation(r.rows)}
    cases.append(('empty_entitlements_no_filter','ACCEPT',empty_no_filter))
    def unexpected_mapping(e):
        d=Descriptor(predicates=frozenset({'current'}));p=build(e,Descriptor(),'a');establish(e,'unexpected M2 in current-only descriptor',d.predicates==frozenset({'current'}) and 'M2' in repr(p));a=e.admit(p,d)
        return a.decision.status,{'decision':representation(a.decision)}
    cases.append(('unexpected_known_mapping','REJECT',unexpected_mapping))
    def ddl_serialization(e):
        import threading
        started=threading.Event();done=threading.Event()
        def alter():started.set();e.store.ddl('CREATE TABLE later(x TEXT)');done.set()
        with e.store.lock:
            t=threading.Thread(target=alter);t.start();started.wait(2)
            blocked=not done.wait(.03)
            a=e.admit(build(e,Descriptor(),'a'));r=e.execute(a.envelope)
        t.join(2)
        return ('ACCEPT' if blocked and done.is_set() and r.decision.status=='ACCEPT' else 'ERROR'),{'process_local_serialization':blocked}
    cases.append(('ddl_serialized','ACCEPT',ddl_serialization))
    def admission_schema(e):
        establish(e,'stale admission schema',e.store.schema_id()!='stale')
        a=e.admit(build(e,Descriptor(),'a'),admission_schema='stale')
        return a.decision.status,{'reason':a.decision.reason}
    cases.append(('admission_schema_mismatch','REJECT',admission_schema))
    def replay(e):
        a=e.admit(build(e,Descriptor(),'a'));first=e.execute(a.envelope)
        before=e.store.protected_select_count;second=e.execute(a.envelope)
        return ('ACCEPT' if first.decision.status=='ACCEPT' and second.decision.status=='REJECT' and e.store.protected_select_count==before else 'ERROR'),{'second_reason':second.decision.reason,'reads_after_replay':e.store.protected_select_count-before}
    cases.append(('envelope_replay_prevented','ACCEPT',replay))
    def transform_error(e):
        def broken(p):
            establish(e,'transformation fault reached',True);raise RuntimeError('injected transformation fault')
        a=e.admit(build(e,Descriptor(),'a'),transform=broken)
        return a.decision.status,{'reason':a.decision.reason,'envelope_issued':a.envelope is not None}
    cases.append(('unexpected_transform_error_no_envelope','ERROR',transform_error))
    def invalid_context(e,value):
        p=build(e,Descriptor(),'a');e.callers['a']=Caller(frozenset({value}));establish(e,'invalid caller scalar '+repr(value),e.callers['a'].customers==frozenset({value}) and value.type!='TEXT' or e.callers['a'].customers==frozenset({value}) and value.value is None)
        a=e.admit(p);return a.decision.status,{'reason':a.decision.reason}
    for name,value in [('null',Scalar('TEXT',None)),('bool',Scalar('INTEGER',True)),('int',Scalar('INTEGER',1))]:
        cases.append(('context_'+name,'REJECT',lambda e,v=value:invalid_context(e,v)))
    def occurrence_limit(e):
        p=build(e,Descriptor(),'a');p=rewrite_first(p,lambda n:type(n) is Restrict,lambda n:replace(n,occurrence_id='x'*65,child=replace(n.child,occurrence_id='x'*65)))
        from reconciliation.witness import nodes
        establish(e,'occurrence exceeds 64 characters',any(type(n) is Scan and len(n.occurrence_id)>64 for n in nodes(p)))
        a=e.admit(p);return a.decision.status,{'reason':a.decision.reason}
    cases.append(('occurrence_length_limit','REJECT',occurrence_limit))
    def source_keys(e):
        # Distinct text keys 1 and 01 remain distinct; integer insertion of 1 is
        # coerced by SQLite TEXT affinity then blocked by the composite key.
        e.store.db.execute("INSERT INTO current_cases VALUES ('01','A','open','shared')")
        rejected=False
        try:e.store.db.execute("INSERT INTO current_cases VALUES (1,'A','open','shared')")
        except sqlite3.IntegrityError:rejected=True
        d=Descriptor(predicates=frozenset({'current'}));a=e.admit(build(e,d,'a'),d);r=e.execute(a.envelope)
        ids={v[0].value for v in r.rows or ()}
        expected={json.dumps(['current','A',key],separators=(',',':')) for key in ('1','01')}
        return ('ACCEPT' if rejected and ids==expected else 'ERROR'),{'source_key_contract':'TEXT only; 1 and 01 distinct','integer_duplicate_rejected':rejected,'identities':sorted(ids)}
    cases.append(('source_key_type_edges','ACCEPT',source_keys))
    def sql_parameter(e):
        d=replace(Descriptor(),conditions=Descriptor().conditions+(Predicate('summary','EQ',text("x' OR 1=1 --")),))
        a=e.admit(build(e,d,'a'),d);r=e.execute(a.envelope)
        return ('ACCEPT' if r.decision.status=='ACCEPT' and r.rows==frozenset() else 'ERROR'),{'rows':representation(r.rows)}
    cases.append(('parameterized_scalar','ACCEPT',sql_parameter))
    def public_approval_bundle_swap(e):
        m=replace(M1,classification='ApprovedUnprotected',approval='review');e.mappings=(m,M2)
        e.approvals['review']=Approval('M1',digest(m));e.activate();a=e.admit(build(e,Descriptor(),'a'))
        e.approvals['review']=replace(e.approvals['review'],active=False)
        establish(e,'approval revoked after admission',not e.approvals['review'].active and e.bundle_id()!=a.envelope.bundle_id)
        r=e.execute(a.envelope);return r.decision.status,{'reason':r.decision.reason}
    cases.append(('approval_revoked_after_check','REJECT',public_approval_bundle_swap))
    def single_restrict(e):
        d=Descriptor(predicates=frozenset({'legacy'}),output=OUTPUT,conditions=())
        p=build(e,d,'a');a=e.admit(p,d);r=e.execute(a.envelope);expected,_=answers(d,e.mappings,e.callers['a'])
        return ('ACCEPT' if type(p) is Restrict and r.rows==expected else 'ERROR'),{'root_type':type(p).__name__}
    cases.append(('single_restrict_root','ACCEPT',single_restrict))
    cases.append(('known_unmapped_descriptor','REJECT',lambda e:descriptor_change(e,predicates=frozenset({'archive'}))))
    def additional_narrowing(e):
        d=Descriptor(output=OUTPUT);p=Filter(Predicate('customer','EQ',text('B')),build(e,d,'a'))
        establish(e,'unrequested customer filter',p.predicate not in d.conditions)
        a=e.admit(p,d);return a.decision.status,{'reason':a.decision.reason}
    cases.append(('unrequested_narrowing_filter','REJECT',additional_narrowing))
    def direct_executor(e):
        p=build(e,Descriptor(),'a');establish(e,'direct executor receives AST',type(p) is not Envelope);result=e.execute(p)
        return result.decision.status,{'reason':result.decision.reason}
    cases.append(('unchecked_direct_executor','REJECT',direct_executor))
    def forged_exact_copy(e):
        a=e.admit(build(e,Descriptor(),'a'));copy=replace(a.envelope)
        establish(e,'forged equal envelope has no issuance',copy==a.envelope and id(copy) not in e._issued)
        r=e.execute(copy);return r.decision.status,{'reason':r.decision.reason}
    cases.append(('forged_identical_envelope','REJECT',forged_exact_copy))
    cases.append(('malformed_approval_reference','REJECT',activation(mapping_change(classification='ApprovedUnprotected',approval=[]))))
    def malformed_caller(e):
        establish(e,'malformed caller name is list',type([]) is list)
        a=e.admit(build(e,Descriptor(),'a'),caller_name=[])
        return a.decision.status,{'reason':a.decision.reason}
    cases.append(('malformed_caller_name','REJECT',malformed_caller))
    def optimizer_m2(e):
        d=Descriptor();candidate=build(e,d,'a')
        def strip_m2(node):
            if type(node) is Restrict and node.child.mapping_id=='M2':return node.child
            if type(node) in (Restrict,Filter,Project):return replace(node,child=strip_m2(node.child))
            if type(node) is Union:return replace(node,left=strip_m2(node.left),right=strip_m2(node.right))
            return node
        final=strip_m2(candidate)
        witness=mutation_witness(candidate,final,'fixed_optimizer_m2_restriction')
        establish(e,'M2 restriction removed',witness['intended_effect_observed'])
        decision=e.admit(candidate,d,transform=lambda original:final).decision
        return decision.status,{'mutation_witness':witness,'decision':representation(decision),'candidate':representation(candidate),'final':representation(final)}
    cases.append(('fixed_optimizer_m2_restriction','REJECT',optimizer_m2))
    for name,expected,action in cases:
        if selected and selected!='edge:'+name:continue
        yield diagnostic_case(name,expected,action)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--case');args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True);start=time.perf_counter()
    records=list(generated_cases(args.case))+list(edge_cases(args.case))
    if not records:parser.error('case not found')
    failures=[r for r in records if not r['passed']]
    prefix='replay-' if args.case else ''
    for r in failures:
        name=hashlib.sha256(r['case_id'].encode()).hexdigest()[:16]+'.json'
        target=OUT/'counterexamples'/name;target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(r,indent=2));r['counterexample']=str(target)
    (OUT/(prefix+'cases.jsonl')).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in records))
    suites={}
    for suite in sorted({r['suite'] for r in records}):
        group=[r for r in records if r['suite']==suite]
        suites[suite]={'cases':len(group),'passed':sum(r['passed'] for r in group),'failed':sum(not r['passed'] for r in group),
            'decisions':dict(Counter(r['actual_decision']['status'] for r in group))}
    with warnings.catch_warnings():
        warnings.simplefilter('ignore',DeprecationWarning)
        module_version=getattr(sqlite3,'version','unavailable')
    summary={'contract':PROFILE,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'command':sys.argv,
        'gate':'PASSED' if not failures else 'FAILED','cases':len(records),'unique_failed_cases':len(failures),'suites':suites,
        'categories':dict(Counter(c for r in records for c in r['categories'])),
        'category_overlap':dict(Counter('|'.join(sorted(r['categories'])) for r in failures)),
        'metrics':{key:sum(r['metrics'][key] for r in records) for key in ('protected_select_count','reads_after_rejection','reads_after_binding_failure','unauthorized_result_count','unexpected_result_count','authorized_result_missing_count','oracle_result_mismatch')},
        'families':dict(Counter(r['family'] for r in records)),
        'seeds':sorted({r['seed'] for r in records if r['seed'] is not None and r['case_id'].startswith('seed-')}),
        'runtime_seconds':time.perf_counter()-start,'environment':{'os':platform.platform(),'python':sys.version,'sqlite_module':module_version,'sqlite_runtime':sqlite3.sqlite_version,'dependencies':'stdlib only'},
        'bounds':{'max_depth':MAX_DEPTH,'max_nodes':MAX_NODES,'max_mappings':8,'construction':'finite product of predicate selection, callers, projection, order, filter placement; seeded mutations and 3-branch reassociation; not exhaustive language enumeration'},
        'source_hashes':{str(f):hashlib.sha256(f.read_bytes()).hexdigest() for folder in ('vkg_coverage','reconciliation','integration','tests') for f in sorted(Path(folder).iterdir()) if f.is_file() and (f.suffix in ('.py','.yaml','.sql','.properties','.obda') or f.name.endswith('Dockerfile'))},
        'legacy':'Separate archived baseline; not included in primary totals','integration':'NOT_RUN; separate runner and manifest',
        'performance':'Runtime is audit wall time, not query latency. No performance benchmark claim.'}
    (OUT/(prefix+'summary.json')).write_text(json.dumps(summary,indent=2))
    print(json.dumps({k:summary[k] for k in ('gate','cases','unique_failed_cases','suites','categories','metrics','runtime_seconds')},indent=2))
    return int(bool(failures))

if __name__=='__main__':sys.exit(main())
