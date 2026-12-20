"""Spec 4 audit harness v1. Tests existing implementation without repairing it.
Run: python3.12 -m generated.run
Replay: python3.12 -m generated.run --case seed-0:optimizer_after_check
"""
import argparse
from collections import Counter,defaultdict
from dataclasses import fields,is_dataclass,replace,asdict
import hashlib
import itertools
import json
from pathlib import Path
import platform
import random
import sys
import time
from vkg_coverage.core import (Engine,M1,M2,Query,Scan,Scope,Open,Filter,Union,Project,Join,Entitlement,Rejected,digest)
from generated.oracle import authorized_bag

VERSION='spec4-audit-1'
MAPS={'M1':M1,'M2':M2}
FAMILIES=(
 'valid','valid_reverse','valid_single_without_union','valid_unique_occurrence',
 'omit_branch','unknown_mapping','duplicate_mapping','duplicate_occurrence','wrong_relation','missing_provenance',
 'duplicate_restriction','conflicting_restriction','missing_restriction','wrong_occurrence','restriction_above_union',
 'wrong_scope','caller_values','stale_values','invalid_crosswalk','missing_column','wrong_type',
 'union_schema','project_schema','unsupported_join','malformed_expression',
 'bundle_after_check','entitlement_after_check','schema_after_check','crosswalk_after_check','plan_after_check',
 'optimizer_after_check','summary_bag_collision','pair_scope_provenance','pair_scope_relation')


def encode(value):
    if is_dataclass(value):return {'type':type(value).__name__,**{f.name:encode(getattr(value,f.name)) for f in fields(value)}}
    if isinstance(value,(tuple,list)):return [encode(v) for v in value]
    if isinstance(value,dict):return {k:encode(v) for k,v in value.items()}
    return value

def nodes(p):
    if type(p) in (Scan,):return 1
    if type(p) in (Filter,Project):return 1+nodes(p.child)
    if type(p) is Union:return 1+sum(nodes(c) for c in p.children)
    if type(p) is Join:return 1+nodes(p.left)+nodes(p.right)
    return 1

def make_plan(e,caller,columns,order,occurrence_suffix='0'):
    ent=e.entitlements[caller]
    # Direct construction from metadata. Never calls planner, scope_values or required.
    cross=dict(e.store.db.execute('SELECT customer_id,account_id FROM crosswalk'))
    branches=[]
    for m in order:
        values=tuple(sorted(ent.customers if m.id=='M1' else [cross[c] for c in ent.customers]))
        scan=Scan(m.id,m.id+':'+occurrence_suffix,m.source,m.digest)
        branches.append(Filter(Filter(scan,Scope(m.scope,values,digest(asdict(ent)))),Open(m.status)))
    return Project(Union(tuple(branches)),columns)

def change_first(p,fn):
    return replace(p,child=Union((fn(p.child.children[0]),)+p.child.children[1:]))

def mutation(p,family):
    def edit_scan(fn):return change_first(p,lambda b:replace(b,child=replace(b.child,child=fn(b.child.child))))
    def edit_scope(fn):return change_first(p,lambda b:replace(b,child=replace(b.child,expression=fn(b.child.expression))))
    if family=='valid_reverse':return replace(p,child=Union(tuple(reversed(p.child.children))))
    if family=='valid_single_without_union':return replace(p,child=p.child.children[0])
    if family=='valid_unique_occurrence':return edit_scan(lambda s:replace(s,occurrence=s.mapping+':generated'))
    if family=='omit_branch':return replace(p,child=Union(p.child.children[1:]))
    if family=='unknown_mapping':return replace(p,child=Union(p.child.children+(Filter(Filter(Scan('M9','M9:0','current_cases','unknown'),p.child.children[0].child.expression),Open('status')),)))
    if family in ('duplicate_mapping','duplicate_occurrence'):
        b=p.child.children[0]
        if family=='duplicate_mapping':b=replace(b,child=replace(b.child,child=replace(b.child.child,occurrence=b.child.child.occurrence+'extra')))
        return replace(p,child=Union(p.child.children+(b,)))
    if family=='wrong_relation':return edit_scan(lambda s:replace(s,source='legacy_cases' if s.source=='current_cases' else 'current_cases'))
    if family=='missing_provenance':return edit_scan(lambda s:replace(s,mapping_digest=''))
    if family in ('duplicate_restriction','conflicting_restriction'):
        return change_first(p,lambda b:replace(b,child=Filter(b.child, b.child.expression if family=='duplicate_restriction' else replace(b.child.expression,values=('B',)))))
    if family in ('missing_restriction','plan_after_check'):return change_first(p,lambda b:replace(b,child=b.child.child))
    if family=='wrong_occurrence':return edit_scan(lambda s:replace(s,occurrence='M2:0' if s.mapping=='M1' else 'M1:0'))
    if family=='restriction_above_union':
        scope=p.child.children[0].child.expression
        unscoped=change_first(p,lambda b:replace(b,child=b.child.child))
        return replace(unscoped,child=Filter(unscoped.child,scope))
    if family=='wrong_scope':return edit_scope(lambda x:replace(x,column='summary'))
    if family=='caller_values':return edit_scope(lambda x:replace(x,origin='caller',values=('B',)))
    if family=='stale_values':return edit_scope(lambda x:replace(x,snapshot='old',values=('B',)))
    if family=='invalid_crosswalk':return edit_scope(lambda x:replace(x,values=('account-does-not-exist',)))
    if family=='union_schema':return change_first(p,lambda b:Project(b,('summary',)))
    if family=='project_schema':return replace(p,columns=('not_a_column',))
    if family=='unsupported_join':return replace(p,child=Join(p.child,p.child,'true'))
    if family=='malformed_expression':return change_first(p,lambda b:replace(b,expression='open OR true'))
    if family=='pair_scope_provenance':return mutation(mutation(p,'wrong_scope'),'missing_provenance')
    if family=='pair_scope_relation':return mutation(mutation(p,'wrong_scope'),'wrong_relation')
    return p

def exercise(seed,family,small=False,explicit=None,override=None):
    rng=random.Random(seed)
    ids=rng.choice([('M1',),('M2',),('M1','M2')])
    caller=rng.choice(['a','ab']); columns=rng.choice([('case_id','summary'),('summary',)])
    if family in ('optimizer_after_check','invalid_crosswalk'):ids=('M1','M2')
    if family in ('summary_bag_collision',):ids=('M1','M2');columns=('summary',)
    if family=='valid_single_without_union':ids=(ids[0],)
    if small:
        ids=('M2',) if family=='optimizer_after_check' else (ids[0],)
        caller='a';columns=('summary',)
        if family=='summary_bag_collision':ids=('M1','M2')
    if override:
        ids=tuple(override.get('mapping_ids',ids));caller=override.get('caller',caller);columns=tuple(override.get('columns',columns))
    if explicit:
        ids,caller,columns,provided,expected=explicit
    else:
        expected='accept' if family.startswith('valid') or family=='summary_bag_collision' else 'reject'
    e=Engine(mappings=tuple(MAPS[i] for i in ids)); e.activate()
    try:
        if family=='summary_bag_collision':
            e.store.db.execute("UPDATE current_cases SET summary='same' WHERE status='open'")
            e.store.db.execute("UPDATE legacy_cases SET description='same' WHERE state='open'")
        q=Query(columns); order=list(e.mappings);rng.shuffle(order)
        p=provided if explicit else mutation(make_plan(e,caller,columns,order),'valid' if family=='plan_after_check' else family)
        customers=set(e.entitlements[caller].customers)
        expected_bag=authorized_bag(e.store.db,{m.source for m in e.mappings},customers,columns)
        before={'bundle':e.bundle(),'schema':e.store.schema(),'entitlement':digest(asdict(e.entitlements[caller])),
                'crosswalk':digest(e.store.crosswalk())}
        # These names mean mutations after activation, before checking.
        if family=='missing_column':e.store.ddl('ALTER TABLE '+e.mappings[0].source+' DROP COLUMN '+e.mappings[0].scope)
        if family=='wrong_type':
            m=e.mappings[0];e.store.ddl('DROP TABLE '+m.source)
            e.store.ddl(f'CREATE TABLE {m.source}({m.key} TEXT, {m.scope} INTEGER, {m.status} TEXT, {m.summary} TEXT)')
        e.store.protected_selects.clear()
        observed='accept';error=None;actual=Counter();ticket=None
        try:
            ticket=e.admit(p,q,caller)
            if family=='bundle_after_check':e.mappings=tuple(replace(m,approval='changed') for m in e.mappings)
            if family=='entitlement_after_check':e.entitlements[caller]=replace(e.entitlements[caller],version=2)
            if family=='schema_after_check':e.store.ddl('CREATE TABLE changed(x TEXT)')
            if family=='crosswalk_after_check':e.store.db.execute("UPDATE crosswalk SET account_id='changed' WHERE customer_id='A'")
            executed=mutation(p,'missing_restriction') if family=='plan_after_check' else p
            actual=Counter(e.execute(executed,ticket,caller,fault_optimizer=(family=='optimizer_after_check')))
        except Rejected as exc:observed='reject';error=str(exc)
        except Exception as exc:observed='error';error=type(exc).__name__+': '+str(exc)
        reads=len(e.store.protected_selects)
        problems=[]
        if observed!=expected:problems.append('decision_mismatch')
        if observed=='accept' and actual!=expected_bag:problems.append('result_bag_mismatch')
        if observed=='accept' and set(actual)-set(expected_bag):problems.append('unauthorized_rows')
        if expected=='reject' and reads:problems.append('protected_reads_expected_zero')
        if expected=='accept' and observed=='accept' and reads!=len(ids):problems.append('read_count_mismatch')
        return {'seed':seed,'family':family,'mapping_ids':ids,'caller':caller,'columns':columns,
            'plan':encode(p),'plan_nodes':nodes(p),'plan_digest':digest(encode(p)),'versions_before':before,
            'checked':encode(ticket),'expected_decision':expected,'observed_decision':observed,
            'expected_protected_reads':0 if expected=='reject' else len(ids),'protected_reads':reads,
            'protected_read_trace':list(e.store.protected_selects),
            'expected_bag':[[list(k),v] for k,v in sorted(expected_bag.items())],
            'observed_bag':[[list(k),v] for k,v in sorted(actual.items())],
            'error':error,'problems':problems}
    finally:e.store.db.close()


def bounded_trees():
    # Exhaust all trees of height <=3 over this explicitly finite alphabet.
    # Scope Filter is the implementation's encoding of Restrict(..., Scan).
    e=Engine();e.activate()
    p=make_plan(e,'a',('case_id','summary'),[M1,M2])
    scans=[b.child.child for b in p.child.children]
    restrictions=[b.child for b in p.child.children]
    e.store.db.close()
    all_nodes={json.dumps(encode(s),sort_keys=True):s for s in scans}
    def scan_count(t):
        if type(t) is Scan:return 1
        if type(t) in (Filter,Project):return scan_count(t.child)
        if type(t) is Union:return sum(scan_count(c) for c in t.children)
        return 0
    for height in (2,3):
        previous=list(all_nodes.values()); new=list(restrictions)
        for child in previous:
            new.extend([Filter(child,Open('status')),Filter(child,Open('state')),
                        Project(child,('case_id','summary')),Project(child,('summary',))])
        for left,right in itertools.product(previous,repeat=2):
            if scan_count(left)+scan_count(right)<=2:new.append(Union((left,right)))
        for t in new:all_nodes[json.dumps(encode(t),sort_keys=True)]=t
    return list(all_nodes.values())

def tree_expectation(p):
    # Independent grammar/query validity predicate, not the implementation checker.
    seen=[];valid=True
    def walk(n,opens=(),restricted=False):
        nonlocal valid
        if type(n) is Scan:
            m=MAPS[n.mapping];seen.append(n.mapping)
            valid &= restricted and m.status in opens
        elif type(n) is Filter and type(n.expression) is Scope:
            valid &= type(n.child) is Scan
            walk(n.child,opens,True)
        elif type(n) is Filter and type(n.expression) is Open:walk(n.child,opens+(n.expression.column,),restricted)
        elif type(n) is Project:
            # Only top-level requested output projections are compatible here.
            valid &= n is p
            walk(n.child,opens,restricted)
        elif type(n) is Union:
            for c in n.children:walk(c,opens,restricted)
        else:valid=False
    walk(p)
    valid &= len(seen)==len(set(seen))
    ids=tuple(sorted(set(seen)))
    columns=p.columns if type(p) is Project else ('case_id','summary')
    return ids,columns,'accept' if valid else 'reject'


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--case');parser.add_argument('--minimized',action='store_true');args=parser.parse_args()
    out=Path('reports/generated');out.mkdir(parents=True,exist_ok=True)
    start=time.perf_counter();records=[]
    saved_minimum=None
    if args.minimized:
        if not args.case:parser.error('--minimized requires --case')
        saved_minimum=next(x['minimized'] for x in json.loads((out/'failures.json').read_text()) if x['case_id']==args.case)
    for index,p in enumerate(bounded_trees()):
        case_id='exhaustive-'+str(index)
        if args.case and args.case!=case_id:continue
        ids,columns,decision=tree_expectation(p)
        r=exercise(0,'bounded_grammar',explicit=(ids,'a',columns,p,decision));r['case_id']=case_id
        records.append(r)
    for seed in range(100):
        for family in FAMILIES:
            case_id=f'seed-{seed}:{family}'
            if args.case and args.case!=case_id:continue
            r=exercise(seed,family,override=saved_minimum);r['case_id']=case_id;records.append(r)
    failures=[r for r in records if r['problems']]
    corpus=[]
    for r in failures:
        minimized=r;steps=[]
        if r['family']!='bounded_grammar':
            # Greedy, repeat-until-fixed-point shrinking over explicit independent axes.
            # Preserve the entire failure signature, not merely any failure.
            while True:
                baseline={k:minimized[k] for k in ('mapping_ids','caller','columns')}
                candidates=[]
                if len(baseline['mapping_ids'])>1:
                    for mapping in baseline['mapping_ids']:
                        if r['family']=='optimizer_after_check' and mapping!='M2':continue
                        candidates.append((dict(baseline,mapping_ids=(mapping,)),'retain only '+mapping))
                if baseline['caller']!='a':candidates.append((dict(baseline,caller='a'),'reduce entitlement to A'))
                if tuple(baseline['columns'])!=('summary',):candidates.append((dict(baseline,columns=('summary',)),'reduce projection to summary'))
                improved=False
                for candidate_config,description in candidates:
                    candidate=exercise(r['seed'],r['family'],override=candidate_config)
                    if candidate['problems']==r['problems'] and candidate['plan_nodes']<=minimized['plan_nodes']:
                        minimized=candidate;steps.append(description);improved=True;break
                if not improved:break
        else:
            steps=['height-3 Filter(Restrict(Scan)) is irreducible under deletion while retaining a valid scoped open query']
        corpus.append({'case_id':r['case_id'],'replay':'python3.12 -m generated.run --case '+r['case_id'],
                       'minimized_replay':'python3.12 -m generated.run --case '+r['case_id']+' --minimized',
                       'failure_signature':r['problems'],'shrink_steps':steps,'minimal_within_declared_shrinks':True,'minimized':minimized})
    counts={}
    for family in sorted({r['family'] for r in records}):
        group=[r for r in records if r['family']==family]
        counts[family]={'cases':len(group),'expected':dict(Counter(r['expected_decision'] for r in group)),
                       'observed':dict(Counter(r['observed_decision'] for r in group)),
                       'failed_cases':sum(bool(r['problems']) for r in group)}
    files={str(f):hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(Path('.').rglob('*'))
           if f.is_file() and f.suffix in ('.py','.yaml','.sql','.obda','.properties') and '__pycache__' not in f.parts and '.venv' not in f.parts}
    summary={'gate':'failed' if failures else 'passed','version':VERSION,'runtime_seconds':time.perf_counter()-start,
        'python':sys.version,'platform':platform.platform(),'cases':len(records),'failed_cases':len(failures),
        'seeds':sorted({r['seed'] for r in records if r['family']!='bounded_grammar'}),
        'expected_decisions':dict(Counter(r['expected_decision'] for r in records)),
        'observed_decisions':dict(Counter(r['observed_decision'] for r in records)),
        'problem_counts':dict(Counter(p for r in records for p in r['problems'])),
        'families':counts,'code_config_sha256':files,
        'bounds':'Exhaustive finite alphabet: AST height 1-3, <=2 scans; two mappings, two Open expressions, two projections, scan-local Restrict. Seeded canonical plans and mutations: 100 seeds, 34 families. Fixed fixture values; not all possible literals or grammars.',
        'notes':['No planner or checker helpers used for candidate construction or independent oracle, except serialization digest used as the public snapshot encoding.',
                 'Standalone Filter(Restrict(Scan)) is valid in the section-13 grammar with output projection supplied by the query boundary; the existing checker requires a Project/Union wrapper.',
                 'Unique arbitrary occurrence IDs are valid under section 13 but implementation hardcodes mapping-id:0.',
                 'Duplicate summaries expose the previously documented set output versus section-13 multiset requirement.',
                 'Optimizer fault is deliberate test-only injection. Its leak was expected under old T14; new enforcement criterion does not allow it.',
                 'Minimization is bounded mapping/caller/projection shrinking, not proof of globally minimal counterexamples.',
                 'Single-source positives use an inventory containing only the selected mapping; source-selective predicates in one full inventory are not implemented.',
                 'Restrict is encoded by Filter(Scope,Scan); explicit occurrence-bound Restrict node is absent. Wrong-occurrence mutation targets scan provenance.',
                 'These are deterministic generated model cases, not independent attack trials.']}
    prefix='replay-' if args.case else ''
    (out/(prefix+'cases.jsonl')).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in records))
    (out/(prefix+'failures.json')).write_text(json.dumps(corpus,indent=2))
    (out/(prefix+'summary.json')).write_text(json.dumps(summary,indent=2))
    print(json.dumps({k:v for k,v in summary.items() if k not in ('families','code_config_sha256','notes')},indent=2))
    return 1 if failures else 0

if __name__=='__main__':sys.exit(main())
