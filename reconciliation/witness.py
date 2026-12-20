"""Fault-specific witnesses. Independent of authorization decisions and SQL results."""
from collections import Counter
from vkg_coverage.restricted import *


def nodes(root):
    out=[];stack=[root];seen=set()
    while stack:
        n=stack.pop()
        if id(n) in seen:continue
        seen.add(id(n));out.append(n)
        if type(n) in (Restrict,Filter,Project):stack.append(n.child)
        if type(n) in (Union,Join):stack.extend((n.right,n.left))
    return out


def observe(before,after,family):
    b=nodes(before);a=nodes(after)
    bs=[n for n in b if type(n) is Scan];sc=[n for n in a if type(n) is Scan]
    br=[n for n in b if type(n) is Restrict];rs=[n for n in a if type(n) is Restrict]
    fs=[n for n in a if type(n) is Filter]
    mapping=lambda scans:Counter(n.mapping_id for n in scans)
    changed=canonical(before)!=canonical(after)
    evidence={'family':family,'changed':changed,'before_digest':digest(before),'after_digest':digest(after)}
    checks={
      'drop_scope':lambda:len(rs)==len(br)-1 and mapping(sc)==mapping(bs),
      'wrong_scope':lambda:any(r.scope_column=='summary' for r in rs),
      'broaden':lambda:any(text('intruder') in r.values for r in rs),
      'wrong_restrict_occurrence':lambda:any(type(r.child) is Scan and r.occurrence_id!=r.child.occurrence_id for r in rs),
      'duplicate_scope':lambda:any(type(r.child) is Restrict and r.values==r.child.values for r in rs),
      'conflicting_scope':lambda:any(type(r.child) is Restrict and r.values!=r.child.values for r in rs),
      'above_union':lambda:any(type(r.child) is Union for r in rs),
      'drop_branch':lambda:sum(mapping(sc).values())==sum(mapping(bs).values())-1,
      'duplicate_branch':lambda:any(v>1 for v in mapping(sc).values()) and len({n.occurrence_id for n in sc})==len(sc),
      'duplicate_occurrence':lambda:len({n.occurrence_id for n in sc})<len(sc),
      'wrong_source':lambda:any(n.source_relation=='not_the_source' for n in sc),
      'unknown_mapping':lambda:any(n.mapping_id=='unknown' for n in sc),
      'empty_provenance':lambda:any(n.mapping_digest=='' for n in sc),
      'wrong_provenance':lambda:any(n.mapping_digest=='nonempty_wrong' for n in sc),
      'unsupported_join':lambda:any(type(n) is Join for n in a),
      'output_order':lambda:type(after) is Project and after.columns==('summary','case_id'),
      'missing_column':lambda:any(type(n) is Project and 'missing' in n.columns for n in a),
      'union_schema':lambda:any(type(n) is Union and type(n.left) is Project and n.left.columns==('summary',) and type(n.right) is not Project for n in a),
      'malformed_filter':lambda:any(f.predicate.operator=='SQL' for f in fs),
      'wrong_filter_type':lambda:any(f.predicate.column=='status' and f.predicate.value.type=='INTEGER' for f in fs),
      'bool_as_int':lambda:any(v.type=='INTEGER' and type(v.value) is bool for r in rs for v in r.values),
      'null_entitlement':lambda:any(v.value is None for r in rs for v in r.values),
      'missing_descriptor_filter':lambda:len(fs)==sum(type(n) is Filter for n in b)-1,
      'safe_reorder':lambda:[n.mapping_id for n in sc]==list(reversed([n.mapping_id for n in bs])),
      'safe_rename':lambda:[n.occurrence_id for n in sc]==['renamed.'+n.occurrence_id for n in bs] and all(r.occurrence_id==r.child.occurrence_id for r in rs),
      'safe_simplify':lambda:len(fs)==sum(type(n) is Filter for n in b)-1 and any(type(n) is Filter and type(n.child) is Filter and n.predicate==n.child.predicate for n in b),
      'safe_reassociate':lambda:any(type(n) is Union and type(n.left) is Union for n in b) and any(type(n) is Union and type(n.right) is Union for n in a) and mapping(sc)==mapping(bs),
      'fixed_optimizer_m2_restriction':lambda:any(r.child.mapping_id=='M2' for r in br) and not any(type(r.child) is Scan and r.child.mapping_id=='M2' for r in rs) and mapping(sc)==mapping(bs),
    }
    assert family in checks, 'Missing fault-specific witness: '+family
    evidence['intended_effect_observed']=bool(changed and checks[family]())
    assert evidence['intended_effect_observed'], 'Mutation did not establish intended effect: '+family
    return evidence
