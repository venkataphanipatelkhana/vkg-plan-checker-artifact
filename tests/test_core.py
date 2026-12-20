import threading
import unittest
from dataclasses import replace
from vkg_coverage.legacy_core import *
from vkg_coverage.oracle import authorized_view

class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.e = Engine(); self.e.activate()
    def tearDown(self):
        self.e.store.db.close()
    def reject(self, fn):
        self.e.store.protected_selects.clear()
        with self.assertRaises(Rejected): fn()
        self.assertEqual(self.e.store.protected_selects, [])
    def mutate_branch(self, transform):
        p,_ = self.e.prepare()
        return replace(p, child=Union((p.child.children[0],transform(p.child.children[1]))))
    def test_valid_inventory(self):
        self.assertIsNotNone(self.e.activation_schema)
    def test_unclassified_M3_T3(self):
        self.e.mappings += (M3,)
        self.reject(self.e.activate)
    def test_missing_policy(self):
        self.e.mappings = (replace(M1,policy=None),M2); self.reject(self.e.activate)
    def test_missing_binding(self):
        self.e.mappings = (replace(M1,scope=None),M2); self.reject(self.e.activate)
    def test_unsupported_binding(self):
        self.e.mappings = (replace(M1,scope='summary'),M2); self.reject(self.e.activate)
    def test_missing_column(self):
        self.e.store.ddl('ALTER TABLE current_cases DROP COLUMN customer_id'); self.reject(self.e.activate)
    def test_wrong_type(self):
        self.e.store.ddl('DROP TABLE current_cases')
        self.e.store.ddl('CREATE TABLE current_cases(case_id TEXT, customer_id INTEGER, status TEXT, summary TEXT)')
        self.reject(self.e.activate)
    def test_unapproved_public(self):
        self.e.mappings = (replace(M1,classification='approved-unprotected'),M2); self.reject(self.e.activate)
    def test_approved_public_inventory(self):
        self.e.mappings = (replace(M1,classification='approved-unprotected',approval='trusted-public-review-001'),M2)
        self.e.activate()
    def test_valid_plan(self):
        self.e.prepare()
    def test_missing_scope_T13(self):
        self.reject(lambda:self.e.prepare(fault=True))
    def test_missing_occurrence(self):
        p,_ = self.e.prepare(); p=replace(p,child=Union(p.child.children[:1]))
        self.reject(lambda:self.e.admit(p))
    def test_duplicate_occurrence(self):
        p,_=self.e.prepare(); p=replace(p,child=Union(p.child.children*2))
        self.reject(lambda:self.e.admit(p))
    def test_wrong_scope(self):
        p=self.mutate_branch(lambda b:replace(b,child=replace(b.child,expression=replace(b.child.expression,column='description'))))
        self.reject(lambda:self.e.admit(p))
    def test_caller_entitlement(self):
        p=self.mutate_branch(lambda b:replace(b,child=replace(b.child,expression=replace(b.child.expression,origin='caller'))))
        self.reject(lambda:self.e.admit(p))
    def test_wrong_values(self):
        p=self.mutate_branch(lambda b:replace(b,child=replace(b.child,expression=replace(b.child.expression,values=('acct-202',)))))
        self.reject(lambda:self.e.admit(p))
    def test_misplaced_filter(self):
        p,_=self.e.prepare(); p=Filter(p,Scope('account_id',('acct-101',),'fake'))
        self.reject(lambda:self.e.admit(p))
    def test_unknown_mapping(self):
        p=self.mutate_branch(lambda b:replace(b,child=replace(b.child,child=replace(b.child.child,mapping='M9'))))
        self.reject(lambda:self.e.admit(p))
    def test_wrong_occurrence(self):
        p=self.mutate_branch(lambda b:replace(b,child=replace(b.child,child=replace(b.child.child,occurrence='M1:0'))))
        self.reject(lambda:self.e.admit(p))
    def test_digest_mismatch(self):
        p=self.mutate_branch(lambda b:replace(b,child=replace(b.child,child=replace(b.child.child,mapping_digest='fake'))))
        self.reject(lambda:self.e.admit(p))
    def test_unsupported_join(self):
        p,_=self.e.prepare(); p=replace(p,child=Join(p.child,p.child,'true'))
        self.reject(lambda:self.e.admit(p))
    def test_direct_executor(self):
        p,_=self.e.prepare(); self.reject(lambda:self.e.execute(p))
    def test_forged_ticket(self):
        p,t=self.e.prepare(); self.reject(lambda:self.e.execute(p,replace(t)))
    def test_active_M3_before_reads(self):
        self.e.mappings += (M3,); self.reject(self.e.prepare)
    def test_schema_after_activation(self):
        old=self.e.activation_schema
        self.e.store.ddl('ALTER TABLE current_cases DROP COLUMN customer_id')
        self.reject(self.e.prepare); self.assertEqual(old,self.e.activation_schema)
    def test_bundle_after_check(self):
        p,t=self.e.prepare(); self.e.mappings=(replace(M1,approval='changed'),M2)
        self.reject(lambda:self.e.execute(p,t))
    def test_entitlements_after_check(self):
        p,t=self.e.prepare(); self.e.entitlements['a']=Entitlement(('A',),2)
        self.reject(lambda:self.e.execute(p,t))
    def test_schema_after_check_T11(self):
        p,t=self.e.prepare(); self.e.store.ddl('ALTER TABLE legacy_cases ADD COLUMN extra TEXT')
        self.reject(lambda:self.e.execute(p,t))
    def test_plan_after_check(self):
        p,t=self.e.prepare(); self.reject(lambda:self.e.execute(drop_scope(p),t))
    def test_crosswalk_after_check(self):
        p,t=self.e.prepare(); self.e.store.db.execute("UPDATE crosswalk SET account_id='new' WHERE customer_id='A'")
        self.reject(lambda:self.e.execute(p,t))
    def test_ticket_replay(self):
        p,t=self.e.prepare(); self.e.execute(p,t); self.reject(lambda:self.e.execute(p,t))
    def test_ddl_serialized(self):
        started=threading.Event(); finished=threading.Event()
        def alter():
            started.set(); self.e.store.ddl('CREATE TABLE extra(x TEXT)'); finished.set()
        with self.e.store.lock:
            thread=threading.Thread(target=alter); thread.start(); self.assertTrue(started.wait(1))
            self.assertFalse(finished.wait(.05))
            p,t=self.e.prepare(); self.e.execute(p,t)
        thread.join(2); self.assertTrue(finished.is_set())
    def test_A_oracle_both_sources(self):
        p,t=self.e.prepare(); got=self.e.execute(p,t)
        self.assertEqual(len(got),2); self.assertEqual(got,authorized_view(self.e.store.db,{'A'}))
    def test_AB_oracle_collision(self):
        p,t=self.e.prepare('ab'); got=self.e.execute(p,t,'ab')
        self.assertEqual(len(got),4); self.assertEqual(len({r[0] for r in got}),4)
        self.assertEqual(got,authorized_view(self.e.store.db,{'A','B'}))
    def test_summary_scoped(self):
        p,t=self.e.prepare(query=Query(('summary',))); got=self.e.execute(p,t)
        self.assertEqual(got,authorized_view(self.e.store.db,{'A'},True))
    def test_caller_names_B(self):
        self.reject(lambda:self.e.prepare(query=Query(customer='B')))
    def test_missing_crosswalk(self):
        self.e.store.db.execute("DELETE FROM crosswalk WHERE customer_id='A'"); self.reject(self.e.prepare)
    def test_ambiguous_crosswalk(self):
        self.e.store.db.execute("INSERT INTO crosswalk VALUES ('A','acct-999')"); self.reject(self.e.prepare)
    def test_conflicting_crosswalk(self):
        self.e.store.db.execute("INSERT INTO crosswalk VALUES ('C','acct-101')"); self.reject(self.e.prepare)
    def test_aggregate_unsupported(self):
        self.reject(lambda:self.e.prepare(query=Query(form='aggregate')))
    def test_property_path_unsupported(self):
        self.reject(lambda:self.e.prepare(query=Query(form='property-path')))
    def test_negation_unsupported(self):
        self.reject(lambda:self.e.prepare(query=Query(form='negation')))
    def test_endpoint_only_leak(self):
        p,_=self.e.prepare('ab'); got=self.e._run(p)
        self.assertEqual(len(got-authorized_view(self.e.store.db,{'A'})),2)
    def test_activation_only_leak_and_L3_rejection(self):
        p,_=self.e.prepare(); bad=drop_scope(p); got=self.e._run(bad)
        self.assertEqual(len(got-authorized_view(self.e.store.db,{'A'})),1)
        self.reject(lambda:self.e.admit(bad))
    def test_T14_optimizer_boundary(self):
        p,t=self.e.prepare(); got=self.e.execute(p,t,fault_optimizer=True)
        self.assertEqual(len(got-authorized_view(self.e.store.db,{'A'})),1)
    def test_source_failure_no_partial_answer(self):
        p,t=self.e.prepare()
        with self.assertRaisesRegex(Rejected,'no partial answer'):
            self.e.execute(p,t,fail_legacy=True)
        # Runtime failure necessarily follows a source read, unlike admission rejections.
        self.assertEqual(len(self.e.store.protected_selects),1)

if __name__ == '__main__': unittest.main()
