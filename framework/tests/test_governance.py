import unittest
from datetime import date
from samgf.storage import Database
from samgf.service import GovernanceService, AccessDenied
from samgf.models import Principal, LegacyAccount, IdentityChange
from samgf.migration import plan_merges, MigrationConflict
from samgf.lifecycle import AccountLifecycle
from samgf.analysis import review_source
from samgf.release import release_decision
from samgf.ops import triage

class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.db=Database()
        self.s=GovernanceService(self.db)
        self.s.create_or_update_person('u1')
        self.s.create_or_update_person('u2',False)
        self.s.assign_role('u1','hospital-x','surgery','reader')
        self.s.assign_role('u1','hospital-x','finance','editor')
        self.s.insert_synthetic_record('r1','hospital-x','surgery',{'marker':'one'})
        self.s.insert_synthetic_record('r2','hospital-x','finance',{'marker':'two'})
        self.s.insert_synthetic_record('r3','university-y','finance',{'marker':'three'})

    def tearDown(self): self.db.close()
    def principal(self,key='u1',active=True): return Principal(key,active)
    def test_read_authorized(self): self.assertEqual(self.s.get_record(self.principal(),'r1','surgery')['data']['marker'],'one')
    def test_cross_dept_denied_even_with_valid_sso(self):
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal(),'r2','surgery')
    def test_other_tenant_denied(self):
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal(),'r3','finance')
    def test_reader_cannot_write(self):
        with self.assertRaises(AccessDenied): self.s.put_record(self.principal(),'r1','surgery',{'marker':'oops'})
    def test_editor_write(self):
        self.s.put_record(self.principal(),'r2','finance',{'marker':'updated'})
        self.assertEqual(self.s.get_record(self.principal(),'r2','finance')['data']['marker'],'updated')
    def test_no_role_denied(self):
        self.s.create_or_update_person('u3')
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal('u3'),'r1','surgery')
    def test_inactive_denied(self):
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal('u2'),'r1','surgery')
    def test_missing_record_fail_closed(self):
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal(),'absent','surgery')
    def test_revoked_role(self):
        self.s.assign_role('u1','hospital-x','surgery','reader',enabled=False)
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal(),'r1','surgery')
    def test_rejected_access_audited(self):
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal(),'r2','surgery')
        self.assertEqual(self.s.audit.list_events()[-1]['reason'],'department_scope_mismatch')
    def test_audit_coverage(self):
        self.s.get_record(self.principal(),'r1','surgery')
        self.assertFalse(self.s.audit.coverage(['record:read','record:write'])['complete_for_expected_set'])
    def test_merge_plan_keeps_dept_roles_but_no_auto_grants(self):
        plan=plan_merges([LegacyAccount('a','key-1','hr','reader',True),LegacyAccount('b','key-1','it','editor',True)])
        self.assertEqual(len(plan),1)
        self.assertEqual(plan[0]['legacy_ids'],['a','b'])
        self.assertTrue(plan[0]['requires_human_approval'])
    def test_merge_rejects_ambiguous_missing_identity(self):
        with self.assertRaises(MigrationConflict): plan_merges([LegacyAccount('a','','hr','reader',True)])
    def test_lifecycle_deactivate(self):
        lifecycle=AccountLifecycle(self.db)
        event=IdentityChange('u1',False,date(2026,12,1),'approved-hr-adapter','event-01')
        self.assertEqual(lifecycle.apply(event,date(2026,12,7)),'applied')
        self.assertEqual(lifecycle.apply(event,date(2026,12,7)),'already_processed')
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal(),'r1','surgery')
    def test_lifecycle_no_future_event_application(self):
        lifecycle=AccountLifecycle(self.db)
        event=IdentityChange('u1',False,date(2027,1,1),'approved-hr-adapter','event-02')
        self.assertEqual(lifecycle.apply(event,date(2026,12,7)),'not_yet_effective')
        self.assertIsNotNone(self.s.get_record(self.principal(),'r1','surgery'))
    def test_lifecycle_older_event_cannot_override_newer_status(self):
        lifecycle=AccountLifecycle(self.db)
        current=IdentityChange('u1',False,date(2026,12,5),'approved-hr-adapter','event-new')
        previous=IdentityChange('u1',True,date(2026,11,10),'approved-hr-adapter','event-old')
        self.assertEqual(lifecycle.apply(current,date(2026,12,7)),'applied')
        self.assertEqual(lifecycle.apply(previous,date(2026,12,7)),'stale_or_ambiguous_event')
        with self.assertRaises(AccessDenied): self.s.get_record(self.principal(),'r1','surgery')

    def test_lifecycle_untrusted_source(self):
        event=IdentityChange('u1',False,date(2026,12,1),'client-form','event-03')
        with self.assertRaises(PermissionError): AccountLifecycle(self.db).apply(event,date(2026,12,7))
    def test_review_flags_missing_authz(self):
        self.assertEqual(review_source('if is_authenticated(user): return data')[0]['rule'],'AUTH_WITHOUT_DEPARTMENT_AUTHZ')
    def test_release_requires_approval_and_scan(self):
        result=release_decision({'unit_tests':True,'authorization_negative_tests':True,'static_analysis':True})
        self.assertFalse(result['approved'])
        self.assertIn('security_scan',result['missing_or_failed'])
    def test_operations_route(self):
        self.assertEqual(triage({'kind':'identity_sync_failed'})['queue'],'identity-operations')

if __name__=='__main__': unittest.main()
