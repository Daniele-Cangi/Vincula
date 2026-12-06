# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""SQL-only contracts; quota sentinels do not qualify real process/disk cleanup."""
from contextlib import closing
from copy import deepcopy
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

import copy_io_state as io
import core_service
import large_copy_state as metadata
import resource_policy
import transfer_state as files
import test_large_copy_state as fixtures


class CopyIOStateTests(unittest.TestCase):
    def setUp(self):
        self.base = fixtures.LargeCopyStateTests('runTest');self.base.setUp();self.addCleanup(self.base.doCleanups)
        self.db,self.now,self.generation,self.state = self.base.db,self.base.now,self.base.generation,self.base.state_id
        self.db.executescript(io.SCHEMA);self.db.execute('BEGIN IMMEDIATE')
        self.capability = {'version':1,'helpers_sha256':'a'*64}
        io.worker_seen(self.db,self.generation,self.capability,expected_state_id=self.state,now=self.now)
        io.set_policy(self.db,dict(io.DEFAULT_POLICY,enabled=True));self.base.enable()

    def controller(self,ready=False,mode='full'):
        # Each fixture is an independent immutable transfer/controller.
        self.base.transfer = str(uuid4())
        import large_transfer_plans as plans
        self.base.manifest = plans.make_manifest(self.base.transfer,self.base.authority,self.base.manifest['request'],self.state if self.base.manifest['request']['source']['node_id']==self.base.authority else str(uuid4()),self.state if self.base.manifest['request']['destination']['node_id']==self.base.authority else str(uuid4()),self.now)
        value = self.base.enroll(mode=mode)
        if ready:
            for side in io.SIDES:self.base.confirm(value,self.base.proposal(value,side))
            value = metadata.status(self.db,value['controller_id'],self.now)
        row = metadata._row(self.db,value['controller_id'])
        context = dict(version=1,profile_sha256='b'*64,catalog_sha256='c'*64,provider_sha256='d'*64,helpers_sha256='a'*64,endpoints={})
        for side in io.SIDES:
            proposal = metadata._proposal(row,side)
            preview = dict(version=1,manifest=value['manifest'],proposal=proposal,local_node_id=value['manifest']['request'][side]['node_id'],request_sha256='e'*64,expected_binding_revision=0)
            binding = dict(revision=1,token=proposal['proposal_sha256'],intent_sha256=io.digest(preview),preview=preview)
            context['endpoints'][side] = dict(node_id=preview['local_node_id'],endpoint_id=proposal['endpoint_id'],state_id=proposal['endpoint_state_id'],epoch=proposal['expected_endpoint_epoch'],proposal_sha256=proposal['proposal_sha256'],expected_binding_revision=0,binding=binding if ready else None)
        return value,context

    def enqueue(self,value,context,purpose='enrollment',key=None):
        key = key or str(uuid4())
        io.enqueue_run(self.db,key,value['controller_id'],purpose,expected_controller_epoch=value['controller_epoch'],expected_authority_state_id=self.state,expected_intent_sha256=value['intent_sha256'],runtime_context=context,now=self.now)
        return key

    def start(self,copy=False):
        value,context=self.controller(copy);key=self.enqueue(value,context,'copy' if copy else 'enrollment')
        claim=io.claim_io(self.db,key,self.generation,io.digest(context),self.now);ticket=io.launch_ticket(claim)
        io.authorize_launch(self.db,ticket,self.now)
        return key,value,context,ticket

    def descriptor(self,key,context,sequence=1,side='source',operation='status',cls='observe',namespace='large-files',extra=None,body=None,queue=None):
        definition=io.details(self.db,key)['definition'];endpoint=context['endpoints'][side]
        request=dict(action=namespace,protocol_version=2 if namespace=='large-files' else 1,operation=operation)
        if namespace=='large-files':request.update(request_id=endpoint['endpoint_id'],expected_state_id=endpoint['state_id'])
        elif operation!='prepare':request['endpoint_id']=endpoint['endpoint_id']
        request.update(extra or {})
        return dict(version=1,run_id=key,sequence=sequence,**{'class':cls},authority_node_id=self.base.authority,authority_state_id=self.state,controller_id=definition['controller_id'],controller_epoch=definition['controller_epoch'],manifest_sha256=definition['manifest_sha256'],intent_sha256=definition['intent_sha256'],peer_node_id=endpoint['node_id'],peer_state_id=endpoint['state_id'],request=request,request_sha256=io.digest(request),body=body,queue=queue)

    def stop(self,key):
        row=io.details(self.db,key)['definition']
        return io.request_run_stop(self.db,key,expected_controller_epoch=row['controller_epoch'],expected_authority_state_id=self.state,now=self.now)

    def receipt(self,ticket,proof='guardian-tree-quiescent'):
        return dict(ticket['claim'],kind='copy-io-cleanup',protocol_version=1,intent_sha256=ticket['intent_sha256'],proof=proof)

    def evidence(self,key,ticket,called=False):
        row=io.details(self.db,key);context=row['definition']['runtime_context'];endpoints=None;relay=None
        if called:
            endpoints={}
            for side in io.SIDES:
                endpoint=context['endpoints'][side];binding=io._current_binding(self.db,row,side)
                endpoints[side]={k:endpoint[k] for k in ('node_id','endpoint_id','state_id','proposal_sha256')}
                endpoints[side].update(epoch=binding['endpoint_epoch'],token=binding['token'],revision=binding['revision'],proof='endpoint-quiescent')
            if row['definition']['purpose']=='copy':relay=dict(run_id=key,context_sha256=io.digest(context),proof='relay-quiescent')
        return dict(version=1,kind='copy-io-reconciliation',claim=ticket['claim'],intent_sha256=ticket['intent_sha256'],calls_sha256=io.calls_sha256(self.db,key),endpoints=endpoints,relay=relay)

    def test_policy_closed_optin_and_cas(self):
        old=io.digest(io.policy(self.db));document=dict(io.DEFAULT_POLICY,max_active_controllers=2)
        io.set_policy(self.db,document,old)
        with self.assertRaises(ValueError):io.set_policy(self.db,document,old)
        for change in ({'enabled':1},{'version':True},{'max_active_controllers':0},{'max_active_controllers':5},{'extra':True}):
            with self.subTest(change=change),self.assertRaises(ValueError):io.set_policy(self.db,dict(document,**change))
        io.set_policy(self.db,io.DEFAULT_POLICY);value,context=self.controller()
        with self.assertRaises(ValueError):self.enqueue(value,context)

    def test_transaction_rollback_is_caller_owned(self):
        self.db.execute('SAVEPOINT owned');value,context=self.controller();key=self.enqueue(value,context)
        self.db.execute('ROLLBACK TO owned');self.db.execute('RELEASE owned')
        with self.assertRaises(ValueError):io.details(self.db,key)
        self.db.rollback()
        with self.assertRaises(ValueError):io.policy(self.db)

    def test_enrollment_no_ack_copy_requires_two_ack_and_active_context(self):
        value,context=self.controller();key=self.enqueue(value,context)
        self.assertEqual(io.status(self.db,key)['purpose'],'enrollment')
        self.assertIsNone(metadata._row(self.db,value['controller_id'])['runtime_run_id'])
        other,other_context=self.controller()
        with self.assertRaises(ValueError):self.enqueue(other,other_context,'copy')
        ready,ready_context=self.controller(True);copy_key=self.enqueue(ready,ready_context,'copy')
        self.assertEqual(metadata._row(self.db,ready['controller_id'])['runtime_run_id'],copy_key)

    def test_run_replay_and_one_unreconciled_are_immutable(self):
        value,context=self.controller();key=self.enqueue(value,context)
        self.assertEqual(self.enqueue(value,context,key=key),key)
        with self.assertRaises(ValueError):self.enqueue(value,context)
        changed=deepcopy(context);changed['provider_sha256']='f'*64
        with self.assertRaises(ValueError):self.enqueue(value,changed,key=key)
        with self.assertRaises(ValueError):self.enqueue(value,context,'recovery')

    def replacement_worker(self):
        generation = str(uuid4())
        resource_policy.worker_start(self.db, generation, "linux", now=self.now)
        io.worker_seen(self.db, generation, self.capability, expected_state_id=self.state, now=self.now)
        return generation

    def test_unlaunched_copy_can_requeue_across_restarts_without_reusing_the_old_ticket(self):
        value, context = self.controller(ready=True)
        key = self.enqueue(value, context, "copy")
        original = io.launch_ticket(io.claim_io(self.db, key, self.generation, io.digest(context), self.now))
        with self.assertRaises(ValueError):
            io.recover_reservation(self.db, original, self.generation, self.now)
        self.assertTrue(io.recover_reservation(self.db, original, self.replacement_worker(), self.now))
        self.assertEqual(io.status(self.db, key)["phase"], "queued")
        self.assertFalse(io.status(self.db, key)["local_slot_held"])
        self.assertEqual(self.enqueue(value, context, "copy", key), key)
        successor = self.replacement_worker()
        io.set_policy(self.db, io.DEFAULT_POLICY)
        with self.assertRaises(ValueError):
            io.claim_io(self.db, key, successor, io.digest(context), self.now)
        io.set_policy(self.db, dict(io.DEFAULT_POLICY, enabled=True))
        self.db.execute("UPDATE policy SET mode='ask'")
        with self.assertRaises(ValueError):
            io.claim_io(self.db, key, successor, io.digest(context), self.now)
        self.db.execute("UPDATE policy SET mode='full'")
        replacement = io.launch_ticket(io.claim_io(self.db, key, successor, io.digest(context), self.now))
        self.assertNotEqual(replacement, original)
        with self.assertRaises(ValueError):
            io.authorize_launch(self.db, original, self.now)
        self.assertEqual(io.authorize_launch(self.db, replacement, self.now), replacement)
        self.assertFalse(io.recover_reservation(self.db, replacement, self.replacement_worker(), self.now))

    def test_stop_of_abandoned_reservation_reconciles_without_launching(self):
        value, context = self.controller()
        key = self.enqueue(value, context)
        ticket = io.launch_ticket(io.claim_io(self.db, key, self.generation, io.digest(context), self.now))
        self.stop(key)
        self.assertTrue(io.recover_reservation(self.db, ticket, self.replacement_worker(), self.now))
        result = io.status(self.db, key)
        self.assertEqual(result["outcome"], "cancelled")
        self.assertTrue(result["reconciled"])
        self.assertFalse(result["local_slot_held"])
        self.assertFalse(io.calls(self.db, key))
        controller_id = value["controller_id"]
        row = metadata._row(self.db, controller_id)
        metadata.confirm_cleanup(self.db, controller_id, {
            "controller_id": controller_id, "controller_epoch": row["epoch"],
            "previous_controller_epoch": row["stopped_from_epoch"], "worker_generation": row["worker_generation"],
            "runtime_run_id": None}, expected_controller_epoch=row["epoch"], expected_authority_state_id=self.state)
        self.assertEqual(core_service.copy_io_busy(self.db), 0)

    def test_checkpoint_recovery_rejects_an_unresolved_endpoint_write(self):
        key, _, context, ticket = self.start(copy=True)
        endpoint = context["endpoints"]["destination"]
        descriptor = self.descriptor(key, context, side="destination", operation="reserve", cls="data", extra={
            "epoch": endpoint["epoch"], "binding_token": endpoint["binding"]["token"],
            "binding_revision": endpoint["binding"]["revision"]})
        io.begin_call(self.db, ticket, 1, descriptor, self.now)
        successor = self.replacement_worker()
        with self.assertRaisesRegex(ValueError, "requires acknowledged calls"):
            io.recover_reservation(self.db, ticket, successor, self.now, cleanup=self.receipt(ticket))
        status = io.status(self.db, key)
        self.assertTrue(status["local_slot_held"])
        self.assertEqual(status["unresolved_calls"], 1)

    def test_checkpoint_recovery_rejects_an_observed_destination_commit(self):
        key, _, context, ticket = self.start(copy=True)
        handle = io.begin_call(self.db, ticket, 1, self.descriptor(key, context, side="destination"), self.now)
        io.record_call_result(self.db, handle, result_kind="ack", result={
            "id": context["endpoints"]["destination"]["endpoint_id"], "job": {"id": str(uuid4())}}, now=self.now)
        successor = self.replacement_worker()
        with self.assertRaisesRegex(ValueError, "destination with a commit attempt"):
            io.recover_reservation(self.db, ticket, successor, self.now, cleanup=self.receipt(ticket))
        self.assertTrue(io.status(self.db, key)["local_slot_held"])

    def test_correlated_commit_observation_cannot_substitute_another_file_job(self):
        key, _, context, _ = self.start(copy=True)
        endpoint = context["endpoints"]["destination"]
        descriptor = self.descriptor(key, context, side="destination", operation="queue", cls="data", extra={
            "epoch": endpoint["epoch"], "binding_token": endpoint["binding"]["token"],
            "binding_revision": endpoint["binding"]["revision"], "commit_run_id": key})
        request = descriptor["request"]
        expected = io.commit_request_job(key, request)
        confirmed = {"id": endpoint["endpoint_id"], "epoch": endpoint["epoch"],
                     "job": {"id": expected, "kind": "commit"}}
        self.assertEqual(io.observed_commit_job(key, descriptor, confirmed), expected)
        other = dict(confirmed, job={"id": str(uuid4()), "kind": "commit"})
        with self.assertRaisesRegex(ValueError, "does not confirm the derived original commit"):
            io.observed_commit_job(key, descriptor, other)

    def test_legacy_queue_reply_needs_the_first_original_job_observation(self):
        key, _, context, ticket = self.start(copy=True)
        endpoint = context["endpoints"]["destination"]
        initial = self.descriptor(key, context, side="destination")
        status = {"id": endpoint["endpoint_id"], "epoch": endpoint["epoch"]}
        baseline = io.begin_call(self.db, ticket, 1, initial, self.now)
        io.record_call_result(self.db, baseline, result_kind="ack", result=dict(status, job=None), now=self.now)
        queue = self.descriptor(key, context, sequence=2, side="destination", operation="queue", cls="data",
                                queue={"kind": "commit", "previous_job_id": None}, extra={
                                    "epoch": endpoint["epoch"], "binding_token": endpoint["binding"]["token"],
                                    "binding_revision": endpoint["binding"]["revision"]})
        acknowledged = io.begin_call(self.db, ticket, 2, queue, self.now)
        io.record_call_result(self.db, acknowledged, result_kind="ack", result=status, now=self.now)
        row = io.details(self.db, key)
        with self.assertRaisesRegex(ValueError, "cannot identify the original commit job"):
            io._copy_checkpoint(self.db, row)
        observation = self.descriptor(key, context, sequence=3, side="destination")
        confirmed = io.begin_call(self.db, ticket, 3, observation, self.now)
        job_id = str(uuid4())
        io.record_call_result(self.db, confirmed, result_kind="ack",
                              result=dict(status, job={"id": job_id, "kind": "commit"}), now=self.now)
        self.assertTrue(io.recover_reservation(self.db, ticket, self.replacement_worker(), self.now,
                                               cleanup=self.receipt(ticket)))
        self.assertEqual(io.resumed_copy(self.db, io.details(self.db, key)).commit_job_id, job_id)

    def test_cpu_claim_and_remote_quota_never_released_by_io(self):
        cpu=str(uuid4());requirements=dict(cpu_millis=1,memory_bytes=0,gpus=[])
        self.db.execute('INSERT INTO resource_claims VALUES(?,?,?,?,?,?,NULL,?)',(cpu,self.generation,io.canonical(requirements),0,0,self.now,str(uuid4())))
        before=tuple(self.db.execute('SELECT * FROM resource_claims').fetchone())
        key,_,_,ticket=self.start();io.finish_local(self.db,self.receipt(ticket),'completed',self.now)
        self.assertFalse(io.status(self.db,key)['local_slot_held'])
        self.assertEqual(tuple(self.db.execute('SELECT * FROM resource_claims').fetchone()),before)
        self.assertEqual(self.db.execute('SELECT held FROM quota_sentinel').fetchone()[0],4096)

    def test_released_slot_keeps_unknown_remote_and_blocks_same_controller(self):
        key,value,context,ticket=self.start();handle=io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now)
        io.record_call_result(self.db,handle,result_kind='unknown',result={'transport':'lost'},now=self.now)
        io.finish_local(self.db,self.receipt(ticket),'unconfirmed',self.now)
        with self.assertRaises(ValueError):self.enqueue(value,context)
        other,other_context=self.controller();second=self.enqueue(other,other_context)
        io.claim_io(self.db,second,self.generation,io.digest(other_context),self.now)
        self.assertFalse(io.status(self.db,key)['reconciled'])
        with self.assertRaises(ValueError):io.guard_run(self.db,ticket,self.now,control=True)

    def test_current_feature_worker_freshness_and_immutable_capability(self):
        with self.assertRaises(ValueError):io.worker_seen(self.db,str(uuid4()),self.capability,expected_state_id=self.state,now=self.now)
        with self.assertRaises(ValueError):io.worker_seen(self.db,self.generation,dict(self.capability,helpers_sha256='f'*64),expected_state_id=self.state,now=self.now)
        value,context=self.controller();key=self.enqueue(value,context)
        with self.assertRaises(ValueError):io.claim_io(self.db,key,self.generation,io.digest(context),self.now+6)
        resource_policy.worker_stopped(self.db,self.generation,now=self.now)
        with self.assertRaises(ValueError):io.claim_io(self.db,key,self.generation,io.digest(context),self.now)

    def test_full_to_ask_and_disable_fence_data_not_control(self):
        key,_,context,ticket=self.start(True);self.db.execute("UPDATE policy SET mode='ask'")
        with self.assertRaises(ValueError):io.guard_run(self.db,ticket,self.now)
        io.guard_run(self.db,ticket,self.now+100,control=True)
        self.db.execute("UPDATE policy SET mode='full'");metadata.set_policy(self.db,metadata.DEFAULT_POLICY)
        with self.assertRaises(ValueError):io.guard_run(self.db,ticket,self.now)
        self.assertIsInstance(io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now+99999),dict)

    def test_exact_manual_ask_consent_is_preserved(self):
        self.db.execute("UPDATE policy SET mode='ask'");value,context=self.controller(mode='ask')
        with self.assertRaises(ValueError):self.enqueue(value,context)
        metadata.decide(self.db,value['controller_id'],True,value['intent_sha256'],expected_controller_epoch=1,expected_authority_state_id=self.state,now=self.now)
        key=self.enqueue(value,context);self.assertEqual(io.details(self.db,key)['definition']['intent_sha256'],value['intent_sha256'])

    def test_history_reset_denies_adoption_but_emergency_fences(self):
        key,_,_,ticket=self.start();self.db.execute('UPDATE resource_identity SET state_id=?',(str(uuid4()),))
        for control in (False,True):
            with self.assertRaises(ValueError):io.guard_run(self.db,ticket,self.now,control=control)
        self.assertEqual(io.emergency_stop(self.db,ticket['claim']['controller_id'],self.now)[0]['phase'],'stopping')
        self.assertTrue(io.status(self.db,key)['local_slot_held'])

    def test_queued_stop_blocks_late_claim_and_preserves_stop_epoch_on_retry(self):
        value,context=self.controller(True);key=self.enqueue(value,context,'copy');self.stop(key)
        self.assertTrue(io.status(self.db,key)['reconciled']);self.assertIsNone(metadata._row(self.db,value['controller_id'])['runtime_run_id'])
        with self.assertRaises(ValueError):io.claim_io(self.db,key,self.generation,io.digest(context),self.now)
        epoch=metadata._row(self.db,value['controller_id'])['epoch'];self.stop(key)
        self.assertEqual(metadata._row(self.db,value['controller_id'])['epoch'],epoch)

    def test_full_ticket_scope_and_launch_cas_never_reuses_attempt(self):
        value,context=self.controller();key=self.enqueue(value,context);claim=io.claim_io(self.db,key,self.generation,io.digest(context),self.now);ticket=io.launch_ticket(claim)
        self.assertEqual(ticket['intent_sha256'],io.digest(dict(version=1,kind='copy-io-launch',claim=claim)))
        bad=deepcopy(ticket);bad['claim']['cleanup_nonce']=str(uuid4())
        with self.assertRaises(ValueError):io.authorize_launch(self.db,bad,self.now)
        io.authorize_launch(self.db,ticket,self.now)
        with self.assertRaises(ValueError):io.authorize_launch(self.db,ticket,self.now)
        with self.assertRaises(ValueError):io.launch_ticket(dict(claim,controller_epoch=True))

    def test_complete_descriptor_wal_and_one_inflight_no_implicit_resend(self):
        key,_,context,ticket=self.start();descriptor=self.descriptor(key,context);handle=io.begin_call(self.db,ticket,1,descriptor,self.now)
        self.assertEqual(io.calls(self.db,key)[0]['descriptor'],descriptor)
        next_descriptor = self.descriptor(key,context,sequence=2)
        with self.assertRaises(ValueError):io.begin_call(self.db,ticket,2,next_descriptor,self.now)
        with self.assertRaises(ValueError):io.begin_call(self.db,ticket,1,descriptor,self.now)
        io.record_call_result(self.db,handle,result_kind='ack',result={'job':None},now=self.now)
        self.assertEqual(io.begin_call(self.db,ticket,2,self.descriptor(key,context,sequence=2),self.now)['sequence'],2)
        with self.assertRaises(ValueError):io.record_call_result(self.db,handle,result_kind='ack',result={'different':True},now=self.now)

    def test_stop_after_wal_blocks_syscall_but_preserves_actual_late_result(self):
        key,value,context,ticket=self.start();proposal=metadata._proposal(metadata._row(self.db,value['controller_id']),'source')
        descriptor=self.descriptor(key,context,namespace='copy-binding',operation='prepare',cls='enrollment',extra=dict(manifest=value['manifest'],proposal=proposal,expected_binding_revision=0))
        handle=io.begin_call(self.db,ticket,1,descriptor,self.now);self.stop(key)
        with self.assertRaises(ValueError):io.guard_call(self.db,ticket,handle,self.now)
        io.record_call_result(self.db,handle,result_kind='unknown',result={'transport':'locally-drained'},now=self.now)
        second=io.begin_call(self.db,ticket,2,self.descriptor(key,context,sequence=2),self.now)
        self.assertEqual(io.guard_call(self.db,ticket,second,self.now)['class'],'observe')
        saved=io.record_call_result(self.db,second,result_kind='ack',result={'job':{'id':str(uuid4()),'exit_code':23}},now=self.now)
        self.assertEqual(io.calls(self.db,key)[1]['results'][0]['sha256'],saved['sha256'])

    def test_known_error_is_not_no_effect_proof(self):
        key,_,context,ticket=self.start();handle=io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now)
        io.record_call_result(self.db,handle,result_kind='known_error',result={'error':'partial SQL/FS effect'},now=self.now)
        with self.assertRaises(ValueError):io.guard_run(self.db,ticket,self.now)
        self.assertEqual(io.calls(self.db,key)[0]['results'][0]['result']['kind'],'known_error')

    def test_append_only_prepared_active_control_revisions_never_adopt_successor(self):
        key,value,context,ticket=self.start();proposal=metadata._proposal(metadata._row(self.db,value['controller_id']),'source')
        preview=dict(version=1,manifest=value['manifest'],proposal=proposal,local_node_id=self.base.source,request_sha256='e'*64,expected_binding_revision=0)
        prepared=dict(version=1,phase='prepared',endpoint_id=proposal['endpoint_id'],state_id=proposal['endpoint_state_id'],endpoint_epoch=proposal['expected_endpoint_epoch'],revision=0,token=None,intent_sha256=io.digest(preview),preview=preview)
        original=io.digest(context);io.observe_binding(self.db,ticket,'source',prepared,now=self.now)
        active=dict(prepared,phase='active',revision=1,token=proposal['proposal_sha256']);io.observe_binding(self.db,ticket,'source',active,now=self.now)
        self.stop(key);fenced=dict(active,phase='stopped',revision=2,endpoint_epoch=prepared['endpoint_epoch']+1)
        io.observe_binding(self.db,ticket,'source',fenced,control=True,now=self.now+99)
        with self.assertRaises(ValueError):io.observe_binding(self.db,ticket,'source',dict(fenced,revision=3,token='f'*64),control=True,now=self.now)
        self.assertEqual(io.digest(io.details(self.db,key)['definition']['runtime_context']),original)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM copy_io_bindings').fetchone()[0],3)

    def test_descriptor_rejects_wrong_history_peer_types_extra_fields_and_payload(self):
        key,_,context,ticket=self.start();descriptor=self.descriptor(key,context)
        for change in ({'peer_node_id':str(uuid4())},{'peer_state_id':str(uuid4())},{'sequence':True},{'controller_epoch':True},{'body':{'payload':'forbidden'}},{'argv':['shell']}):
            with self.subTest(change=change),self.assertRaises(ValueError):io.begin_call(self.db,ticket,1,dict(descriptor,**change),self.now)
        self.assertEqual(io.calls(self.db,key),[])

    def test_zero_launch_requires_original_executor_drain_and_full_pins(self):
        value,context=self.controller();key=self.enqueue(value,context);ticket=io.launch_ticket(io.claim_io(self.db,key,self.generation,io.digest(context),self.now))
        undrained_receipt = self.receipt(ticket)
        with self.assertRaises(ValueError):io.finish_local(self.db,undrained_receipt,'cancelled',self.now)
        receipt=self.receipt(ticket,'executor-drained-never-launched')
        for change in ({'cleanup_nonce':str(uuid4())},{'intent_sha256':'f'*64},{'controller_epoch':True},{'proof':True},{'protocol_version':True}):
            with self.subTest(change=change),self.assertRaises(ValueError):io.finish_local(self.db,dict(receipt,**change),'cancelled',self.now)
        io.finish_local(self.db,receipt,'cancelled',self.now);self.assertFalse(io.status(self.db,key)['local_slot_held']);self.assertFalse(io.status(self.db,key)['reconciled'])
        io.reconcile_run(self.db,key,self.evidence(key,ticket),self.now);self.assertTrue(io.status(self.db,key)['reconciled'])

    def test_reconcile_requires_scoped_original_remote_and_relay_proofs(self):
        key,_,context,ticket=self.start(True);handle=io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now)
        io.record_call_result(self.db,handle,result_kind='unknown',result={'transport':'lost'},now=self.now);io.finish_local(self.db,self.receipt(ticket),'unconfirmed',self.now)
        evidence=self.evidence(key,ticket,True)
        for change in ({'calls_sha256':'f'*64},{'endpoints':True},{'relay':True}):
            with self.subTest(change=change),self.assertRaises(ValueError):io.reconcile_run(self.db,key,dict(evidence,**change),self.now)
        wrong=deepcopy(evidence);wrong['endpoints']['source']['token']='f'*64
        with self.assertRaises(ValueError):io.reconcile_run(self.db,key,wrong,self.now)
        io.reconcile_run(self.db,key,evidence,self.now);self.assertTrue(io.status(self.db,key)['reconciled'])
        self.assertIsNone(metadata._row(self.db,ticket['claim']['controller_id'])['runtime_run_id'])
        self.assertEqual(self.db.execute('SELECT held FROM quota_sentinel').fetchone()[0],4096)

    def test_original_header_and_block_reference_are_durable_without_payload(self):
        key,value,context,ticket=self.start(True);handle=io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now)
        import large_transfer_plans as plans
        header=dict(version=2,export_id=value['manifest']['plan']['source_id'],request_sha256='a'*64,size=16,sha256='b'*64,block_size=plans.BLOCK_SIZE,block_count=1,blocks_sha256='c'*64)
        io.record_call_result(self.db,handle,result_kind='ack',result=dict(header=header,request_sha256='a'*64,job=None),now=self.now)
        binding=context['endpoints']['source']['binding'];extra=dict(epoch=context['endpoints']['source']['epoch'],binding_token=binding['token'],binding_revision=1,index=0)
        body=dict(export_id=header['export_id'],export_request_sha256=header['request_sha256'],header=header,block=dict(index=0,size=16,sha256='b'*64))
        io.begin_call(self.db,ticket,2,self.descriptor(key,context,sequence=2,operation='block-read',cls='data',extra=extra,body=body),self.now)
        self.assertEqual(io.calls(self.db,key)[1]['descriptor']['body'],body);self.assertLess(len(io.canonical(io.calls(self.db,key))),16384)

    def test_queue_wal_captures_kind_and_original_authenticated_job_baseline(self):
        key,_,context,ticket=self.start(True);handle=io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now);job=str(uuid4())
        io.record_call_result(self.db,handle,result_kind='ack',result={'job':{'id':job}},now=self.now)
        binding=context['endpoints']['source']['binding'];extra=dict(epoch=context['endpoints']['source']['epoch'],binding_token=binding['token'],binding_revision=1)
        descriptor=self.descriptor(key,context,sequence=2,operation='queue',cls='data',extra=extra,queue=dict(kind='prepare',previous_job_id=job))
        wrong=deepcopy(descriptor);wrong['queue']['previous_job_id']=None
        with self.assertRaises(ValueError):io.begin_call(self.db,ticket,2,wrong,self.now)
        io.begin_call(self.db,ticket,2,descriptor,self.now)
        self.assertEqual(io.calls(self.db,key)[1]['descriptor']['queue']['previous_job_id'],job)

    def test_results_are_bounded_and_invalid_header_does_not_mutate_checkpoint(self):
        key,_,context,ticket=self.start();handle=io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now)
        for kind,result in (('verified',True),('ack',{'raw':'x'*io.MAX_JSON}),('ack',{'header':{}})):
            with self.subTest(kind=kind),self.assertRaises(ValueError):io.record_call_result(self.db,handle,result_kind=kind,result=result,now=self.now)
        self.assertEqual(io.calls(self.db,key)[0]['results'],[])

    def test_two_connections_real_immediate_lock_and_policy_cas(self):
        with TemporaryDirectory(prefix='copy-io-sql-only-') as directory, closing(sqlite3.connect(directory+'/ledger.sqlite',timeout=.05)) as a, closing(sqlite3.connect(directory+'/ledger.sqlite',timeout=.05)) as b:
            self.db.commit();self.db.backup(a)
            a.execute('BEGIN IMMEDIATE');old=io.digest(io.policy(a));io.set_policy(a,dict(io.DEFAULT_POLICY,enabled=True,max_active_controllers=2),old)
            with self.assertRaises(sqlite3.OperationalError):b.execute('BEGIN IMMEDIATE')
            a.commit();b.execute('BEGIN IMMEDIATE')
            with self.assertRaises(ValueError):io.set_policy(b,io.DEFAULT_POLICY,old)
            b.rollback()


    def test_capacity_one_is_held_until_original_receipt_not_worker_ttl(self):
        first,_,_,ticket=self.start();other,context=self.controller();second=self.enqueue(other,context)
        with self.assertRaises(ValueError):io.claim_io(self.db,second,self.generation,io.digest(context),self.now)
        self.assertEqual(io.info(self.db,self.now+100)['held_slots'],1)
        io.finish_local(self.db,self.receipt(ticket),'completed',self.now)
        io.claim_io(self.db,second,self.generation,io.digest(context),self.now)
        self.assertFalse(io.status(self.db,first)['reconciled'])

    def test_new_worker_cannot_rewrite_sticky_copy_binding_generation(self):
        value,context=self.controller(True);original=metadata._row(self.db,value['controller_id'])['worker_generation']
        newer=str(uuid4());resource_policy.worker_start(self.db,newer,'linux',now=self.now)
        io.worker_seen(self.db,newer,self.capability,expected_state_id=self.state,now=self.now)
        with self.assertRaises(ValueError):self.enqueue(value,context,'copy')
        self.assertEqual(metadata._row(self.db,value['controller_id'])['worker_generation'],original)

    def test_local_grant_revocation_fences_data_but_preserves_control(self):
        self.db.executescript(files.SCHEMA+'CREATE TABLE file_roots(alias TEXT PRIMARY KEY,directory TEXT,writable INTEGER);')
        self.db.execute('BEGIN IMMEDIATE');files.set_policy(self.db,dict(files.DEFAULT_POLICY,enabled=True))
        self.base.manifest['request']['source']['node_id']=self.base.authority;self.base.epochs['source']=1
        value,context=self.controller();import large_transfer_plans as plans
        spec=plans.endpoint_spec(value['manifest'],'export')
        grant=dict(directory='/synthetic/granted',writable=False)
        self.db.execute('INSERT INTO file_roots VALUES(?,?,?)',('data',grant['directory'],0))
        endpoint=files.request(self.db,spec,grant,dict(dev=1,ino=2,size=1,mtime_ns=0,ctime_ns=0),[],'full',self.now)
        context['endpoints']['source']['epoch']=endpoint['epoch']
        # The metadata intent epoch was captured independently and must match.
        self.assertEqual(metadata._proposal(metadata._row(self.db,value['controller_id']),'source')['expected_endpoint_epoch'],endpoint['epoch'])
        key=self.enqueue(value,context);ticket=io.launch_ticket(io.claim_io(self.db,key,self.generation,io.digest(context),self.now))
        io.authorize_launch(self.db,ticket,self.now);self.db.execute('DELETE FROM file_roots')
        with self.assertRaises(ValueError):io.guard_run(self.db,ticket,self.now)
        io.guard_run(self.db,ticket,self.now,control=True)

    def test_one_unreconciled_run_is_enforced_between_real_connections(self):
        value,context=self.controller();self.db.commit()
        with TemporaryDirectory(prefix='copy-io-two-connections-') as directory, closing(sqlite3.connect(directory+'/state.sqlite',timeout=.05)) as a, closing(sqlite3.connect(directory+'/state.sqlite',timeout=.05)) as b:
            self.db.backup(a)
            options=dict(expected_controller_epoch=1,expected_authority_state_id=self.state,expected_intent_sha256=value['intent_sha256'],runtime_context=context,now=self.now)
            a.execute('BEGIN IMMEDIATE');io.enqueue_run(a,str(uuid4()),value['controller_id'],'enrollment',**options);a.commit()
            b.execute('BEGIN IMMEDIATE')
            with self.assertRaises(ValueError):io.enqueue_run(b,str(uuid4()),value['controller_id'],'enrollment',**options)
            self.assertEqual(b.execute('SELECT COUNT(*) FROM copy_io_runs').fetchone()[0],1);b.rollback()



    def test_waiting_wal_rechecks_new_binding_epoch_revision_and_phase_before_syscall(self):
        key,_,context,ticket=self.start(True)
        endpoint=context['endpoints']['source'];binding=endpoint['binding']
        extra=dict(epoch=endpoint['epoch'],binding_token=binding['token'],binding_revision=binding['revision'])
        descriptor=self.descriptor(key,context,operation='reserve',cls='data',extra=extra)
        handle=io.begin_call(self.db,ticket,1,descriptor,self.now)
        self.assertEqual(io.guard_call(self.db,ticket,handle,self.now),descriptor)
        stopped=dict(version=1,phase='stopped',endpoint_id=endpoint['endpoint_id'],state_id=endpoint['state_id'],
                     endpoint_epoch=endpoint['epoch']+1,revision=binding['revision']+1,token=binding['token'],
                     intent_sha256=binding['intent_sha256'],preview=binding['preview'])
        io.observe_binding(self.db,ticket,'source',stopped,control=True,now=self.now)
        # The controller itself has not been stopped; the observation alone
        # must invalidate the queued original request instead of updating it.
        self.assertEqual(metadata._row(self.db,ticket['claim']['controller_id'])['phase'],'enrolling')
        with self.assertRaises(ValueError):io.guard_call(self.db,ticket,handle,self.now)
        self.assertEqual(io.calls(self.db,key)[0]['descriptor'],descriptor)
        self.assertEqual(io.calls(self.db,key)[0]['phase'],'possibly_sent')

    def test_reconciliation_rejects_bool_epoch_and_revision_that_compare_equal_to_one(self):
        self.base.epochs=dict(source=1,destination=1)
        key,_,context,ticket=self.start(True)
        handle=io.begin_call(self.db,ticket,1,self.descriptor(key,context),self.now)
        io.record_call_result(self.db,handle,result_kind='ack',result={'job':None},now=self.now)
        io.finish_local(self.db,self.receipt(ticket),'completed',self.now)
        evidence=self.evidence(key,ticket,True)
        for side in io.SIDES:
            for field in ('epoch','revision'):
                wrong=deepcopy(evidence);self.assertEqual(wrong['endpoints'][side][field],1)
                wrong['endpoints'][side][field]=True
                with self.subTest(side=side,field=field),self.assertRaises(ValueError):
                    io.reconcile_run(self.db,key,wrong,self.now)
                self.assertFalse(io.status(self.db,key)['reconciled'])
                self.assertEqual(self.db.execute('SELECT COUNT(*) FROM copy_io_reconciliations').fetchone()[0],0)
        io.reconcile_run(self.db,key,evidence,self.now)
        self.assertTrue(io.status(self.db,key)['reconciled'])


    def pending_local_content(self):
        self.db.executescript(files.SCHEMA+'CREATE TABLE file_roots(alias TEXT PRIMARY KEY,directory TEXT,writable INTEGER);')
        self.db.execute('BEGIN IMMEDIATE');files.set_policy(self.db,dict(files.DEFAULT_POLICY,enabled=True,margin_bytes=0))
        files.worker_seen(self.db,self.generation,now=self.now)
        self.base.manifest['request']['destination']['node_id']=self.base.authority;self.base.epochs['destination']=1
        value,context=self.controller(True)
        import large_transfer_plans as plans
        source_digest='e'*64
        spec=plans.endpoint_spec(value['manifest'],'import',source_digest)
        grant=dict(directory='/synthetic/ask-incoming',writable=True)
        alias=spec['destination']['root'];self.db.execute('INSERT INTO file_roots VALUES(?,?,?)',(alias,grant['directory'],1))
        endpoint=files.request(self.db,spec,grant,None,[],'full',self.now)
        reserved=files.reserve(self.db,endpoint['id'],1,[dict(role='spool',id='sql-spool',free_bytes=files.MAX_FILE_BYTES),dict(role='target',id='sql-target',free_bytes=files.MAX_FILE_BYTES)],self.now)
        self.assertTrue(reserved['reserved'])
        binding=context['endpoints']['destination']['binding'];binding['preview']['request_sha256']=endpoint['request_sha256'];binding['intent_sha256']=io.digest(binding['preview'])
        self.db.execute("UPDATE policy SET mode='ask'")
        metadata.decide(self.db,value['controller_id'],True,value['intent_sha256'],expected_controller_epoch=1,expected_authority_state_id=self.state,now=self.now)
        files.decide(self.db,endpoint['id'],True,expected_sha256=endpoint['request_sha256'],now=self.now)
        key=self.enqueue(value,context,'copy');ticket=io.launch_ticket(io.claim_io(self.db,key,self.generation,io.digest(context),self.now));io.authorize_launch(self.db,ticket,self.now)
        # Commit the original data call before a new endpoint content decision
        # appears; a later guard must still refuse to send this saved request.
        descriptor=self.descriptor(key,context,side='destination',operation='reserve',cls='data',extra=dict(epoch=1,binding_token=binding['token'],binding_revision=1))
        handle=io.begin_call(self.db,ticket,1,descriptor,self.now)
        header=dict(version=2,export_id=value['manifest']['plan']['source_id'],request_sha256=source_digest,size=16,sha256='a'*64,block_size=plans.BLOCK_SIZE,block_count=1,blocks_sha256='b'*64)
        status=files.bind_manifest(self.db,endpoint['id'],header,'ask',self.now)
        self.assertEqual(status['approval_stage'],'content')
        return key,value,context,ticket,handle,status

    def test_poll_waits_for_real_colocated_ask_content_without_authorizing_data(self):
        key,_,context,ticket,handle,status=self.pending_local_content()
        self.assertEqual(io.guard_poll(self.db,ticket,self.now)['run_id'],key)
        for callback in (lambda:io.guard_run(self.db,ticket,self.now),lambda:io.guard_call(self.db,ticket,handle,self.now)):
            with self.assertRaisesRegex(ValueError,'approval'):callback()
        self.assertEqual(io.calls(self.db,key)[0]['phase'],'possibly_sent')
        self.assertEqual(io.status(self.db,key)['phase'],'running')
        files.decide(self.db,status['id'],True,expected_sha256=status['approval_sha256'],now=self.now)
        io.guard_poll(self.db,ticket,self.now);io.guard_run(self.db,ticket,self.now)
        self.assertEqual(io.guard_call(self.db,ticket,handle,self.now),io.calls(self.db,key)[0]['descriptor'])

    def test_poll_still_rejects_stop_policy_revocation_and_old_worker(self):
        key,value,_,ticket,_,_=self.pending_local_content()
        changes=(lambda:io.set_policy(self.db,io.DEFAULT_POLICY),
                 lambda:metadata.decide(self.db,value['controller_id'],False,value['intent_sha256'],expected_controller_epoch=1,expected_authority_state_id=self.state,now=self.now),
                 lambda:self.stop(key),lambda:resource_policy.worker_stopped(self.db,self.generation,now=self.now))
        for index,change in enumerate(changes):
            self.db.execute('SAVEPOINT gate')
            try:
                change()
                with self.subTest(gate=index),self.assertRaises(ValueError):io.guard_poll(self.db,ticket,self.now)
                self.assertTrue(io.status(self.db,key)['local_slot_held'])
            finally:
                self.db.execute('ROLLBACK TO gate');self.db.execute('RELEASE gate')
        self.assertEqual(io.guard_poll(self.db,ticket,self.now)['run_id'],key)

if __name__=='__main__':unittest.main()
