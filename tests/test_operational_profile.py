"""V3 removes only the isolated trial delta and preserves all restored data."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace as N
import unittest
from unittest.mock import patch
from remote import local_endpoints

path=Path(__file__).parents[1]/'tests/test_cometnet_trial_profile.py'
spec=importlib.util.spec_from_file_location('operational_trial_fixture',path)
fixture=importlib.util.module_from_spec(spec); spec.loader.exec_module(fixture)
policy=fixture.policy


class SourceIdentity(unittest.TestCase):
    def test_new_operational_source_uses_actual_ssh_user_and_selected_commit(self):
        with patch.object(policy,'state_commit',return_value='c'*40), \
             patch.dict(sys.modules,{'pwd':N(getpwuid=lambda uid:N(pw_name='new-replacement'))}):
            self.assertEqual(policy.source_identity('/home/new-replacement/streams-aio'),
                             ('new-replacement','c'*40))
        with patch.object(policy,'state_commit',return_value=None):
            self.assertEqual(policy.source_identity('/synthetic/legacy'),('test',policy.COMMIT))


class OperationalProfile(fixture.TrialProfile):
    # Inherited transaction/security tests continue checking old V1/V2 bytes.
    def production_runner(self, args):
        if args[:3]==['docker','compose','--env-file']:
            if args.count('-f')==2:
                return json.dumps(self.base).encode()
            desired=fixture.fixtures.effective(self.root,self.base,first_boot=True)
            if self.bad_candidate:
                desired['services']['comet']['environment']['DATABASE_URL']='corrupted'
            if self.resource_race: self.containers[-1]['Id']='f'*64
            return json.dumps(desired).encode()
        return self.runner(args)

    def promote(self):
        record=dict(schema=1,routing_mode='parallel_test',domain_target_address='192.0.2.29')
        with patch.object(policy,'deployment_record',return_value=record), \
             patch.object(policy,'deployment_scope',lambda root,home,state:(root,home)):
            return policy.promote_operational(self.root,self.home,self.state,self.model,self.production_runner,
                                              'parallel_test','192.0.2.29')

    def _homepage(self):
        source = self.root/'data/homepage/public/services.yaml'
        source.parent.mkdir(parents=True)
        raw = (b'- Group:\n  - App:\n      href: "http://192.0.2.41:081/path?q=192.0.2.41#x"  # link\n'
               b'      widget: {url: "http://192.0.2.41:88/"}\n  - Subgroup:\n'
               b'    - Another:\n        href: http://192.0.2.41/service\n'
               b'    - External:\n        href: http://192.0.2.42:90/\n')
        source.write_bytes(raw)
        source.chmod(0o644)
        (self.root/'config/service-resources.json').write_text(json.dumps({'configuration_files':[
            dict(path='data/homepage/public/services.yaml', sha256=policy.sha(raw))]}))
        service = dict(environment={'HOMEPAGE_ALLOWED_HOSTS':'192.0.2.41:3002,localhost:3002,external.test',
                                    'TZ':'Europe/Rome'},
                       volumes=[dict(type='bind', source=str(source.parent),
                                     target='/app/config', read_only=True)])
        self.base['services']['homepage'] = service
        self.model['services']['homepage'] = copy.deepcopy(service)
        self.state['npm_upstream_targets'] = dict(stack='192.0.2.71', infisical='192.0.2.72')
        self.save_state()
        def plan(root, state, model):
            context = {'mapping': {'192.0.2.41':'192.0.2.71', '192.0.2.42':'192.0.2.72'}}
            with patch.object(local_endpoints, 'topology', return_value=context):
                return local_endpoints.homepage_plan(root, state, model)
        original = self.production_runner
        def render(args):
            result = original(args)
            if args[:3] == ['docker','compose','--env-file'] and args.count('-f') == 3:
                import yaml
                overlay = Path(args[args.index('--profile')-1]).read_text()
                delta = yaml.safe_load('homepage:' + overlay.split('  homepage:', 1)[1])['homepage']
                expected = json.loads(result)
                item = expected['services']['homepage']
                item['environment'].update(delta['environment'])
                item['volumes'].extend(delta['volumes'])
                return json.dumps(expected).encode()
            return result
        self.production_runner = render
        plan_patch = patch.object(policy, 'homepage_plan', side_effect=plan)
        plan_patch.start()
        self.addCleanup(plan_patch.stop)
        return source, raw, self.root/policy.HOMEPAGE_SERVICES

    def test_dashboard_runtime_copy_keeps_source_and_survives_resume_and_key_rotation(self):
        source, raw, generated = self._homepage()
        self.assertTrue(self.promote()['applied'])
        self.assertEqual(source.read_bytes(), raw)
        self.assertEqual(generated.read_bytes(), raw.replace(b'192.0.2.41:081', b'192.0.2.71:081')
                         .replace(b'192.0.2.41/service', b'192.0.2.71/service'))
        plan = self.state['homepage_relocation']
        self.assertEqual(plan['allowed_hosts'], '192.0.2.71:3002,localhost:3002,external.test')
        self.assertIn(b'192.0.2.71:3002', policy.overlay(self.root,True,tailscale=True,homepage=plan))
        self.assertFalse(self.promote()['applied'])
        generated.write_bytes(b'changed')
        with self.assertRaisesRegex(policy.Refused, 'RUNTIME_PROFILE_SOURCE_CHANGED'):
            self.promote()

    def test_dashboard_retry_reuses_only_an_identical_copy(self):
        source, raw, generated = self._homepage()
        self.fail_state_commit = True
        with self.assertRaisesRegex(policy.Refused, 'OPERATIONAL_PROFILE_TRANSACTION_FAILED'):
            self.promote()
        self.assertEqual(source.read_bytes(), raw)
        self.assertNotIn('homepage_relocation', self.state)
        self.assertTrue(self.promote()['applied'])
        self.assertTrue(generated.is_file())

    def test_dashboard_unrecognized_copy_is_not_overwritten(self):
        source, raw, generated = self._homepage()
        generated.write_bytes(b'unknown')
        with self.assertRaisesRegex(policy.Refused, 'RUNTIME_PROFILE_SOURCE_CHANGED'):
            self.promote()
        self.assertEqual(source.read_bytes(), raw)
        self.assertEqual(generated.read_bytes(), b'unknown')
        self.assertEqual((self.root/policy.ARTIFACT).read_bytes(), self.old_artifact)

    def test_dashboard_source_changed_before_planning_is_refused(self):
        source, raw, generated = self._homepage()
        source.write_bytes(raw + b'# unexpected\n')
        with self.assertRaisesRegex(ValueError, 'LOCAL_ENDPOINTS_SOURCE_DRIFT'):
            self.promote()
        self.assertFalse(generated.exists())

    def test_operational_promotion_restores_actual_env_and_keeps_database_agent_and_private_inputs(self):
        self.migrate()
        password=(self.root/policy.TRIAL_PASSWORD).read_bytes()
        self.model['services']['cometnet']['environment'].update(policy.COMETNET_TRIAL_ENV)
        self.model['services']['cometnet']['environment']['COMETNET_NETWORK_PASSWORD']=password[:-1].decode()
        self.state['application_recovery']='STARTED_NEEDS_FUNCTIONAL_TEST'; self.save_state()
        before=copy.deepcopy(self.state); before_sources=policy.source_hashes(self.root,True)
        self.assertEqual(self.promote()['profile'],policy.OPERATIONAL_PROFILE)
        self.assertEqual((self.root/policy.ARTIFACT).read_bytes(),policy.overlay(self.root,True))
        self.assertFalse((self.root/policy.TRIAL_PASSWORD).exists())
        self.assertEqual(self.state['native_agent'],before['native_agent'])
        self.assertEqual(self.state['completed'],before['completed'])
        self.assertEqual(self.state['aio_recovery'],before['aio_recovery'])
        self.assertEqual(policy.source_hashes(self.root,True),before_sources)
        archives=list((self.home/'runtime-profile/operational-v3').iterdir())
        self.assertEqual((archives[0]/'trial.password').read_bytes(),password)
        self.assertEqual(json.loads((archives[0]/'state.json').read_bytes()),before)
        self.assertNotIn(password[:-1].decode(),json.dumps(self.state))
        self.assertEqual(self.promote(),{'applied':False,'profile':policy.OPERATIONAL_PROFILE})

    def test_operational_checkpoint_commit_failure_rolls_back_overlay_password_and_state(self):
        self.migrate(); password=(self.root/policy.TRIAL_PASSWORD).read_bytes()
        self.model['services']['cometnet']['environment'].update(policy.COMETNET_TRIAL_ENV)
        self.model['services']['cometnet']['environment']['COMETNET_NETWORK_PASSWORD']=password[:-1].decode()
        before=(self.home/'state.json').read_bytes(); overlay=(self.root/policy.ARTIFACT).read_bytes()
        self.fail_state_commit=True
        with self.assertRaisesRegex(policy.Refused,'OPERATIONAL_PROFILE_TRANSACTION_FAILED'): self.promote()
        self.assertEqual((self.home/'state.json').read_bytes(),before)
        self.assertEqual((self.root/policy.ARTIFACT).read_bytes(),overlay)
        self.assertEqual((self.root/policy.TRIAL_PASSWORD).read_bytes(),password)

    def test_operational_candidate_cannot_change_private_database_url(self):
        self.bad_candidate=True
        before=(self.home/'state.json').read_bytes()
        with self.assertRaisesRegex(policy.Refused,'RUNTIME_PROFILE_CANDIDATE_REFUSED'): self.promote()
        self.assertEqual((self.home/'state.json').read_bytes(),before)
        self.assertEqual((self.root/policy.ARTIFACT).read_bytes(),self.old_artifact)

    def test_operational_ownership_race_prevents_commit(self):
        self.resource_race=True
        before=(self.home/'state.json').read_bytes()
        with self.assertRaisesRegex(policy.Refused,'RUNTIME_PROFILE_CHANGED'): self.promote()
        self.assertEqual((self.home/'state.json').read_bytes(),before)


if __name__=='__main__': unittest.main()
