import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('local', Path(__file__).with_name('opencode-local.py'))
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)


class ConfigTests(unittest.TestCase):
    def test_third_model_has_same_budget_and_disables_thinking(self):
        config = local.model_config(local.QWEN35_MODEL, {})
        entry = config['provider']['host-local']['models'][local.QWEN35_MODEL]
        self.assertEqual(entry['options']['reasoningEffort'], 'none')
        self.assertEqual(entry['limit'], {'context': 65536, 'output': 8192})

    def test_glm_nonthinking_is_explicit_and_other_budgets_match(self):
        thinking = local.model_config(local.GLM_MODEL, {})
        plain = local.model_config(local.GLM_NONTHINKING_MODEL, {})
        self.assertEqual(plain['agent'], thinking['agent'])
        entry = plain['provider']['host-local']['models'][local.GLM_NONTHINKING_MODEL]
        self.assertEqual(entry['options']['reasoningEffort'], 'none')
        self.assertEqual(entry['limit'], {'context': 65536, 'output': 8192})

    def test_glm_uses_report_budget_and_restricted_route(self):
        config = local.model_config(local.GLM_MODEL, {})
        provider = config['provider']['host-local']
        self.assertEqual(provider['options']['baseURL'], local.BASE)
        self.assertEqual(provider['models'][local.GLM_MODEL]['limit'], {'context': 65536, 'output': 8192})
        self.assertTrue(config['agent']['title']['disable'])
        self.assertEqual(config['agent']['build'], {'temperature': 0.7, 'top_p': 0.8})

    def test_profile_and_fixed_route(self):
        config = local.model_config(local.CODER_MODEL, {})
        provider = config['provider']['host-local']
        self.assertEqual(provider['options']['baseURL'], local.BASE)
        self.assertEqual(provider['models'][local.CODER_MODEL]['limit'], {'context': 65536, 'output': 8192})
        self.assertTrue(config['agent']['title']['disable'])
        self.assertEqual(config['agent']['build'], {'temperature': 0.7, 'top_p': 0.8})

    def test_overrides_are_preserved_without_mutation(self):
        original = {'provider': {'host-local': {'options': {'baseURL': 'http://other', 'timeout': 42},
                    'models': {local.CODER_MODEL: {'limit': {'context': 32768, 'output': 1024}}}}},
                    'agent': {'build': {'temperature': 0.2}}}
        config = local.model_config(local.CODER_MODEL, original)
        self.assertEqual(config['provider']['host-local']['models'][local.CODER_MODEL]['limit']['output'], 1024)
        self.assertEqual(config['agent']['build']['temperature'], 0.2)
        self.assertEqual(config['provider']['host-local']['options']['timeout'], 42)
        self.assertEqual(original['provider']['host-local']['options']['baseURL'], 'http://other')
        self.assertEqual(config['provider']['host-local']['options']['baseURL'], local.BASE)

    def test_other_model_profiles_are_unchanged(self):
        config = local.model_config('qwen3:4b', {})
        self.assertEqual(config['provider']['host-local']['models']['qwen3:4b'], {'name': 'qwen3:4b'})
        self.assertNotIn('agent', config)
