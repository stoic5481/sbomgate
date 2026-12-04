#!/usr/local/bin/python
"""Select an explicitly named host-local model through the restricted relay."""
import copy
import json
import os
import sys
from urllib.request import build_opener, ProxyHandler, Request

BASE = 'http://local-model-gateway:8080/v1'
CODER_MODEL = 'sbomgate-qwen3-coder:30b-64k'
GLM_MODEL = 'sbomgate-glm-4.7-flash:30b-64k'
GLM_NONTHINKING_MODEL = 'sbomgate-glm-4.7-flash:30b-64k-nothink'
QWEN35_MODEL = 'sbomgate-qwen3.5:35b-64k-nothink'


def model_config(model, original, api_key=None):
    config = copy.deepcopy(original)
    enabled = config.setdefault('enabled_providers', ['openai'])
    if 'host-local' not in enabled:
        enabled.append('host-local')
    provider = config.setdefault('provider', {}).setdefault('host-local', {})
    provider.update(npm='@ai-sdk/openai-compatible', name='Host local model')
    options = provider.setdefault('options', {})
    options['baseURL'] = BASE
    if api_key:
        options['apiKey'] = api_key
    else:
        options.setdefault('apiKey', 'local-no-auth')
    entry = provider.setdefault('models', {}).setdefault(model, {})
    entry.setdefault('name', model)
    if model in (CODER_MODEL, GLM_MODEL, GLM_NONTHINKING_MODEL, QWEN35_MODEL):
        entry.setdefault('limit', {'context': 65536, 'output': 8192})
        entry.setdefault('temperature', True)
        agents = config.setdefault('agent', {})
        build = agents.setdefault('build', {})
        build.setdefault('temperature', 0.7)
        build.setdefault('top_p', 0.8)
        agents.setdefault('title', {}).setdefault('disable', True)
    if model in (GLM_NONTHINKING_MODEL, QWEN35_MODEL):
        entry.setdefault('options', {})['reasoningEffort'] = 'none'
    return config


def main():
    if len(sys.argv) < 2:
        sys.exit('Usage: opencode-local --list | opencode-local MODEL_ID [opencode arguments]')
    if sys.argv[1] == '--list':
        request = Request(BASE + '/models')
        if os.environ.get('LOCAL_AI_API_KEY'):
            request.add_header('Authorization', 'Bearer ' + os.environ['LOCAL_AI_API_KEY'])
        try:
            with build_opener(ProxyHandler({})).open(request, timeout=15) as response:
                for model in json.load(response)['data']:
                    print(model['id'])
        except Exception as error:
            sys.exit(f'Local model unavailable: {error}')
        return
    model = sys.argv[1]
    if model.startswith('-'):
        sys.exit('Provide a model ID, or use --list')
    config = model_config(model, json.loads(os.environ.get('OPENCODE_CONFIG_CONTENT', '{}')),
                          os.environ.get('LOCAL_AI_API_KEY'))
    env = dict(os.environ, OPENCODE_CONFIG_CONTENT=json.dumps(config))
    for name in ('NO_PROXY', 'no_proxy'):
        entries = env.get(name, 'localhost,127.0.0.1,::1,broker').split(',')
        if 'local-model-gateway' not in entries:
            entries.append('local-model-gateway')
        env[name] = ','.join(entries)
    os.execvpe('opencode', ['opencode', '--model', 'host-local/' + model, *sys.argv[2:]], env)


if __name__ == '__main__':
    main()
