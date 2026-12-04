"""Verify the local relay permits only model endpoints, without real inference."""
import http.client

for method, path in [('GET', '/health'), ('CONNECT', 'pypi.org:443'),
                     ('GET', 'http://pypi.org/simple/'), ('POST', '/api/pull'),
                     ('POST', '/api/delete'), ('GET', '/v1/models?target=pypi.org')]:
    connection = http.client.HTTPConnection('local-model-gateway', 8080, timeout=5)
    connection.request(method, path)
    response = connection.getresponse()
    assert response.status == (200 if path == '/health' else 403), (method, path, response.status)
    response.read()
    connection.close()
print('PASS: local relay healthy; arbitrary proxy targets, model management and query paths blocked')
