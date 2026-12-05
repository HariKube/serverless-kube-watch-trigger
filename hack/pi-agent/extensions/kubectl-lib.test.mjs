import test from 'node:test';
import assert from 'node:assert/strict';

// TOKEN_PATH is a module constant (the in-cluster projected token), so these
// tests exercise the exported building blocks of buildScript/execKubectlCommand
// rather than reading a real token.
const lib = await import('./kubectl-lib.mjs');

test('describeCommand never contains connection or credential flags', () => {
  const display = lib.describeCommand('get pods -o json', 'team-a');
  assert.equal(display, "kubectl -n 'team-a' get pods -o json");
  assert.doesNotMatch(display, /--token|--server|--certificate-authority/);
});

test('redactSecrets strips the token value and --token flags from free text', () => {
  const token = 'eyJhbGciOiJSUzI1NiJ9.secret.sig';
  const text = `error: Post https://x --token=${token} failed; raw ${token} here`;
  const out = lib.redactSecrets(text, token);
  assert.doesNotMatch(out, new RegExp(token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.match(out, /--token=\[REDACTED\]/);
  assert.match(out, /raw \[REDACTED\] here/);
});

test('runScript passes the token through the environment, not the command line', async () => {
  const script = `printf '%s' "$${lib.TOKEN_ENV}"`;
  const result = await lib.runScript({ script, token: 'tok-123', display: 'kubectl x' }, undefined);
  assert.equal(result.stdout, 'tok-123');
});

const { validateCommand } = lib;

test('validateCommand rejects shell composition that could exfiltrate the token', () => {
  for (const cmd of [
    'version | echo "$KUBECTL_SA_TOKEN"',
    'get pods > /tmp/x',
    'get pods < /tmp/x',
    'get $(cat /tmp/x)',
    'get `cat /tmp/x`',
    'get pods; env',
    'get pods && env',
    'get pods\nenv'
  ]) {
    assert.throws(() => validateCommand(cmd), /single non-interactive|shell operators/, cmd);
  }
  assert.equal(validateCommand('get pods -n kube-system -o jsonpath="{.items[*].metadata.name}"'), 'get pods -n kube-system -o jsonpath="{.items[*].metadata.name}"');
});

