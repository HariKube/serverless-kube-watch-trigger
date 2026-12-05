import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';

export const DEFAULT_NAMESPACE_PATH = process.env.NS_PATH || '/var/run/secrets/kubernetes.io/serviceaccount/namespace';
export const TOKEN_PATH = '/var/run/secrets/kubernetes.io/serviceaccount/token';
export const CA_PATH = '/var/run/secrets/kubernetes.io/serviceaccount/ca.crt';
export const MAX_BUFFER_BYTES = 10 * 1024 * 1024;

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'"'"'`)}'`;
}

export function validateCommand(command) {
  const trimmed = String(command || '').trim();
  if (!trimmed) {
    throw new Error('command is required');
  }
  if (/^kubectl\b/.test(trimmed)) {
    throw new Error('omit the kubectl prefix; pass only the kubectl arguments');
  }
  if (/&&|\|\||;(?![^"']*["'])/.test(trimmed) || /\n/.test(trimmed)) {
    throw new Error('command must be a single non-interactive kubectl invocation');
  }
  // The script runs under bash with the service-account token in the child
  // environment; pipes, redirections, command substitution and variable
  // expansion would let a composed command read and re-encode it past the
  // output redaction. Only a plain kubectl argument list is accepted.
  if (/[|<>`$]/.test(trimmed)) {
    throw new Error('command must not contain shell operators (| < > ` $); pass only kubectl arguments');
  }
  return trimmed;
}

export async function resolveNamespace(explicitNamespace) {
  if (explicitNamespace) {
    return explicitNamespace;
  }
  return (await readFile(DEFAULT_NAMESPACE_PATH, 'utf8')).trim();
}

// Environment variable through which the service-account bearer token reaches
// kubectl. The token is injected into the child process environment and the
// script only references the variable, so neither the script string nor any
// output derived from it (commandExecuted, logs, error messages) can carry
// the credential.
export const TOKEN_ENV = 'KUBECTL_SA_TOKEN';

/**
 * Builds the shell script for a kubectl invocation. The returned script never
 * embeds the bearer token: it references $KUBECTL_SA_TOKEN, which runScript
 * supplies via the child environment. The accompanying `display` string is
 * the redacted, user-facing form suitable for tool output.
 */
export async function buildScript(command, namespace) {
  const token = (await readFile(TOKEN_PATH, 'utf8')).trim();
  const serverHost = process.env.KUBERNETES_SERVICE_HOST;
  const serverPort = process.env.KUBERNETES_SERVICE_PORT_HTTPS || '443';
  if (!serverHost) {
    throw new Error('KUBERNETES_SERVICE_HOST is not set');
  }

  const args = [
    'kubectl',
    '--kubeconfig=/dev/null',
    `--server=${shellQuote(`https://${serverHost}:${serverPort}`)}`,
    `--token="$${TOKEN_ENV}"`,
    `--certificate-authority=${shellQuote(CA_PATH)}`
  ];

  if (namespace) {
    args.push(`-n ${shellQuote(namespace)}`);
  }
  args.push(command);

  return { script: args.join(' '), token, display: describeCommand(command, namespace) };
}

/**
 * Redacted description of a kubectl invocation: only the namespace flag and
 * the user-supplied arguments, never connection or credential flags.
 */
export function describeCommand(command, namespace) {
  return ['kubectl', ...(namespace ? [`-n ${shellQuote(namespace)}`] : []), command].join(' ');
}

/**
 * Removes anything that looks like a bearer token flag or the token itself
 * from free-form text (kubectl error output can echo the command line).
 */
export function redactSecrets(text, token) {
  let out = String(text ?? '');
  if (token) {
    out = out.split(token).join('[REDACTED]');
  }
  return out.replace(/--token=\S+/g, '--token=[REDACTED]');
}

export async function runScript(script, input, maxBufferBytes = MAX_BUFFER_BYTES) {
  const shell = typeof script === 'string' ? script : script.script;
  const token = typeof script === 'string' ? undefined : script.token;
  return await new Promise((resolve, reject) => {
    const child = spawn('bash', ['-lc', shell], {
      env: { ...process.env, KUBECONFIG: '/dev/null', ...(token ? { [TOKEN_ENV]: token } : {}) },
      stdio: ['pipe', 'pipe', 'pipe']
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const fail = error => {
      if (settled) return;
      settled = true;
      reject({
        ...error,
        stdout,
        stderr
      });
    };

    const append = (target, chunk) => {
      const value = chunk.toString();
      if (target === 'stdout') {
        stdout += value;
        if (Buffer.byteLength(stdout, 'utf8') > maxBufferBytes) {
          child.kill('SIGTERM');
          fail({ exitCode: 1, message: 'kubectl stdout exceeded the maximum buffer size' });
        }
      } else {
        stderr += value;
        if (Buffer.byteLength(stderr, 'utf8') > maxBufferBytes) {
          child.kill('SIGTERM');
          fail({ exitCode: 1, message: 'kubectl stderr exceeded the maximum buffer size' });
        }
      }
    };

    child.stdout.on('data', chunk => append('stdout', chunk));
    child.stderr.on('data', chunk => append('stderr', chunk));
    child.on('error', error => fail({ exitCode: 1, message: error.message }));
    child.on('close', code => {
      if (settled) return;
      if (code === 0) {
        settled = true;
        resolve({ stdout, stderr });
      } else {
        fail({ exitCode: code ?? 1, message: `kubectl exited with code ${code}` });
      }
    });

    child.stdin.end(input ?? undefined);
  });
}

export async function execKubectlCommand({ command, namespace, input, maxBufferBytes = MAX_BUFFER_BYTES }) {
  const validatedCommand = validateCommand(command);
  const resolvedNamespace = await resolveNamespace(namespace);
  const script = await buildScript(validatedCommand, resolvedNamespace);
  let result;
  try {
    result = await runScript(script, input, maxBufferBytes);
  } catch (error) {
    throw {
      ...error,
      message: redactSecrets(error?.message, script.token),
      stdout: redactSecrets(error?.stdout, script.token),
      stderr: redactSecrets(error?.stderr, script.token)
    };
  }
  return {
    stdout: redactSecrets(result.stdout, script.token),
    stderr: redactSecrets(result.stderr, script.token),
    // Redacted: never the credential-bearing script.
    commandExecuted: script.display,
    namespace: resolvedNamespace
  };
}

export function isConflict(stderr) {
  return /conflict|the object has been modified/i.test(stderr || '');
}
