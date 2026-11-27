#!/usr/bin/env node
/**
 * verify.js - end-to-end verification of the local paramiko SSH/SFTP test
 * harness in this directory, using the ssh2 npm package (1.17.0).
 *
 * It verifies:
 *   1. Password auth + strict host-key verification against the SHA256
 *      fingerprint printed by server.py.
 *   2. That a wrong expected fingerprint is actually rejected (negative test).
 *   3. exec: `echo hello` -> stdout / exit code.
 *   4. exec: stdout+stderr separation and non-zero exit codes.
 *   5. SFTP: listdir, writeFile, readFile, stat, readdir.
 *   6. SFTP path traversal outside the workspace is rejected.
 *   7. Public-key auth for user `keyuser` with the bundled client_key.
 *
 * Usage:
 *   node verify.js [--host 127.0.0.1] [--port 2222]
 *                  [--fingerprint SHA256:...] [--fp-file <path>]
 *
 * Exit code 0 = all steps PASS, 1 = at least one FAIL.
 */

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

// ---------------------------------------------------------------------------
// Load ssh2. The package may live in the test-ssh-server dir, in the scratch
// install under %TEMP%, or be overridden with SSH2_MODULE.
// ---------------------------------------------------------------------------
function loadSsh2() {
  const candidates = [];
  if (process.env.SSH2_MODULE) candidates.push(process.env.SSH2_MODULE);
  candidates.push('ssh2');
  candidates.push(path.join(__dirname, 'node_modules', 'ssh2'));
  candidates.push(path.join(os.tmpdir(), 'ssh2-scratch', 'node_modules', 'ssh2'));
  const errors = [];
  for (const candidate of candidates) {
    try {
      const mod = require(candidate);
      return { ssh2: mod, resolved: require.resolve(candidate) };
    } catch (err) {
      errors.push(`  ${candidate}: ${err.message}`);
    }
  }
  throw new Error('could not load ssh2. Tried:\n' + errors.join('\n'));
}

let ssh2;
let ssh2Path;
try {
  const loaded = loadSsh2();
  ssh2 = loaded.ssh2;
  ssh2Path = loaded.resolved;
} catch (err) {
  console.error('FATAL: ' + err.message);
  process.exit(1);
}
const { Client, utils } = ssh2;

// ---------------------------------------------------------------------------
// CLI options
// ---------------------------------------------------------------------------
function parseArgs(argv) {
  const opts = {
    host: process.env.SSH_TEST_HOST || '127.0.0.1',
    port: Number(process.env.SSH_TEST_PORT || 2222),
    password: process.env.SSH_TEST_PASSWORD || 'test-pass-123',
    fingerprint: process.env.SSH_TEST_FINGERPRINT || null,
    fpFile:
      process.env.SSH_TEST_FP_FILE || path.join(__dirname, 'host_key_fingerprint.txt'),
    clientKey: process.env.SSH_TEST_CLIENT_KEY || path.join(__dirname, 'client_key'),
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--host') opts.host = argv[++i];
    else if (arg === '--port') opts.port = Number(argv[++i]);
    else if (arg === '--password') opts.password = argv[++i];
    else if (arg === '--fingerprint') opts.fingerprint = argv[++i];
    else if (arg === '--fp-file') opts.fpFile = argv[++i];
    else if (arg === '--client-key') opts.clientKey = argv[++i];
    else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node verify.js [--host 127.0.0.1] [--port 2222] ' +
          '[--fingerprint SHA256:...] [--fp-file <path>] [--client-key <path>]'
      );
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${arg}`);
      process.exit(1);
    }
  }
  return opts;
}
const opts = parseArgs(process.argv.slice(2));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function computeFingerprint(keyBuffer) {
  // ssh2 1.17.0 calls hostVerifier(key) with `key` = raw host key Buffer when
  // `hostHash` is NOT set. OpenSSH's SHA256 fingerprint is the base64 (no
  // padding) of SHA256 over that exact public-key blob.
  return (
    'SHA256:' +
    crypto.createHash('sha256').update(keyBuffer).digest('base64').replace(/=+$/, '')
  );
}

function loadExpectedFingerprint() {
  if (opts.fingerprint) return opts.fingerprint.trim();
  if (fs.existsSync(opts.fpFile)) {
    const value = fs.readFileSync(opts.fpFile, 'utf8').trim();
    if (value) return value;
  }
  throw new Error(
    `no fingerprint available: pass --fingerprint or create ${opts.fpFile} (server writes it on startup)`
  );
}

let expectedFingerprint;
try {
  expectedFingerprint = loadExpectedFingerprint();
} catch (err) {
  console.error('FATAL: ' + err.message);
  process.exit(1);
}

let failures = 0;
let passes = 0;
const total = 9;

function record(name, ok, detail) {
  if (ok) {
    passes++;
    console.log(`PASS  ${name}` + (detail ? `  [${detail}]` : ''));
  } else {
    failures++;
    console.log(`FAIL  ${name}` + (detail ? `  [${detail}]` : ''));
  }
}

function describeError(err) {
  if (!err) return 'unknown error';
  return err.message || String(err);
}

function hostVerifierFor(expected, state) {
  // ssh2 1.17.0 API: without `hostHash`, `key` is the raw host key Buffer.
  // Return a boolean synchronously OR call callback(boolean) for async checks.
  return function hostVerifier(key) {
    const actual = computeFingerprint(key);
    state.actual = actual;
    try {
      state.keyType = utils.parseKey(key).type;
    } catch (err) {
      state.keyType = 'unknown';
    }
    state.matches = actual === expected;
    return state.matches;
  };
}

function connectClient(connectOptions) {
  return new Promise((resolve, reject) => {
    const conn = new Client();
    let settled = false;
    conn.on('ready', () => {
      settled = true;
      resolve(conn);
    });
    conn.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    conn.on('close', () => {
      if (!settled) {
        settled = true;
        reject(new Error('connection closed before ready'));
      }
    });
    try {
      conn.connect(connectOptions);
    } catch (err) {
      if (!settled) {
        settled = true;
        reject(err);
      }
    }
  });
}

function endClient(conn) {
  return new Promise((resolve) => {
    if (!conn) return resolve();
    try {
      conn.once('close', () => resolve());
      conn.end();
      setTimeout(resolve, 1000).unref();
    } catch (err) {
      resolve();
    }
  });
}

function execCommand(conn, command) {
  return new Promise((resolve, reject) => {
    conn.exec(command, (err, stream) => {
      if (err) return reject(err);
      let stdout = '';
      let stderr = '';
      stream.on('data', (chunk) => {
        stdout += chunk.toString();
      });
      stream.stderr.on('data', (chunk) => {
        stderr += chunk.toString();
      });
      stream.on('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
      stream.on('error', reject);
    });
  });
}

function sftpSession(conn) {
  return new Promise((resolve, reject) => {
    conn.sftp((err, sftp) => (err ? reject(err) : resolve(sftp)));
  });
}

function sftpCall(sftp, method, ...args) {
  return new Promise((resolve, reject) => {
    sftp[method](...args, (err, value) => (err ? reject(err) : resolve(value)));
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function shellQuote(value) {
  return "'" + String(value).replace(/'/g, "'\\''") + "'";
}

function ssh2Version(entryPath) {
  let dir = path.dirname(entryPath);
  for (let i = 0; i < 4; i++) {
    const pkgPath = path.join(dir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        return JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version || 'unknown';
      } catch (err) {
        return 'unknown';
      }
    }
    dir = path.dirname(dir);
  }
  return 'unknown';
}

// ---------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------
async function main() {
  console.log('='.repeat(78));
  console.log(' SSH test harness verification (ssh2)');
  console.log('='.repeat(78));
  console.log(`  node        : ${process.version}`);
  console.log(`  ssh2        : ${ssh2Version(ssh2Path)} (${ssh2Path})`);
  console.log(`  target      : ${opts.host}:${opts.port}`);
  console.log(`  fingerprint : ${expectedFingerprint}`);
  console.log(`  client key  : ${opts.clientKey}`);
  console.log('-'.repeat(78));

  // --- Step 1: password auth + strict host key verification -----------------
  const hostState = { actual: null, keyType: null, matches: false };
  let passwordConn = null;
  try {
    passwordConn = await connectClient({
      host: opts.host,
      port: opts.port,
      username: 'tester',
      password: opts.password,
      readyTimeout: 10000,
      hostVerifier: hostVerifierFor(expectedFingerprint, hostState),
    });
    const ok = hostState.matches && hostState.actual === expectedFingerprint;
    record(
      'password auth + host key verified',
      ok,
      `type=${hostState.keyType} observed=${hostState.actual}`
    );
  } catch (err) {
    record('password auth + host key verified', false, describeError(err));
  }

  // --- Step 2: wrong fingerprint must be rejected ---------------------------
  const wrongState = { actual: null, keyType: null, matches: false };
  const wrongExpected = 'SHA256:' + 'A'.repeat(43);
  let rejected = false;
  let rejectDetail = '';
  try {
    const badConn = await connectClient({
      host: opts.host,
      port: opts.port,
      username: 'tester',
      password: opts.password,
      readyTimeout: 8000,
      hostVerifier: hostVerifierFor(wrongExpected, wrongState),
    });
    await endClient(badConn);
    rejectDetail = 'server accepted a mismatched host key (handshake succeeded)';
  } catch (err) {
    rejected = true;
    rejectDetail = `rejected as expected (${describeError(err)}; observed=${wrongState.actual})`;
  }
  record('mismatched host key is rejected', rejected, rejectDetail);

  // --- Step 3: exec echo hello ---------------------------------------------
  if (passwordConn) {
    try {
      const res = await execCommand(passwordConn, 'echo hello');
      const ok =
        res.code === 0 && res.stdout.trim() === 'hello' && res.stderr.trim() === '';
      record(
        'exec echo hello (stdout + exit code)',
        ok,
        `code=${res.code} stdout=${JSON.stringify(res.stdout)} stderr=${JSON.stringify(
          res.stderr
        )}`
      );
    } catch (err) {
      record('exec echo hello (stdout + exit code)', false, describeError(err));
    }

    // --- Step 4: stdout/stderr separation + non-zero exit -------------------
    try {
      const res = await execCommand(
        passwordConn,
        "printf 'line1\\nline2\\n'; echo 'to-stderr' >&2; exit 3"
      );
      const ok =
        res.code === 3 &&
        res.stdout === 'line1\nline2\n' &&
        res.stderr === 'to-stderr\n';
      record(
        'exec stdout/stderr separation + exit code 3',
        ok,
        `code=${res.code} stdout=${JSON.stringify(res.stdout)} stderr=${JSON.stringify(
          res.stderr
        )}`
      );
    } catch (err) {
      record('exec stdout/stderr separation + exit code 3', false, describeError(err));
    }

    // --- Step 5: SFTP round trip -------------------------------------------
    try {
      const sftp = await sftpSession(passwordConn);
      const entries = await sftpCall(sftp, 'readdir', '.');
      const names = entries.map((entry) => entry.filename).sort();
      const before = names.join(',');

      await sftpCall(sftp, 'writeFile', 'hello.txt', Buffer.from('hello from verify.js\n'));
      const content = (await sftpCall(sftp, 'readFile', 'hello.txt')).toString();
      const st = await sftpCall(sftp, 'stat', 'hello.txt');
      const afterEntries = await sftpCall(sftp, 'readdir', '.');
      const afterNames = afterEntries.map((entry) => entry.filename).sort();
      const listed = afterNames.includes('hello.txt');

      let removed = false;
      if (names.includes('hello.txt')) {
        // pre-existing user file: leave it alone, but note it
      } else {
        await sftpCall(sftp, 'unlink', 'hello.txt');
        removed = true;
      }

      const ok =
        content === 'hello from verify.js\n' &&
        st.size === Buffer.byteLength('hello from verify.js\n') &&
        listed &&
        (st.isDirectory() === false);
      record(
        'SFTP list/write/read/stat/readdir',
        ok,
        `before=[${before}] after=[${afterNames.join(',')}] size=${st.size} listed=${listed} cleanup=${
          removed ? 'unlinked' : 'kept pre-existing file'
        }`
      );
      try {
        sftp.end();
      } catch (ignored) {
        /* ignore */
      }
    } catch (err) {
      record('SFTP list/write/read/stat/readdir', false, describeError(err));
    }

    // --- Step 6: SFTP traversal / outside paths rejected -------------------
    try {
      const sftp = await sftpSession(passwordConn);
      const rejected = [];
      const accepted = [];

      // relative '..' above the workspace root
      try {
        await sftpCall(sftp, 'stat', '../outside-workspace.txt');
        accepted.push('../outside-workspace.txt');
      } catch (err) {
        rejected.push(`../outside-workspace.txt (${describeError(err)})`);
      }

      // Windows absolute path outside the workspace
      try {
        await sftpCall(sftp, 'stat', 'C:/Windows/win.ini');
        accepted.push('C:/Windows/win.ini');
      } catch (err) {
        rejected.push(`C:/Windows/win.ini (${describeError(err)})`);
      }

      record(
        'SFTP path traversal / outside paths rejected',
        accepted.length === 0,
        accepted.length
          ? `unexpectedly accepted: ${accepted.join(', ')}`
          : rejected.join('; ')
      );
      try {
        sftp.end();
      } catch (ignored) {
        /* ignore */
      }
    } catch (err) {
      record('SFTP path traversal / outside paths rejected', false, describeError(err));
    }

    // --- Step 7: SFTP realpath == exec shell pwd of the workspace ----------
    try {
      const sftp = await sftpSession(passwordConn);
      const realpath = await sftpCall(sftp, 'realpath', '.');
      const plainPwd = (await execCommand(passwordConn, 'pwd')).stdout.trim();
      const quoted = shellQuote(realpath);
      const cdRes = await execCommand(passwordConn, `cd -- ${quoted} && pwd`);
      const cdPwd = cdRes.stdout.trim();

      const looksAbsoluteWin = /^[A-Za-z]:\//.test(realpath);
      const noTrailingSlash = realpath.length > 3 && !realpath.endsWith('/');
      // Both the absolute workspace form and the legacy '-'/'/'-rooted form
      // must resolve to the same file.
      const absStat = await sftpCall(sftp, 'stat', realpath + '/welcome.txt');
      const legacyStat = await sftpCall(sftp, 'stat', '/welcome.txt');
      const slashStat = await sftpCall(sftp, 'stat', '/' + realpath);
      const ok =
        looksAbsoluteWin &&
        noTrailingSlash &&
        realpath === plainPwd &&
        realpath === cdPwd &&
        absStat.size > 0 &&
        legacyStat.size > 0 &&
        slashStat.size > 0;
      record(
        'SFTP realpath == shell pwd (plain + cd)',
        ok,
        `realpath=${JSON.stringify(realpath)} pwd=${JSON.stringify(
          plainPwd
        )} cd_pwd=${JSON.stringify(cdPwd)} abs_stat=${absStat.size} legacy_stat=${
          legacyStat.size
        } slash_stat=${slashStat.size}`
      );
      try {
        sftp.end();
      } catch (ignored) {
        /* ignore */
      }
    } catch (err) {
      record('SFTP realpath == shell pwd (plain + cd)', false, describeError(err));
    }

    // --- Step 8: Windows-native Python sees the same path/files ------------
    try {
      const sftp = await sftpSession(passwordConn);
      const realpath = await sftpCall(sftp, 'realpath', '.');
      const pyExpr = `import os;print(os.path.abspath(${JSON.stringify(realpath)}))`;
      let interpreter = null;
      let pyStdout = '';
      let lastDiagnostic = '';
      for (const candidate of ['python3', 'python']) {
        const res = await execCommand(passwordConn, `${candidate} -c ${shellQuote(pyExpr)}`);
        const line = res.stdout.trim().split(/\r?\n/).pop() || '';
        if (res.code === 0 && /^[A-Za-z]:[\\/]/.test(line)) {
          interpreter = candidate;
          pyStdout = line;
          break;
        }
        lastDiagnostic = `${candidate}: code=${res.code} stdout=${JSON.stringify(
          res.stdout
        )} stderr=${JSON.stringify(res.stderr)}`;
      }
      if (!interpreter) {
        throw new Error(`no working Windows Python found (${lastDiagnostic})`);
      }
      const pyPath = pyStdout.replace(/\\/g, '/').replace(/\/+$/, '');
      const matchesRealpath = pyPath.toLowerCase() === realpath.toLowerCase();
      const entries = await sftpCall(sftp, 'readdir', pyPath);
      const names = entries.map((entry) => entry.filename);
      const welcomeVisible = names.includes('welcome.txt');
      const content = (
        await sftpCall(sftp, 'readFile', pyPath + '/welcome.txt')
      ).toString();
      const ok = matchesRealpath && welcomeVisible && content.length > 0;
      record(
        'python abspath(path) sees SFTP files',
        ok,
        `interpreter=${interpreter} py_abspath=${JSON.stringify(
          pyPath
        )} realpath=${JSON.stringify(realpath)} welcome_visible=${welcomeVisible} entries=${
          names.length
        }`
      );
      try {
        sftp.end();
      } catch (ignored) {
        /* ignore */
      }
    } catch (err) {
      record('python abspath(path) sees SFTP files', false, describeError(err));
    }

    await endClient(passwordConn);
  } else {
    record('exec echo hello (stdout + exit code)', false, 'no authenticated connection');
    record('exec stdout/stderr separation + exit code 3', false, 'no authenticated connection');
    record('SFTP list/write/read/stat/readdir', false, 'no authenticated connection');
    record('SFTP path traversal / outside paths rejected', false, 'no authenticated connection');
    record('SFTP realpath == shell pwd (plain + cd)', false, 'no authenticated connection');
    record('python abspath(path) sees SFTP files', false, 'no authenticated connection');
  }

  // --- Step 9: public-key auth for keyuser ----------------------------------
  const keyState = { actual: null, keyType: null, matches: false };
  let keyConn = null;
  try {
    if (!fs.existsSync(opts.clientKey)) {
      throw new Error(`client key not found: ${opts.clientKey}`);
    }
    keyConn = await connectClient({
      host: opts.host,
      port: opts.port,
      username: 'keyuser',
      privateKey: fs.readFileSync(opts.clientKey),
      readyTimeout: 10000,
      hostVerifier: hostVerifierFor(expectedFingerprint, keyState),
    });
    const res = await execCommand(keyConn, 'echo keyuser-ok');
    const ok =
      res.code === 0 && res.stdout.trim() === 'keyuser-ok' && keyState.matches;
    record(
      'public-key auth (keyuser) + host key verified',
      ok,
      `keyType=${keyState.keyType} code=${res.code} stdout=${JSON.stringify(res.stdout)}`
    );
  } catch (err) {
    record('public-key auth (keyuser) + host key verified', false, describeError(err));
  } finally {
    await endClient(keyConn);
  }

  // --- Summary --------------------------------------------------------------
  console.log('-'.repeat(78));
  if (failures === 0) {
    console.log(`RESULT: PASS (${passes}/${total} steps)`);
    console.log(
      'hostVerifier API: ssh2 1.17.0 passes the raw host-key Buffer as argument 1 ' +
        'when hostHash is unset; SHA256(base64, no padding) of that Buffer equals ' +
        "OpenSSH's SHA256:... fingerprint."
    );
  } else {
    console.log(`RESULT: FAIL (${passes}/${total} steps, ${failures} failure(s))`);
  }
  await sleep(50);
  process.exitCode = failures === 0 ? 0 : 1;
}

main().catch((err) => {
  console.error('FATAL: ' + (err && err.stack ? err.stack : err));
  process.exitCode = 1;
});
