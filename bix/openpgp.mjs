import { randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { link, open, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import {
  decrypt, decryptKey, generateKey, readKey, readMessage, readPrivateKey,
} from 'openpgp';

const KEY_FILE = 'receiver-key.json';
const MAX_KEY_FILE = 32 * 1024;
const MAX_INPUT_OVERHEAD = 8192;

async function readKeyFile(path) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.uid !== process.getuid() || (info.mode & 0o077)
        || info.size === 0 || info.size > MAX_KEY_FILE) {
      throw new Error('key_permissions');
    }
    return JSON.parse(await file.readFile({ encoding: 'utf8' }));
  } finally {
    await file.close();
  }
}

async function prepareKey(directory) {
  const path = join(directory, KEY_FILE);
  let key;
  try {
    key = await readKeyFile(path);
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw error;
    }
    const passphrase = randomBytes(48).toString('base64url');
    const { privateKey } = await generateKey({
      type: 'ecc',
      curve: 'curve25519Legacy',
      userIDs: [{ name: 'MoCuSysDataCollector Bix' }],
      config: { v6Keys: false },
      passphrase,
    });
    const temp = join(directory, '.receiver-' + randomBytes(12).toString('hex'));
    const file = await open(temp, 'wx', 0o600);
    try {
      try {
        await file.writeFile(JSON.stringify({ privateKey, passphrase }));
        await file.sync();
      } finally {
        await file.close();
      }
      try {
        await link(temp, path);
      } catch (error) {
        if (error.code !== 'EEXIST') {
          throw error;
        }
      }
    } finally {
      await unlink(temp);
    }
    key = await readKeyFile(path);
  }
  const privateKey = await readPrivateKey({ armoredKey: key.privateKey });
  return {
    public_key: privateKey.toPublic().armor(),
    fingerprint: privateKey.getFingerprint().toUpperCase(),
  };
}

async function readAttachment(limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > limit) {
      throw new Error('attachment_budget');
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

async function openAttachment(directory, armoredKey, fingerprint, limit) {
  const verificationKey = await readKey({ armoredKey });
  if (verificationKey.isPrivate() || verificationKey.getFingerprint().toUpperCase() !== fingerprint) {
    throw new Error('signer_fingerprint');
  }

  const key = await readKeyFile(join(directory, KEY_FILE));
  const decryptionKey = await decryptKey({
    privateKey: await readPrivateKey({ armoredKey: key.privateKey }),
    passphrase: key.passphrase,
  });
  const config = { maxDecompressedMessageSize: limit + MAX_INPUT_OVERHEAD };
  const ciphertext = await readAttachment(limit + MAX_INPUT_OVERHEAD);
  const message = await readMessage({ binaryMessage: ciphertext, config });
  if (message.getEncryptionKeyIDs().length === 0) {
    throw new Error('attachment_unencrypted');
  }
  const { data, signatures } = await decrypt({
    message,
    decryptionKeys: decryptionKey,
    verificationKeys: verificationKey,
    expectSigned: true,
    format: 'binary',
    config,
  });
  if (!(data instanceof Uint8Array) || data.length > limit || signatures.length !== 1) {
    throw new Error('attachment_invalid');
  }
  await signatures[0].verified;
  return data;
}

try {
  const [action, directory, signerBase64, fingerprint, limitArg] = process.argv.slice(2);
  if (action === 'setup') {
    process.stdout.write(JSON.stringify(await prepareKey(directory)));
  } else if (action === 'decrypt') {
    const limit = Number(limitArg);
    if (!Number.isSafeInteger(limit) || limit <= 0) {
      throw new Error('attachment_limit');
    }
    const signer = Buffer.from(signerBase64, 'base64').toString('ascii');
    process.stdout.write(await openAttachment(directory, signer, fingerprint, limit));
  } else {
    throw new Error('action');
  }
} catch {
  process.stderr.write('attachment_crypto_failed\n');
  process.exitCode = 1;
}
