const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { TextDecoder } = require('util');
const bcrypt = require('bcryptjs');
const config = require('../config');

const HASH_PATTERN = /^\$2[aby]\$1[0-4]\$[./A-Za-z0-9]{53}$/;
const MAX_HEADER_LENGTH = 8192;
const MAX_USERNAME_BYTES = 256;
const MAX_PASSWORD_BYTES = 72;
const REALM = 'Send upload';

function hasControlCharacters(value) {
  return [...value].some(character => {
    const code = character.codePointAt(0);
    return code < 32 || code === 127;
  });
}

function loadUsers() {
  const usersFile = path.resolve(config.basic_auth_users_file);
  let contents;
  try {
    contents = fs.readFileSync(usersFile, 'utf8');
  } catch (error) {
    throw new Error(
      `BASIC_AUTH_REQUIRED is enabled but users file "${usersFile}" cannot be read: ${error.message}`
    );
  }

  const users = new Map();
  for (const [index, line] of contents.split(/\r?\n/).entries()) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }

    const separator = trimmed.indexOf(':');
    const username = separator === -1 ? '' : trimmed.slice(0, separator).trim();
    const hash = separator === -1 ? '' : trimmed.slice(separator + 1).trim();
    if (
      !username ||
      username !== username.trim() ||
      Buffer.byteLength(username, 'utf8') > MAX_USERNAME_BYTES ||
      hasControlCharacters(username) ||
      !HASH_PATTERN.test(hash)
    ) {
      throw new Error(
        `Invalid Basic Auth users file entry on line ${index + 1}`
      );
    }
    if (users.has(username)) {
      throw new Error(
        `Duplicate username in Basic Auth users file on line ${index + 1}`
      );
    }
    users.set(username, hash);
  }

  if (users.size === 0) {
    throw new Error(
      `BASIC_AUTH_REQUIRED is enabled but users file "${usersFile}" contains no users`
    );
  }
  return users;
}

const users = config.basic_auth_required ? loadUsers() : new Map();
const dummyHash = config.basic_auth_required
  ? bcrypt.hash(crypto.randomBytes(32).toString('hex'), 10)
  : null;

function parseBasicAuthHeader(header) {
  if (typeof header !== 'string' || header.length > MAX_HEADER_LENGTH) {
    return null;
  }

  const match = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header);
  if (!match) {
    return null;
  }

  try {
    const encoded = match[1];
    const bytes = Buffer.from(encoded, 'base64');
    if (bytes.toString('base64') !== encoded) {
      return null;
    }
    const credentials = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const separator = credentials.indexOf(':');
    if (separator <= 0) {
      return null;
    }

    const username = credentials.slice(0, separator);
    const password = credentials.slice(separator + 1);
    if (
      Buffer.byteLength(username, 'utf8') > MAX_USERNAME_BYTES ||
      Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES ||
      !password ||
      username !== username.trim() ||
      hasControlCharacters(username)
    ) {
      return null;
    }
    return { username, password };
  } catch (error) {
    return null;
  }
}

async function verify(header) {
  if (!config.basic_auth_required) {
    return null;
  }

  const credentials = parseBasicAuthHeader(header);
  const hash = credentials && users.get(credentials.username);
  const candidateHash = hash || (await dummyHash);
  const password = credentials ? credentials.password : '';
  const matches = await bcrypt.compare(password, candidateHash);
  return matches && hash ? { username: credentials.username } : null;
}

function unauthorized(res) {
  res.set('WWW-Authenticate', `Basic realm="${REALM}", charset="UTF-8"`);
  return res.status(401).json({ error: 'Authentication required' });
}

async function middleware(req, res, next) {
  if (!config.basic_auth_required) {
    return next();
  }

  try {
    const user = await verify(req.header('X-Upload-Authorization'));
    if (!user) {
      return unauthorized(res);
    }
    return next();
  } catch (error) {
    return next(error);
  }
}

module.exports = {
  middleware,
  verify
};
