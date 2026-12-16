#!/usr/bin/env node

const bcrypt = require('bcryptjs');

const username = process.argv[2];
if (
  !username ||
  username.includes(':') ||
  username !== username.trim() ||
  [...username].some(character => {
    const code = character.codePointAt(0);
    return code < 32 || code === 127;
  }) ||
  Buffer.byteLength(username, 'utf8') > 256
) {
  console.error('Usage: node scripts/hash-basic-auth-password.js <username>');
  process.exit(1);
}
if (!process.stdin.isTTY || !process.stdout.isTTY) {
  console.error('Run this command in an interactive terminal.');
  process.exit(1);
}

let password = '';
let finished = false;
process.stdout.write('Password: ');
process.stdin.setEncoding('utf8');
process.stdin.setRawMode(true);
process.stdin.resume();

process.stdin.on('data', async function onData(input) {
  if (finished) {
    return;
  }
  for (const character of input) {
    if (character === '\u0003') {
      process.stdout.write('\nCancelled.\n');
      return finish(1);
    }
    if (character === '\r' || character === '\n') {
      if (!password || Buffer.byteLength(password, 'utf8') > 72) {
        process.stdout.write('\nPassword must contain 1-72 UTF-8 bytes.\n');
        password = '';
        process.stdout.write('Password: ');
        continue;
      }
      finished = true;
      process.stdin.pause();
      process.stdin.setRawMode(false);
      process.stdout.write('\n');
      const passwordToHash = password;
      password = '';
      try {
        const hash = await bcrypt.hash(passwordToHash, 12);
        process.stdout.write(`${username}:${hash}\n`, () => process.exit(0));
      } catch (error) {
        console.error('Could not generate password hash:', error.message);
        process.exit(1);
      }
      return;
    }
    if (character === '\u007f' || character === '\b') {
      password = Array.from(password)
        .slice(0, -1)
        .join('');
    } else if (character >= ' ') {
      password += character;
    }
  }
});

function finish(exitCode) {
  if (finished) {
    return;
  }
  finished = true;
  password = '';
  process.stdin.pause();
  process.stdin.setRawMode(false);
  process.exitCode = exitCode;
}
