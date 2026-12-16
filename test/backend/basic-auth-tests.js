const assert = require('assert');
const sinon = require('sinon');
const proxyquire = require('proxyquire').noCallThru();
const bcrypt = require('bcryptjs');

const hash = bcrypt.hashSync('correct horse battery staple', 10);

function createAuth(config = {}, contents = `alice:${hash}\n`) {
  return proxyquire('../../server/middleware/basicAuth', {
    '../config': {
      basic_auth_required: true,
      basic_auth_users_file: 'users.txt',
      ...config
    },
    fs: {
      readFileSync: sinon.stub().returns(contents)
    }
  });
}

function basicHeader(username, password) {
  return `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString(
    'base64'
  )}`;
}

function response() {
  const res = {
    set: sinon.stub(),
    status: sinon.stub(),
    json: sinon.stub()
  };
  res.status.returns(res);
  return res;
}

describe('Basic upload authentication', function() {
  it('allows valid credentials', async function() {
    const basicAuth = createAuth();
    const req = {
      header: sinon
        .stub()
        .returns(basicHeader('alice', 'correct horse battery staple'))
    };
    const res = response();
    const next = sinon.stub();

    await basicAuth.middleware(req, res, next);

    sinon.assert.calledOnce(next);
    sinon.assert.notCalled(res.status);
  });

  it('supports UTF-8 usernames and passwords containing colons', async function() {
    const unicodeHash = bcrypt.hashSync('päss:phrase', 10);
    const basicAuth = createAuth({}, `álîce:${unicodeHash}`);

    assert.deepEqual(
      await basicAuth.verify(basicHeader('álîce', 'päss:phrase')),
      { username: 'álîce' }
    );
  });

  it('rejects missing and invalid credentials with the same challenge', async function() {
    const basicAuth = createAuth();
    const next = sinon.stub();

    for (const header of [undefined, basicHeader('alice', 'wrong password')]) {
      const req = { header: sinon.stub().returns(header) };
      const res = response();
      await basicAuth.middleware(req, res, next);
      sinon.assert.calledWith(
        res.set,
        'WWW-Authenticate',
        sinon.match(/Basic/)
      );
      sinon.assert.calledWith(res.status, 401);
      sinon.assert.calledWith(res.json, { error: 'Authentication required' });
    }
    sinon.assert.notCalled(next);
  });

  it('does not read a users file when authentication is disabled', async function() {
    const fs = { readFileSync: sinon.stub() };
    const basicAuth = proxyquire('../../server/middleware/basicAuth', {
      '../config': { basic_auth_required: false },
      fs
    });
    const next = sinon.stub();

    await basicAuth.middleware({ header: sinon.stub() }, response(), next);

    sinon.assert.calledOnce(next);
    sinon.assert.notCalled(fs.readFileSync);
  });

  it('fails closed when the users file contains malformed or duplicate entries', function() {
    assert.throws(
      () => createAuth({}, 'alice:not-a-bcrypt-hash'),
      /Invalid Basic Auth users file entry/
    );
    assert.throws(
      () => createAuth({}, `alice:${hash}\nalice:${hash}`),
      /Duplicate username/
    );
    assert.throws(() => createAuth({}, '\n# no users\n'), /contains no users/);
  });

  it('fails closed when the users file cannot be read', function() {
    assert.throws(
      () =>
        proxyquire('../../server/middleware/basicAuth', {
          '../config': {
            basic_auth_required: true,
            basic_auth_users_file: 'users.txt'
          },
          fs: {
            readFileSync: sinon.stub().throws(new Error('permission denied'))
          }
        }),
      /cannot be read: permission denied/
    );
  });
});
