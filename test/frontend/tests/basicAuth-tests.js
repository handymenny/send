import assert from 'assert';
import { createBasicAuthHeader } from '../../../app/basicAuth';

describe('Basic Auth client credentials', function() {
  it('encodes UTF-8 credentials and preserves colons in the password', function() {
    const header = createBasicAuthHeader('álîce', 'pass:word');
    const encoded = header.slice('Basic '.length);
    const bytes = Uint8Array.from(atob(encoded), character =>
      character.charCodeAt(0)
    );

    assert.equal(new TextDecoder().decode(bytes), 'álîce:pass:word');
  });

  it('rejects malformed or oversized credentials', function() {
    assert.throws(() => createBasicAuthHeader('', 'password'));
    assert.throws(() => createBasicAuthHeader('alice:admin', 'password'));
    assert.throws(() => createBasicAuthHeader(' alice', 'password'));
    assert.throws(() => createBasicAuthHeader('ali\nce', 'password'));
    assert.throws(() => createBasicAuthHeader('alice', 'é'.repeat(37)));
  });
});
