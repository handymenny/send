export function createBasicAuthHeader(username, password) {
  if (
    typeof username !== 'string' ||
    typeof password !== 'string' ||
    username.length === 0 ||
    username.includes(':') ||
    password.length === 0
  ) {
    throw new Error('Invalid credentials');
  }

  const encoder = new TextEncoder();
  const usernameBytes = encoder.encode(username);
  const passwordBytes = encoder.encode(password);
  const hasControlCharacters = [...username].some(character => {
    const code = character.codePointAt(0);
    return code < 32 || code === 127;
  });
  if (
    usernameBytes.length > 256 ||
    passwordBytes.length > 72 ||
    username !== username.trim() ||
    hasControlCharacters
  ) {
    throw new Error('Invalid credentials');
  }
  const credentials = encoder.encode(`${username}:${password}`);
  let binary = '';
  for (const byte of credentials) {
    binary += String.fromCharCode(byte);
  }
  return `Basic ${btoa(binary)}`;
}
